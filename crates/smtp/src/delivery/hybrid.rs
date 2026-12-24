//! Exchange hybrid: a domain whose mailboxes are split between the
//! organisation's own servers and Exchange Online. Each recipient goes to the
//! half that holds the mailbox; when that is not known, to the on-premises
//! servers, which route it.
use super::{header_values, Deliverer};
use crate::{dns::DnsLookup, hops::received_by, relay::trusted_tenant};
use async_trait::async_trait;
use currawong_core::config::Config;
use currawong_spool::Envelope;

/// Where a recipient's mailbox is.
#[async_trait]
pub trait MailboxLocator: Send + Sync {
    /// The mailbox is known to be in Exchange Online.
    async fn in_exchange_online(&self, address: &str) -> bool;
}

impl<D: DnsLookup> Deliverer<D> {
    /// `rcpts`, all in `domain`, by next hop: `true` is Exchange Online.
    pub(super) async fn halves(
        &self,
        env: &Envelope,
        body: &[u8],
        domain: &str,
        rcpts: Vec<String>,
    ) -> Vec<(bool, Vec<String>)> {
        let hybrid = self
            .cfg
            .domains
            .route_for(domain)
            .is_some_and(|route| route.exchange_online().is_some());
        let Some(locator) = self.locator.as_ref().filter(|_| hybrid) else {
            return vec![(false, rcpts)];
        };
        if from_exchange_online(&self.cfg, env, body, domain) {
            tracing::info!(id = %env.id, %domain, "mail came from Exchange Online, delivering on-premises");
            return vec![(false, rcpts)];
        }
        let (mut onprem, mut online) = (Vec::new(), Vec::new());
        for rcpt in rcpts {
            if locator.in_exchange_online(&rcpt).await {
                online.push(rcpt);
            } else {
                onprem.push(rcpt);
            }
        }
        [(false, onprem), (true, online)]
            .into_iter()
            .filter(|(_, rcpts)| !rcpts.is_empty())
            .collect()
    }
}

/// The organisation's own Exchange Online handed this message on, directly or
/// through its on-premises servers. Sending it back would loop. Mail another
/// Microsoft 365 customer sent has passed through Exchange Online as well, so
/// a Microsoft host among the hops is not enough by itself.
fn from_exchange_online(cfg: &Config, env: &Envelope, body: &[u8], domain: &str) -> bool {
    let own = cfg.gateway.hostname.trim_end_matches('.');
    let mut online = false;
    // Newest first.
    for value in header_values(body, "received") {
        let Some(host) = received_by(&value) else {
            continue;
        };
        if host.eq_ignore_ascii_case(own) {
            // It has been here before: what matters is where it went since.
            return online;
        }
        online |= host.ends_with(".outlook.com");
    }
    if !online {
        return false;
    }
    let owner = cfg.relay.tenants.iter().find(|tenant| {
        tenant
            .domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
    });
    let Some(owner) = owner else {
        return false;
    };
    let relayed =
        trusted_tenant(&cfg.relay.tenants, env.remote_ip).is_some_and(|t| t.id == owner.id);
    // Set by Exchange Online to the sending organisation's domain. A forged
    // one only sends the mail to the on-premises servers instead.
    let originator = header_values(body, "x-originatororg")
        .iter()
        .any(|value| owner.domains.iter().any(|d| d.eq_ignore_ascii_case(value)));
    relayed || originator
}
