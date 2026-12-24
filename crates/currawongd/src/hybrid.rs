//! Which half of a hybrid organisation holds a mailbox, from the recipient directory.
use currawong_core::config::{Config, TenantConfig};
use currawong_policy::canonical_domain;
use currawong_smtp::delivery::MailboxLocator;
use currawong_store::{Lookup, RecipientDirectory, RecipientLocation};

pub struct DirectoryLocator {
    recipients: RecipientDirectory,
    tenants: Vec<TenantConfig>,
}

impl DirectoryLocator {
    pub fn new(recipients: RecipientDirectory, cfg: &Config) -> Self {
        Self {
            recipients,
            tenants: cfg.relay.tenants.clone(),
        }
    }

    /// One tenant's directory says nothing about another's mailboxes.
    fn owns(&self, tenant_id: &str, address: &str) -> bool {
        let domain = address.rsplit_once('@').map(|(_, d)| canonical_domain(d));
        self.tenants.iter().any(|tenant| {
            tenant.id == tenant_id
                && tenant
                    .domains
                    .iter()
                    .any(|d| Some(canonical_domain(d)) == domain)
        })
    }
}

#[async_trait::async_trait]
impl MailboxLocator for DirectoryLocator {
    async fn in_exchange_online(&self, address: &str) -> bool {
        let (directory, wanted) = (self.recipients.clone(), address.to_string());
        let found = tokio::task::spawn_blocking(move || directory.lookup(&wanted))
            .await
            .map_err(|err| err.to_string())
            .and_then(|found| found.map_err(|err| err.to_string()));
        match found {
            Ok(Lookup::Known {
                tenant_id,
                recipient,
            }) => recipient.location == RecipientLocation::Cloud && self.owns(&tenant_id, address),
            Ok(_) => false,
            Err(err) => {
                tracing::error!(%err, "recipient directory unavailable, delivering on-premises");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use currawong_store::{Recipient, State};

    #[tokio::test]
    async fn only_a_known_cloud_mailbox_of_the_tenant_is_in_exchange_online() {
        let state = State::in_memory().unwrap();
        let mut cfg = Config::default();
        for id in ["agency", "globex"] {
            cfg.relay.tenants.push(TenantConfig {
                id: id.into(),
                domains: vec![format!("{id}.example")],
                ..TenantConfig::default()
            });
        }
        let person = |address: &str, location| Recipient {
            location,
            ..Recipient::new(address)
        };
        let entries = [
            person("cloud@agency.example", RecipientLocation::Cloud),
            person("onprem@agency.example", RecipientLocation::OnPrem),
            person("auto@agency.example", RecipientLocation::Auto),
        ];
        state.recipients.replace("agency", "csv", &entries).unwrap();
        // Another tenant's directory claims an agency mailbox.
        let claimed = [person("claimed@agency.example", RecipientLocation::Cloud)];
        state.recipients.replace("globex", "csv", &claimed).unwrap();
        let locator = DirectoryLocator::new(state.recipients, &cfg);
        for (address, online) in [
            ("Cloud@Agency.example", true),
            ("onprem@agency.example", false),
            ("auto@agency.example", false),
            ("unknown@agency.example", false),
            ("claimed@agency.example", false),
        ] {
            assert_eq!(
                locator.in_exchange_online(address).await,
                online,
                "{address}"
            );
        }
    }
}
