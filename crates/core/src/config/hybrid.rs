//! Exchange hybrid: a domain with mailboxes both on-premises and in Exchange
//! Online. The route names the on-premises servers as any `exchange_onprem`
//! route does, plus the organisation's Exchange Online host.
use super::{is_host_name, normalise_domain, Config, DomainRoute, MailboxPlatform};

impl DomainRoute {
    /// The Exchange Online next hop of a hybrid route. Such a route keeps it
    /// in `next_hop`, which on-premises delivery does not use.
    pub fn exchange_online(&self) -> Option<&str> {
        let onprem = matches!(self.platform, Some(MailboxPlatform::ExchangeOnPrem { .. }));
        (onprem && !self.next_hop.is_empty()).then_some(self.next_hop.as_str())
    }
}

impl Config {
    /// The tenant owns a domain with a hybrid route.
    pub fn hybrid_tenant(&self, id: &str) -> bool {
        self.relay
            .tenants
            .iter()
            .filter(|tenant| tenant.id == id)
            .flat_map(|tenant| &tenant.domains)
            .filter_map(|domain| self.domains.route_for(domain))
            .any(|route| route.exchange_online().is_some())
    }
}

/// `exchange_online` is a host name, with an optional port. Delivery checks
/// the certificate against it, so an address will not do.
pub(super) fn check_exchange_online(domain: &str, host: &str) -> Result<String, String> {
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, port.parse::<u16>().ok().filter(|p| *p != 0)),
        None => (host, Some(25)),
    };
    let name = normalise_domain(name);
    match port {
        Some(25) if is_host_name(&name) => Ok(name),
        Some(port) if is_host_name(&name) => Ok(format!("{name}:{port}")),
        _ => Err(format!(
            "route {domain}: exchange_online {host:?} must be the organisation's Exchange Online \
             host name, for example agency-example.mail.protection.outlook.com"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TenantConfig;

    const ROUTE: &str = "domain = \"agency.example\"\nmailbox_platform = \"exchange_onprem\"\n\
        exchange_version = \"2019\"\nmailbox_hosts = [\"exch01.agency.example\"]\n\
        tls_cert_name = \"mail.agency.example\"\n";

    fn route(extra: &str) -> Result<DomainRoute, String> {
        toml::from_str(&format!("{ROUTE}{extra}")).map_err(|err| err.to_string())
    }

    #[test]
    fn a_hybrid_route_has_both_next_hops_and_round_trips() {
        let plain = route("").unwrap();
        assert_eq!(plain.exchange_online(), None);
        let hybrid =
            route("exchange_online = \"Agency-Example.mail.protection.outlook.com\"\n").unwrap();
        let host = "agency-example.mail.protection.outlook.com";
        assert_eq!(hybrid.exchange_online(), Some(host));
        let text = toml::to_string(&hybrid).unwrap();
        assert!(!text.contains("next_hop"), "{text}");
        let again: DomainRoute = toml::from_str(&text).unwrap();
        assert_eq!(again.exchange_online(), Some(host));

        let mut cfg = Config::default();
        cfg.relay.tenants.push(TenantConfig {
            id: "agency".into(),
            domains: vec!["Agency.example".into()],
            ..TenantConfig::default()
        });
        cfg.domains.routes = vec![plain];
        assert!(!cfg.hybrid_tenant("agency"));
        cfg.domains.routes = vec![hybrid];
        assert!(cfg.hybrid_tenant("agency"));
        assert!(!cfg.hybrid_tenant("other"));
    }

    #[test]
    fn a_bad_exchange_online_host_is_refused() {
        for bad in ["203.0.113.5", "host name", "eop.example:0", ""] {
            let err = route(&format!("exchange_online = {bad:?}\n")).unwrap_err();
            assert!(err.contains("exchange_online"), "{bad}: {err}");
        }
        let smart_host = "domain = \"a.example\"\nnext_hop = \"h.example\"\n\
             exchange_online = \"a.mail.protection.outlook.com\"\n";
        let err = toml::from_str::<DomainRoute>(smart_host)
            .unwrap_err()
            .to_string();
        assert!(err.contains("exchange_onprem"), "{err}");
    }
}
