//! Tenants and domains added while the gateway runs.
//!
//! The configuration file is read once. The admin API adds tenants and
//! verified domains to the state database, and the daemon publishes them
//! here. Everything that asks "is this domain ours?" goes through
//! [`Config::live`], so it sees both, and a change applies to the next SMTP
//! command without a restart.
use super::{normalise_domain, Config, DomainRoute, TenantConfig};
use arc_swap::ArcSwap;
use ipnet::IpNet;
use std::{net::IpAddr, sync::Arc};

/// A tenant from the state database, with its addresses parsed.
#[derive(Debug, Clone, Default)]
pub struct LiveTenant {
    pub id: String,
    pub nets: Vec<IpNet>,
}

/// A domain that passed ownership checks and is switched on.
#[derive(Debug, Clone)]
pub struct LiveDomain {
    pub domain: String,
    pub tenant_id: String,
    pub route: Option<DomainRoute>,
    /// The gateway's operator set the route. Any other may only lead to
    /// public addresses, so a tenant cannot aim delivery inside the network.
    pub vetted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Overlay {
    pub tenants: Vec<LiveTenant>,
    pub domains: Vec<LiveDomain>,
    /// Tenants whose mail is refused, including any in the configuration file.
    pub suspended: Vec<String>,
}

/// Shared by every clone of a [`Config`].
#[derive(Debug, Clone, Default)]
pub struct LiveHandle(Arc<ArcSwap<Overlay>>);

impl LiveHandle {
    pub fn set(&self, overlay: Overlay) {
        self.0.store(Arc::new(overlay));
    }

    pub fn load(&self) -> Arc<Overlay> {
        self.0.load_full()
    }
}

/// The configuration file and the overlay, as of one moment.
pub struct LiveView<'a> {
    cfg: &'a Config,
    overlay: Arc<Overlay>,
}

impl Config {
    pub fn live(&self) -> LiveView<'_> {
        LiveView {
            cfg: self,
            overlay: self.overlay.load(),
        }
    }
}

impl LiveView<'_> {
    /// Whether inbound mail for `domain` is accepted.
    pub fn accepts(&self, domain: &str) -> bool {
        let domain = normalise_domain(domain);
        let listed = self
            .cfg
            .domains
            .accept
            .iter()
            .any(|item| normalise_domain(item) == domain)
            || self.overlay.domains.iter().any(|d| d.domain == domain);
        listed
            && !self
                .owner(&domain)
                .is_some_and(|tenant| self.suspended(&tenant))
    }

    /// The configured route, else the one set in the admin UI.
    pub fn route_for(&self, domain: &str) -> Option<DomainRoute> {
        if let Some(route) = self.cfg.domains.route_for(domain) {
            return Some(route.clone());
        }
        let domain = normalise_domain(domain);
        self.overlay
            .domains
            .iter()
            .find(|d| d.domain == domain)
            .and_then(|d| d.route.clone())
    }

    /// Every route in use, configured ones first.
    pub fn routes(&self) -> Vec<DomainRoute> {
        let mut out = self.cfg.domains.routes.clone();
        let added = self.overlay.domains.iter().filter(|live| {
            live.route.is_some() && self.cfg.domains.route_for(&live.domain).is_none()
        });
        out.extend(added.filter_map(|live| live.route.clone()));
        out
    }

    /// Whether the route for `domain` may lead to a private address.
    pub fn route_vetted(&self, domain: &str) -> bool {
        let domain = normalise_domain(domain);
        self.cfg.domains.route_for(&domain).is_some()
            || self
                .overlay
                .domains
                .iter()
                .any(|d| d.domain == domain && d.vetted)
    }

    /// The tenant that owns `domain`. The configuration file wins.
    pub fn owner(&self, domain: &str) -> Option<String> {
        let domain = normalise_domain(domain);
        self.cfg
            .relay
            .tenants
            .iter()
            .find(|t| t.domains.iter().any(|d| normalise_domain(d) == domain))
            .map(|t| t.id.clone())
            .or_else(|| {
                self.overlay
                    .domains
                    .iter()
                    .find(|d| d.domain == domain)
                    .map(|d| d.tenant_id.clone())
            })
    }

    /// Every domain the tenant owns.
    pub fn domains_of(&self, tenant: &str) -> Vec<String> {
        let configured = self
            .cfg
            .relay
            .tenants
            .iter()
            .filter(|t| t.id == tenant)
            .flat_map(|t| t.domains.iter().map(|d| normalise_domain(d)));
        let mut out: Vec<String> = configured.collect();
        for live in &self.overlay.domains {
            if live.tenant_id == tenant && !out.contains(&live.domain) {
                out.push(live.domain.clone());
            }
        }
        out
    }

    /// Both sources as configuration entries, one per tenant id.
    pub fn tenants(&self) -> Vec<TenantConfig> {
        let mut out = self.cfg.relay.tenants.clone();
        for live in &self.overlay.tenants {
            let nets = live.nets.iter().map(|net| net.to_string());
            match out.iter_mut().find(|t| t.id == live.id) {
                Some(tenant) => tenant.trusted_cidrs.extend(nets),
                None => out.push(TenantConfig {
                    id: live.id.clone(),
                    domains: Vec::new(),
                    trusted_cidrs: nets.collect(),
                    ..TenantConfig::default()
                }),
            }
        }
        for tenant in &mut out {
            tenant.domains = self.domains_of(&tenant.id);
        }
        out
    }

    pub fn tenant(&self, id: &str) -> Option<TenantConfig> {
        self.tenants().into_iter().find(|tenant| tenant.id == id)
    }

    /// The tenant whose trusted network holds `ip`, as the SMTP listener
    /// decided when the message arrived: the longest prefix wins, the
    /// configuration file on a tie, and a suspended tenant has no networks.
    pub fn trusted_tenant(&self, ip: IpAddr) -> Option<TenantConfig> {
        let ip = ip.to_canonical();
        let configured = self
            .cfg
            .relay
            .tenants
            .iter()
            .filter(|tenant| !self.suspended(&tenant.id))
            .filter_map(|tenant| Some((&tenant.id, tenant.trusted_prefix(ip)?)))
            .max_by_key(|(_, len)| *len);
        let live = self.overlay.tenant_for_ip(ip);
        let id = match (configured, live) {
            (Some((id, len)), Some((_, live_len))) if len >= live_len => id,
            (_, Some((tenant, _))) => &tenant.id,
            (Some((id, _)), None) => id,
            (None, None) => return None,
        };
        self.tenant(id)
    }

    /// Whether the tenant's mail is only watched. Set in the configuration
    /// file, never in the admin UI.
    pub fn monitors(&self, tenant: &str) -> bool {
        let mut tenants = self.cfg.relay.tenants.iter();
        tenants.any(|t| t.id == tenant && t.monitors())
    }

    /// Whether any tenant is configured. With none, the gateway runs as a
    /// single organisation.
    pub fn has_tenants(&self) -> bool {
        !self.cfg.relay.tenants.is_empty() || !self.overlay.tenants.is_empty()
    }

    pub fn suspended(&self, tenant: &str) -> bool {
        self.overlay.suspended.iter().any(|id| id == tenant)
    }

    /// Every accepted domain, configured ones first.
    pub fn accepted(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .cfg
            .domains
            .accept
            .iter()
            .map(|d| normalise_domain(d))
            .collect();
        out.extend(self.overlay.domains.iter().map(|d| d.domain.clone()));
        out.retain(|domain| self.accepts(domain));
        out
    }
}

impl TenantConfig {
    /// The length of the narrowest trusted network that holds `ip`. A network
    /// that does not parse matches nothing; the relay refuses it at startup.
    pub fn trusted_prefix(&self, ip: IpAddr) -> Option<u8> {
        let ip = ip.to_canonical();
        self.trusted_cidrs
            .iter()
            .filter_map(|cidr| cidr.parse::<IpNet>().ok())
            .filter(|net| net.contains(&ip))
            .map(|net| net.prefix_len())
            .max()
    }
}

impl Overlay {
    /// The tenant whose trusted network holds `ip`, and the length of the
    /// matching prefix. The longest match wins.
    pub fn tenant_for_ip(&self, ip: IpAddr) -> Option<(&LiveTenant, u8)> {
        self.tenants
            .iter()
            .filter(|tenant| !self.suspended.contains(&tenant.id))
            .filter_map(|tenant| {
                let best = tenant.nets.iter().filter(|net| net.contains(&ip));
                Some((tenant, best.map(|net| net.prefix_len()).max()?))
            })
            .max_by_key(|(_, len)| *len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overlay() -> Overlay {
        Overlay {
            tenants: vec![LiveTenant {
                id: "b".into(),
                nets: vec!["10.2.0.0/16".parse().unwrap()],
            }],
            domains: vec![LiveDomain {
                domain: "b.example".into(),
                tenant_id: "b".into(),
                route: Some(DomainRoute {
                    domain: "b.example".into(),
                    next_hop: "10.2.0.5".into(),
                    platform: None,
                }),
                vetted: false,
            }],
            suspended: Vec::new(),
        }
    }

    #[test]
    fn a_published_domain_is_accepted_routed_and_owned() {
        let cfg = Config::default();
        let clone = cfg.clone();
        assert!(!cfg.live().accepts("b.example"));
        cfg.overlay.set(overlay());
        // Clones share the overlay, as the daemon's parts each hold one.
        let live = clone.live();
        assert!(live.accepts("B.example."));
        assert!(live.accepts("example.test"));
        assert_eq!(live.route_for("b.example").unwrap().next_hop, "10.2.0.5");
        assert_eq!(live.routes().len(), 1);
        assert_eq!(live.owner("b.example").as_deref(), Some("b"));
        assert_eq!(live.domains_of("b"), ["b.example"]);
        assert_eq!(live.tenants()[0].trusted_cidrs, ["10.2.0.0/16"]);
    }

    #[test]
    fn the_configuration_file_wins_and_suspension_stops_mail() {
        let mut cfg = Config::default();
        cfg.domains.accept = vec!["b.example".into()];
        cfg.relay.tenants = vec![TenantConfig {
            id: "a".into(),
            domains: vec!["b.example".into()],
            ..TenantConfig::default()
        }];
        cfg.overlay.set(Overlay {
            suspended: vec!["a".into()],
            ..overlay()
        });
        assert_eq!(cfg.live().owner("b.example").as_deref(), Some("a"));
        assert!(!cfg.live().accepts("b.example"));
        assert!(cfg.live().accepted().is_empty());
    }
}
