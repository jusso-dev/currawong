//! Monitor mode and the journal address of a tenant (`relay.tenants`).
use super::{is_host_name, Config, ConfigError, ListenerMode, TenantConfig};
use serde::{Deserialize, Serialize};

/// What happens to a tenant's mail once it has a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TenantMode {
    /// The verdict is applied.
    #[default]
    Enforce,
    /// The verdict is recorded and exported, and nothing acts on it: mail
    /// that comes through the gateway is delivered unchanged.
    Monitor,
}

impl TenantConfig {
    pub fn monitors(&self) -> bool {
        self.mode == TenantMode::Monitor
    }
}

impl Config {
    /// The tenant whose journal reports go to `address`.
    pub fn journal_tenant(&self, address: &str) -> Option<&TenantConfig> {
        self.relay.tenants.iter().find(|tenant| {
            tenant
                .journal_address
                .as_deref()
                .is_some_and(|journal| journal.eq_ignore_ascii_case(address))
        })
    }

    /// The tenant's own servers may pass on mail from senders outside its
    /// domains: a hybrid organisation relays inbound mail between its halves,
    /// and journal reports carry any address the administrator chose.
    pub fn relays_foreign_senders(&self, tenant_id: &str) -> bool {
        self.hybrid_tenant(tenant_id)
            || self
                .relay
                .tenants
                .iter()
                .any(|tenant| tenant.id == tenant_id && tenant.journal_address.is_some())
    }

    pub(super) fn validate_monitor(&self) -> Result<(), ConfigError> {
        let mut seen: Vec<String> = Vec::new();
        for tenant in &self.relay.tenants {
            let Some(address) = &tenant.journal_address else {
                continue;
            };
            let bad = |msg: &str| {
                Err(ConfigError::Invalid(format!(
                    "relay tenant {}: journal_address {address:?} {msg}",
                    tenant.id
                )))
            };
            if !is_journal_address(address) {
                return bad(
                    "must be an address whose local part is letters, digits, '.', '_' or '-'",
                );
            }
            let key = address.to_ascii_lowercase();
            if seen.contains(&key) {
                return bad("is already another tenant's");
            }
            seen.push(key);
            if tenant.trusted_cidrs.is_empty() {
                return bad(
                    "needs trusted_cidrs: journal reports are only taken from the tenant's own servers",
                );
            }
            if !self
                .listeners
                .iter()
                .any(|listener| listener.mode != ListenerMode::Plain)
            {
                return bad("needs a starttls or implicit listener: journal reports are only taken over TLS");
            }
        }
        Ok(())
    }
}

fn is_journal_address(address: &str) -> bool {
    address.split_once('@').is_some_and(|(local, domain)| {
        (1..=64).contains(&local.len())
            && local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            && domain.contains('.')
            && is_host_name(domain)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(tenants: Vec<TenantConfig>) -> Config {
        let mut cfg = Config::default();
        cfg.relay.tenants = tenants;
        cfg
    }

    fn tenant(id: &str, journal: &str) -> TenantConfig {
        TenantConfig {
            id: id.into(),
            domains: vec![format!("{id}.example")],
            trusted_cidrs: vec!["192.0.2.0/24".into()],
            journal_address: Some(journal.into()),
            ..TenantConfig::default()
        }
    }

    #[test]
    fn tenants_enforce_unless_told_to_monitor() {
        let parse = |extra: &str| {
            toml::from_str::<TenantConfig>(&format!(
                "id = \"a\"\ndomains = []\ntrusted_cidrs = []\n{extra}"
            ))
        };
        assert!(!parse("").unwrap().monitors());
        assert!(!parse("mode = \"enforce\"").unwrap().monitors());
        assert!(parse("mode = \"monitor\"").unwrap().monitors());
        assert!(parse("mode = \"watch\"").is_err());
    }

    #[test]
    fn journal_addresses_are_checked() {
        let good = "journal-acme@ingest.currawong.example";
        cfg(vec![tenant("acme", good)]).validate().unwrap();
        let found = cfg(vec![tenant("acme", good)]);
        let upper = good.to_ascii_uppercase();
        assert_eq!(found.journal_tenant(&upper).unwrap().id, "acme");
        assert!(found
            .journal_tenant("other@ingest.currawong.example")
            .is_none());

        let mut open = tenant("acme", good);
        open.trusted_cidrs.clear();
        let mut plain = cfg(vec![tenant("acme", good)]);
        for listener in &mut plain.listeners {
            listener.mode = ListenerMode::Plain;
        }
        for (cfg, needle) in [
            (cfg(vec![tenant("acme", "journal")]), "must be an address"),
            (
                cfg(vec![tenant("acme", "a b@x.example")]),
                "must be an address",
            ),
            (
                cfg(vec![tenant("acme", "j\"$(x)@x.example")]),
                "must be an address",
            ),
            (
                cfg(vec![tenant("acme", good), tenant("globex", &upper)]),
                "another tenant",
            ),
            (cfg(vec![open]), "trusted_cidrs"),
            (plain, "listener"),
        ] {
            let err = cfg.validate().unwrap_err().to_string();
            assert!(err.contains(needle), "{needle}: {err}");
        }
    }
}
