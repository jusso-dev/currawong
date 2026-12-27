//! Conditions that load but can never be true: a misspelt signal, a group
//! nobody defined, an address pattern with no `@`. They are reported, not
//! refused: a gateway that has run with one must still start.
use crate::{
    model::{Condition, Policy, PolicySet, Scope},
    signals,
};
use currawong_core::Classification;

impl PolicySet {
    /// One line for each mistake in an enabled policy, naming the policy.
    pub fn warnings(&self) -> Vec<String> {
        self.policies
            .iter()
            .filter(|policy| policy.enabled)
            .flat_map(|policy| {
                let name = match &policy.tenant_id {
                    Some(tenant) => format!("{} of tenant {tenant}", policy.id),
                    None => policy.id.clone(),
                };
                let found = self.policy_warnings(policy).into_iter();
                found.map(move |warning| format!("{name}: {warning}"))
            })
            .collect()
    }

    /// The mistakes in one policy, whether or not it is enabled. It is checked
    /// against the groups of this set and need not be in it.
    pub fn policy_warnings(&self, policy: &Policy) -> Vec<String> {
        let conditions = policy
            .conditions
            .iter()
            .filter_map(|condition| self.condition_warning(policy, condition));
        self.scope_warning(policy)
            .into_iter()
            .chain(conditions)
            .collect()
    }

    fn scope_warning(&self, policy: &Policy) -> Option<String> {
        match &policy.scope {
            Scope::Group(group) => self.group_warning(policy, group),
            Scope::User(user) if !user.contains('@') || user.contains('*') => {
                Some(format!("user scope {user:?} is not one address"))
            }
            Scope::Domain(domain) if domain.contains(['@', '*']) => Some(format!(
                "domain scope {domain:?} is not a plain domain such as example.com.au"
            )),
            _ => None,
        }
    }

    fn condition_warning(&self, policy: &Policy, condition: &Condition) -> Option<String> {
        match condition {
            Condition::Not(inner) => self.condition_warning(policy, inner),
            Condition::Group(group) => self.group_warning(policy, group),
            Condition::Sender(pattern) | Condition::Recipient(pattern) => address_warning(pattern),
            Condition::Flag(name) => (!signals::known_flag(name)).then(|| {
                format!("no part of the gateway sets the flag {name:?}: check the spelling")
            }),
            Condition::Score { name, .. } => {
                (!signals::SCORES.contains(&name.as_str())).then(|| {
                    format!("no part of the gateway sets the score {name:?}: check the spelling")
                })
            }
            Condition::Count { name, .. } => {
                (!signals::COUNTS.contains(&name.as_str())).then(|| {
                    format!("no part of the gateway sets the count {name:?}: check the spelling")
                })
            }
            Condition::Marking(marking) => (Classification::parse(marking).is_none()
                && !marking.eq_ignore_ascii_case("none"))
            .then(|| format!("{marking:?} is not a PSPF classification or \"none\"")),
            Condition::Auth { method, result } => auth_warning(method, result),
            Condition::Direction(_) | Condition::MarkingAtLeast(_) => None,
        }
    }

    fn group_warning(&self, policy: &Policy, group: &str) -> Option<String> {
        let groups = match &policy.tenant_id {
            Some(tenant) => self.tenant_groups.get(tenant),
            None => Some(&self.groups),
        };
        let defined = groups.is_some_and(|groups| groups.contains_key(group));
        (!defined).then(|| format!("group {group:?} is not defined, so it has no members: check the spelling, or define it in a policy pack"))
    }
}

/// `*`, `*@domain`, `@domain`, `*@*.domain` or one address. An empty pattern
/// is the null sender, and `postmaster` is valid without a domain.
fn address_warning(pattern: &str) -> Option<String> {
    let pattern = pattern.trim();
    if ["", "*"].contains(&pattern) || pattern.eq_ignore_ascii_case("postmaster") {
        return None;
    }
    let rest = match pattern
        .strip_prefix("*@")
        .or_else(|| pattern.strip_prefix('@'))
    {
        Some(domain) => domain.strip_prefix("*.").unwrap_or(domain),
        None if pattern.contains('@') => pattern,
        None => {
            return Some(format!(
                "{pattern:?} has no @: use \"*@{pattern}\" for a domain"
            ))
        }
    };
    rest.contains('*').then(|| {
        format!(
            "{pattern:?} has a * that is not a wildcard: only \"*@\" and \"*@*.\" at the start are"
        )
    })
}

fn auth_warning(method: &str, result: &str) -> Option<String> {
    let known: &[&str] = match method {
        "dmarc_policy" => &["none", "quarantine", "reject"],
        "spf" => &[
            "none",
            "neutral",
            "pass",
            "fail",
            "softfail",
            "temperror",
            "permerror",
        ],
        "dkim" | "arc" => &["none", "neutral", "pass", "fail", "temperror", "permerror"],
        _ => &["none", "pass", "fail", "temperror", "permerror"],
    };
    (!known.iter().any(|name| name.eq_ignore_ascii_case(result)))
        .then(|| format!("{method} never gives {result:?}, only {}", known.join(", ")))
}

#[cfg(test)]
mod tests {
    use crate::{default_pack, PolicySet};

    fn warnings(condition: &str) -> Vec<String> {
        PolicySet::from_toml(&format!(
            "[groups]\nstaff = [\"a@example.test\"]\n\
             [[policy]]\nid = \"p\"\nconditions = [{condition}]\nactions = [\"deliver\"]\n"
        ))
        .unwrap()
        .warnings()
    }

    #[test]
    fn conditions_that_can_never_hold_are_named() {
        for (condition, expected) in [
            ("{ flag = \"malwre\" }", "malwre"),
            (
                "{ not = { flag = \"bec.payment_chnage\" } }",
                "payment_chnage",
            ),
            ("{ flag = \"pspf.caveat.SH:CABINET\" }", "SH:CABINET"),
            ("{ flag = \"yara.\" }", "yara."),
            ("{ score = { name = \"spma\", at_least = 1.0 } }", "spma"),
            (
                "{ count = { name = \"dlp.tfns\", at_least = 1 } }",
                "dlp.tfns",
            ),
            ("{ marking = \"CONFIDENTIAL\" }", "CONFIDENTIAL"),
            ("{ group = \"stff\" }", "stff"),
            ("{ sender = \"example.test\" }", "*@example.test"),
            ("{ recipient = \"pay*@example.test\" }", "wildcard"),
            (
                "{ auth = { method = \"dmarc\", result = \"failed\" } }",
                "temperror",
            ),
            (
                "{ auth = { method = \"dmarc\", result = \"softfail\" } }",
                "softfail",
            ),
        ] {
            let found = warnings(condition);
            assert_eq!(found.len(), 1, "{condition}: {found:?}");
            assert!(found[0].starts_with("p: "), "{found:?}");
            assert!(found[0].contains(expected), "{condition}: {found:?}");
        }
    }

    #[test]
    fn working_conditions_pass_without_a_word() {
        for condition in [
            "{ flag = \"yara.bec\" }",
            "{ flag = \"threat_intel.feed.acsc-ctis\" }",
            "{ flag = \"pspf.caveat.sh:cabinet\" }",
            "{ count = { name = \"qr_urls\", at_least = 1 } }",
            "{ marking = \"OFFICIAL: Sensitive\" }",
            "{ marking = \"none\" }",
            "{ group = \"staff\" }",
            "{ sender = \"\" }",
            "{ sender = \"*\" }",
            "{ sender = \"@example.test\" }",
            "{ not = { recipient = \"*@*.gov.au\" } }",
            "{ recipient = \"Postmaster\" }",
            "{ auth = { method = \"spf\", result = \"SoftFail\" } }",
        ] {
            assert_eq!(warnings(condition), Vec::<String>::new(), "{condition}");
        }
    }

    #[test]
    fn scopes_are_checked_and_disabled_policies_are_not() {
        let set = PolicySet::from_toml(
            r#"
[tenant_groups.t1]
staff = ["a@example.test"]
[[policy]]
id = "own-group"
tenant_id = "t1"
scope = { group = "staff" }
[[policy]]
id = "platform-group"
scope = { group = "staff" }
[[policy]]
id = "domain"
tenant_id = "t1"
scope = { domain = "*@example.test" }
[[policy]]
id = "user"
scope = { user = "example.test" }
[[policy]]
id = "off"
enabled = false
scope = { group = "gone" }
"#,
        )
        .unwrap();
        let found = set.warnings();
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found[0].starts_with("platform-group: group"), "{found:?}");
        assert!(found[1].starts_with("domain of tenant t1: "), "{found:?}");
        assert!(found[2].starts_with("user: "), "{found:?}");
    }

    #[test]
    fn the_shipped_packs_have_no_warnings() {
        assert_eq!(default_pack().warnings(), Vec::<String>::new());
        let government = include_str!("../../../config/policies/government.toml");
        let government = PolicySet::from_toml(government).unwrap();
        assert_eq!(government.warnings(), Vec::<String>::new());
    }
}
