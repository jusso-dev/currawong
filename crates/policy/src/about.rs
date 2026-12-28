//! Policies in words, for people who decide whether they want one.
#[cfg(test)]
use crate::Action;
use crate::{default_pack, Condition, Flow, Policy};

/// What each policy of the default pack does. A test keeps this complete.
const DEFAULTS: &[(&str, &str)] = &[
    ("threat-intel-attachment", "Holds mail with an attachment that a threat feed lists as malware."),
    ("threat-intel-url", "Holds mail with a link that a threat feed lists as dangerous."),
    ("active-content", "Holds mail with attachments that can run code, such as scripts and Office macros."),
    ("html-smuggling", "Holds mail whose HTML builds a file in the browser, a way to get malware past scanners."),
    ("qr-code-tag", "Delivers mail with a QR code, with a header that your mail rules can act on."),
    ("dmarc-reject", "Holds mail that fails DMARC when the sender's domain asks for such mail to be rejected. Forwarded mail can fail too."),
    ("dlp-tfn", "Holds outgoing mail with five or more tax file numbers."),
    ("dlp-medicare", "Holds outgoing mail with five or more Medicare numbers."),
    ("dlp-card", "Holds outgoing mail with five or more payment card numbers."),
    ("dlp-driver-licence", "Holds outgoing mail with five or more driver licence numbers."),
    ("dlp-incomplete", "Holds outgoing mail that could not be searched completely for such numbers, for example an encrypted file."),
    ("bec-quarantine", "Holds incoming mail that looks like fraud: a colleague or supplier impersonated to get a payment or a gift card."),
    ("bec-warn", "Delivers incoming mail that borrows a colleague's name, with a header that warns of it."),
    ("sender-other-tenant", "Holds mail that one tenant sends with another tenant's address as its sender. If tenants of yours send for each other, allow that first with a policy that delivers it and has a lower priority number."),
    ("spam-quarantine", "Holds mail with a high spam score."),
    ("spam-tag", "Delivers mail with a middling spam score, with a header that your mail rules can act on."),
    ("url-rewrite-skipped-dmarc-fail", "Holds incoming mail that fails DMARC and has links Currawong could not rewrite, so they are not checked when somebody clicks."),
    ("url-rewrite-skipped", "Delivers incoming mail with links Currawong could not rewrite, with a header that says so."),
    ("url-rewrite-skipped-unauthenticated", "Adds a warning header to incoming mail with links Currawong could not rewrite, when DMARC does not vouch for the sender."),
];

/// Why a message was held or refused, for each policy of the default pack that
/// can do that, and for the built-in protections. Without numbers: somebody may
/// have changed them.
const CAUSES: &[(&str, &str)] = &[
    ("malware", "A scanner found malware in it."),
    ("scan-failed", "It could not be scanned, so it was held to be safe."),
    ("scan-deferred", "It could not be scanned yet. It is tried again."),
    ("sandbox_pending", "Its attachments are being tested in the sandbox."),
    ("threat-intel-attachment", "A threat feed lists one of its attachments as malware."),
    ("threat-intel-url", "A threat feed lists one of its links as dangerous."),
    ("active-content", "An attachment can run code, such as a script or an Office macro."),
    ("html-smuggling", "Its HTML builds a file in the browser, a way to get malware past scanners."),
    ("dmarc-reject", "It failed DMARC, and the sender's domain asks for such mail to be rejected. The sender may be forged, or the mail was forwarded."),
    ("dlp-tfn", "It has a number of tax file numbers in it."),
    ("dlp-medicare", "It has a number of Medicare numbers in it."),
    ("dlp-card", "It has a number of payment card numbers in it."),
    ("dlp-driver-licence", "It has a number of driver licence numbers in it."),
    ("dlp-incomplete", "It could not be searched completely for numbers such as tax file numbers, for example because a file is encrypted."),
    ("bec-quarantine", "It looks like fraud, such as someone who pretends to be a colleague or a supplier."),
    ("sender-other-tenant", "It shows an address of another tenant as its sender."),
    ("spam-quarantine", "It looks like spam."),
    ("url-rewrite-skipped-dmarc-fail", "It failed DMARC, and has links that could not be protected."),
    ("pspf-secret", "It is marked SECRET or higher, which may not be sent by email here."),
    ("pspf-protected-external", "It is marked PROTECTED, and the recipient is not on the list for that."),
    ("pspf-invalid", "Its protective marking is not valid."),
    ("pspf-mismatch", "Its protective markings do not agree with each other."),
    ("pspf-required", "It has no protective marking."),
];

/// The reason of a verdict in words. `None` for a policy of somebody's own, and
/// for a reason that is a sentence already.
pub fn cause(reason: &str) -> Option<&'static str> {
    let (_, text) = CAUSES.iter().find(|(id, _)| *id == reason)?;
    Some(text)
}

/// What a policy does, if it is one of the default pack and was not changed.
pub fn about(policy: &Policy) -> Option<&'static str> {
    let same = default_pack().policies.iter().any(|p| p == policy);
    let (_, text) = DEFAULTS.iter().find(|(id, _)| same && *id == policy.id)?;
    Some(text)
}

impl Condition {
    /// As the rest of "when ...".
    pub fn text(&self) -> String {
        self.say(true)
    }

    fn say(&self, holds: bool) -> String {
        let is = if holds { "is" } else { "is not" };
        match self {
            Self::Direction(flow) => {
                let flow = match flow {
                    Flow::Inbound => "incoming",
                    Flow::Outbound => "outgoing",
                };
                format!("the mail {is} {flow}")
            }
            Self::Sender(pattern) => format!("the sender {is} {pattern}"),
            Self::Recipient(pattern) => format!("the recipient {is} {pattern}"),
            Self::Group(name) => format!("the recipient {is} in the group {name}"),
            Self::Flag(name) => match holds {
                true => format!("it has the flag {name}"),
                false => format!("it does not have the flag {name}"),
            },
            Self::Score {
                name,
                at_least,
                below,
            } => {
                let range = match (at_least, below) {
                    (Some(from), Some(to)) => format!("at least {from} and below {to}"),
                    (Some(from), None) => format!("at least {from}"),
                    (None, Some(to)) => format!("below {to}"),
                    (None, None) => "anything".into(),
                };
                format!("the {name} score {is} {range}")
            }
            Self::Count { name, at_least } => {
                format!("the count of {name} {is} at least {at_least}")
            }
            Self::Marking(marking) => format!("the protective marking {is} {marking}"),
            Self::MarkingAtLeast(marking) => {
                format!("the protective marking {is} {marking} or higher")
            }
            Self::Not(inner) => inner.say(!holds),
            Self::Auth { method, result } => match method.as_str() {
                "dmarc_policy" => format!("the sender's DMARC policy {is} {result}"),
                method => format!("the {} result {is} {result}", method.to_uppercase()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_default_policy_is_explained_and_nothing_else() {
        let mut packed: Vec<&str> = default_pack()
            .policies
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        let mut explained: Vec<&str> = DEFAULTS.iter().map(|(id, _)| *id).collect();
        packed.sort_unstable();
        explained.sort_unstable();
        assert_eq!(packed, explained);
        let mut changed = default_pack().policies[0].clone();
        assert!(about(&changed).is_some());
        changed.priority += 1;
        assert!(about(&changed).is_none());
    }

    #[test]
    fn every_policy_that_stops_mail_has_a_cause() {
        let pack = include_str!("../../../config/policies/government.toml");
        let pack = crate::PolicySet::from_toml(pack).unwrap();
        for policy in &pack.policies {
            let stops = policy
                .actions
                .iter()
                .any(|action| matches!(action, Action::Quarantine(_) | Action::Reject { .. }));
            assert_eq!(cause(&policy.id).is_some(), stops, "{}", policy.id);
        }
        for rule in crate::FLOOR_RULES {
            assert!(cause(rule).is_some(), "{rule}");
        }
        assert_eq!(cause("our-own-policy"), None);
    }

    #[test]
    fn conditions_read_as_sentences() {
        let not = |inner: Condition| Condition::Not(Box::new(inner));
        let auth = |method: &str, result: &str| Condition::Auth {
            method: method.into(),
            result: result.into(),
        };
        let score = |at_least, below| Condition::Score {
            name: "spam".into(),
            at_least,
            below,
        };
        for (condition, text) in [
            (Condition::Direction(Flow::Outbound), "the mail is outgoing"),
            (
                not(Condition::Recipient("*@*.gov.au".into())),
                "the recipient is not *@*.gov.au",
            ),
            (not(auth("dmarc", "pass")), "the DMARC result is not pass"),
            (
                auth("dmarc_policy", "reject"),
                "the sender's DMARC policy is reject",
            ),
            (
                score(Some(5.0), Some(8.0)),
                "the spam score is at least 5 and below 8",
            ),
            (
                not(Condition::Flag("qr_code".into())),
                "it does not have the flag qr_code",
            ),
            (
                not(not(Condition::Group("vips".into()))),
                "the recipient is in the group vips",
            ),
        ] {
            assert_eq!(condition.text(), text);
        }
    }
}
