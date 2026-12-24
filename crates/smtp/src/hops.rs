//! `Received` header fields: the routing loop guard, and which host wrote
//! each one.
//!
//! Only the `by` clause names the host a message passed through. The next
//! server's `from` clause names us as well, so counting any mention would
//! count each pass twice.
use std::net::IpAddr;

/// Passes through this gateway one message may make.
pub const MAX_OWN_HOPS: u32 = 3;
/// `Received` fields one message may carry in total.
pub const MAX_HOPS: u32 = 50;
/// How much of one `Received` field is read. Real ones are far shorter.
const MAX_FIELD: usize = 4096;

/// Counts `Received` fields as DATA streams past, one field at a time.
#[derive(Debug)]
pub struct HopCounter {
    hostname: String,
    own: u32,
    total: u32,
}

impl HopCounter {
    pub fn new(hostname: &str) -> Self {
        Self {
            hostname: normalise(hostname),
            own: 0,
            total: 0,
        }
    }

    /// One header field with its folded lines.
    pub fn field(&mut self, field: &[u8]) {
        let Some(colon) = field.iter().position(|b| *b == b':') else {
            return;
        };
        if !field[..colon]
            .trim_ascii_end()
            .eq_ignore_ascii_case(b"received")
        {
            return;
        }
        self.total = self.total.saturating_add(1);
        let value = &field[colon + 1..];
        let value = String::from_utf8_lossy(&value[..value.len().min(MAX_FIELD)]);
        if received_by(&value).is_some_and(|host| host == self.hostname) {
            self.own = self.own.saturating_add(1);
        }
    }

    /// Earlier passes through this gateway.
    pub fn own(&self) -> u32 {
        self.own
    }

    pub fn total(&self) -> u32 {
        self.total
    }

    /// This pass counts too: a message that already carries three of our
    /// fields is on its fourth.
    pub fn looping(&self) -> bool {
        self.own + 1 > MAX_OWN_HOPS || self.total > MAX_HOPS
    }
}

/// The host in the `by` clause of a `Received` value, lower case.
pub fn received_by(value: &str) -> Option<String> {
    let mut tokens = value.split_ascii_whitespace();
    // The word after `from` is whatever the client said in EHLO.
    if tokens.clone().next()?.eq_ignore_ascii_case("from") {
        tokens.nth(1);
    }
    tokens.find(|token| token.eq_ignore_ascii_case("by"))?;
    tokens.next().map(normalise).filter(|host| !host.is_empty())
}

/// The address the host that wrote this `Received` value took the message
/// from, and the name the client gave. Only as good as the host that wrote it.
pub fn received_from(value: &str) -> Option<(IpAddr, String)> {
    let mut tokens = value.split_ascii_whitespace();
    if !tokens.next()?.eq_ignore_ascii_case("from") {
        return None;
    }
    let helo = tokens.next()?.to_string();
    let clause: Vec<&str> = tokens
        .take_while(|token| !token.eq_ignore_ascii_case("by"))
        .collect();
    // `(rdns [address])`, `([address])` and Exchange's `(address)`. A bracketed
    // address is preferred: the reverse name before it is the client's choice.
    let parse = |token: &str| {
        let text = token.trim_matches(|c: char| "()[];,".contains(c));
        let text = match text.get(..5) {
            Some(tag) if tag.eq_ignore_ascii_case("ipv6:") => &text[5..],
            _ => text,
        };
        text.parse::<IpAddr>().ok()
    };
    let bracketed = clause
        .iter()
        .filter(|token| token.contains('['))
        .find_map(|token| parse(token));
    let ip = bracketed.or_else(|| clause.iter().find_map(|token| parse(token)))?;
    Some((ip.to_canonical(), helo))
}

fn normalise(host: &str) -> String {
    host.trim_matches(|c: char| c == ';' || c == '.')
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count(fields: &[&str]) -> HopCounter {
        let mut hops = HopCounter::new("GW.Currawong.example.");
        for field in fields {
            hops.field(field.as_bytes());
        }
        hops
    }

    const OURS: &str = "Received: from exch01.agency.example ([192.0.2.25]) by gw.currawong.example with ESMTP id 01J\r\n\t(using TLSv1_3 with cipher X);\r\n\tWed, 14 Oct 2026 01:00:00 +0000\r\n";
    /// Exchange's own field, which names us as the host it took the mail from.
    const EXCHANGE: &str = "Received: from gw.currawong.example (203.0.113.10) by EXCH01.agency.example\r\n (192.0.2.25) with Microsoft SMTP Server id 15.2; Wed, 14 Oct 2026 01:00:00 +0000\r\n";

    #[test]
    fn loop_counts_only_fields_this_gateway_wrote() {
        let hops = count(&[
            EXCHANGE,
            OURS,
            EXCHANGE,
            OURS,
            "Subject: by gw.currawong.example\r\n",
        ]);
        assert_eq!((hops.own(), hops.total()), (2, 4));
        assert!(!hops.looping());
        assert!(count(&[OURS, OURS, OURS]).looping());
    }

    #[test]
    fn loop_ignores_lookalikes_and_what_the_client_claimed() {
        for field in [
            "Received: from a ([192.0.2.1]) by gw.currawong.example.evil.test with ESMTP\r\n",
            "Received: from by ([192.0.2.1]) by mx.outside.test with ESMTP\r\n",
            "X-Received: from a by gw.currawong.example with ESMTP\r\n",
            "Received: from a ([192.0.2.1]) by\r\n",
            "Received:\r\n",
        ] {
            assert_eq!(count(&[field]).own(), 0, "{field}");
        }
        for field in [
            "received : from a by GW.currawong.EXAMPLE. with ESMTP\r\n",
            "Received: from a ([192.0.2.1])\r\n\tby gw.currawong.example;\r\n\tdate\r\n",
            "Received: by gw.currawong.example with ESMTP; date\r\n",
        ] {
            assert_eq!(count(&[field]).own(), 1, "{field}");
        }
    }

    #[test]
    fn loop_guard_allows_fifty_hops_in_total() {
        let other = "Received: from a by mx.outside.test; date\r\n";
        assert!(!count(&[other; 50]).looping());
        assert!(count(&[other; 51]).looping());
    }

    #[test]
    fn the_client_address_comes_from_the_brackets_not_the_helo() {
        for (value, want) in [
            (
                "from mail.example.net (198.51.100.7) by EXCH01 (10.0.0.5) with SMTP",
                Some("198.51.100.7"),
            ),
            (
                "from 1.2.3.4 ([198.51.100.7]) by gw with ESMTP id 1",
                Some("198.51.100.7"),
            ),
            (
                "from x (1.2.3.4 [198.51.100.7]) by mx.test (Postfix)",
                Some("198.51.100.7"),
            ),
            (
                "from x ([IPv6:2001:db8::7]) by mx.test",
                Some("2001:db8::7"),
            ),
            (
                "from x (::ffff:198.51.100.7) by mx.test",
                Some("198.51.100.7"),
            ),
            ("from [1.2.3.4] by mx.test (10.0.0.1)", None),
            ("by mx.test id 1", None),
            ("", None),
        ] {
            let got = received_from(value).map(|(ip, _)| ip.to_string());
            assert_eq!(got.as_deref(), want, "{value}");
        }
    }
}
