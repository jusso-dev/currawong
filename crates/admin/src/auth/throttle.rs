//! Failed sign-in counters, per client address and per account.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_FAILURES: u32 = 10;
const WINDOW: Duration = Duration::from_secs(15 * 60);
/// When full, expired entries go first; if that is not enough, new keys are
/// refused rather than letting an attacker push out a counter.
const MAX_KEYS: usize = 50_000;

#[derive(Default)]
pub struct Throttle {
    failures: Mutex<HashMap<String, (u32, Instant)>>,
}

impl Throttle {
    pub fn locked(&self, ip: IpAddr, account: &str) -> bool {
        let map = self.failures.lock().unwrap_or_else(|err| err.into_inner());
        [ip_key(ip), account_key(account)].iter().any(|key| {
            map.get(key)
                .is_some_and(|(count, since)| *count >= MAX_FAILURES && since.elapsed() < WINDOW)
        }) || map.len() >= MAX_KEYS
    }

    pub fn failed(&self, ip: IpAddr, account: &str) {
        let mut map = self.failures.lock().unwrap_or_else(|err| err.into_inner());
        if map.len() + 2 > MAX_KEYS {
            map.retain(|_, (_, since)| since.elapsed() < WINDOW);
        }
        for key in [ip_key(ip), account_key(account)] {
            let entry = map.entry(key).or_insert((0, Instant::now()));
            if entry.1.elapsed() >= WINDOW {
                *entry = (0, Instant::now());
            }
            entry.0 = entry.0.saturating_add(1);
        }
    }

    pub fn succeeded(&self, ip: IpAddr, account: &str) {
        let mut map = self.failures.lock().unwrap_or_else(|err| err.into_inner());
        map.remove(&ip_key(ip));
        map.remove(&account_key(account));
    }
}

/// One host can hold a whole IPv6 /64, so it counts as one client.
fn ip_key(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => format!("ip:{v4}"),
        IpAddr::V6(v6) => {
            let net = Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX));
            format!("ip:{net}/64")
        }
    }
}

fn account_key(account: &str) -> String {
    format!("user:{}", account.trim().to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_failures_lock_the_address_and_the_account() {
        let throttle = Throttle::default();
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(!throttle.locked(ip, "sam@a.example"));
            throttle.failed(ip, "Sam@a.example");
        }
        assert!(throttle.locked("2001:db8::ffff".parse().unwrap(), "other@a.example"));
        assert!(throttle.locked("192.0.2.1".parse().unwrap(), "sam@A.example"));
        assert!(!throttle.locked("192.0.2.1".parse().unwrap(), "other@a.example"));
        throttle.succeeded(ip, "sam@a.example");
        assert!(!throttle.locked(ip, "sam@a.example"));
    }
}
