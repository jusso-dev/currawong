//! Failed sign-in counters, per client address and per account. An attempt is
//! counted before it is checked, so a burst of requests, or a client that
//! hangs up while its password is being checked, gets no more tries than one
//! that waits.
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::Mutex,
    time::{Duration, Instant},
};

const MAX_ATTEMPTS: u32 = 10;
const WINDOW: Duration = Duration::from_secs(15 * 60);
/// Wrong authenticator codes for one account in a day. Whoever types them
/// knows the password, so this is lower than what the window above allows.
const MAX_CODES: u32 = 20;
const CODE_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// When full, the counters that matter least make room.
const MAX_KEYS: usize = 50_000;

/// Hashed, so that a long address costs no more memory than a short one.
type Key = [u8; 32];

struct Counter {
    count: u32,
    since: Instant,
    window: Duration,
}

impl Counter {
    fn over(&self) -> bool {
        self.since.elapsed() >= self.window
    }
}

#[derive(Default)]
pub struct Throttle {
    counters: Mutex<HashMap<Key, Counter>>,
}

impl Throttle {
    /// Count a password attempt from `ip` on `account`. False when either has
    /// had too many: do not check the password then.
    pub fn attempt(&self, ip: IpAddr, account: &str) -> bool {
        self.count(&[ip_key(ip), account_key(account)], MAX_ATTEMPTS, WINDOW)
    }

    /// As [`Self::attempt`], for somebody who is signed in and gives their
    /// password again.
    pub fn attempt_own(&self, account: &str) -> bool {
        self.count(&[account_key(account)], MAX_ATTEMPTS, WINDOW)
    }

    /// Count an authenticator code for `account`.
    pub fn attempt_code(&self, account: &str) -> bool {
        self.count(&[code_key(account)], MAX_CODES, CODE_WINDOW)
    }

    /// The password was right, so it was not a guess.
    pub fn succeeded(&self, ip: IpAddr, account: &str) {
        self.forget(&[ip_key(ip), account_key(account)]);
    }

    pub fn succeeded_own(&self, account: &str) {
        self.forget(&[account_key(account)]);
    }

    /// The code was right, or an administrator reset the account.
    pub fn code_succeeded(&self, account: &str) {
        self.forget(&[code_key(account)]);
    }

    fn count(&self, keys: &[Key], most: u32, window: Duration) -> bool {
        let mut map = self.counters.lock().unwrap_or_else(|err| err.into_inner());
        let full = |map: &HashMap<Key, Counter>, key: &Key| {
            map.get(key).is_some_and(|c| !c.over() && c.count >= most)
        };
        if keys.iter().any(|key| full(&map, key)) {
            return false;
        }
        for key in keys {
            if map.len() >= MAX_KEYS && !map.contains_key(key) {
                make_room(&mut map);
            }
            let counter = map.entry(*key).or_insert_with(|| Counter {
                count: 0,
                since: Instant::now(),
                window,
            });
            if counter.over() {
                (counter.count, counter.since) = (0, Instant::now());
            }
            counter.count = counter.count.saturating_add(1);
        }
        true
    }

    fn forget(&self, keys: &[Key]) {
        let mut map = self.counters.lock().unwrap_or_else(|err| err.into_inner());
        for key in keys {
            map.remove(key);
        }
    }
}

/// Drop what has expired, else the tenth with the fewest attempts. Nobody is
/// refused because the table is full: that would lock everyone out.
fn make_room(map: &mut HashMap<Key, Counter>) {
    map.retain(|_, counter| !counter.over());
    if map.len() < MAX_KEYS {
        return;
    }
    let mut counts: Vec<(u32, std::cmp::Reverse<Duration>, Key)> = map
        .iter()
        .map(|(key, c)| (c.count, std::cmp::Reverse(c.since.elapsed()), *key))
        .collect();
    counts.sort_unstable();
    for (_, _, key) in counts.into_iter().take(MAX_KEYS / 10) {
        map.remove(&key);
    }
}

fn key(kind: &str, value: &str) -> Key {
    Sha256::digest(format!("{kind}:{value}")).into()
}

/// One host can hold a whole IPv6 /64, so it counts as one client.
fn ip_key(ip: IpAddr) -> Key {
    match ip.to_canonical() {
        IpAddr::V4(v4) => key("ip", &v4.to_string()),
        IpAddr::V6(v6) => {
            let net = Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX));
            key("ip", &net.to_string())
        }
    }
}

fn account_key(account: &str) -> Key {
    key("user", &account.trim().to_lowercase())
}

fn code_key(account: &str) -> Key {
    key("code", &account.trim().to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_attempts_lock_the_address_and_the_account() {
        let throttle = Throttle::default();
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        for _ in 0..MAX_ATTEMPTS {
            assert!(throttle.attempt(ip, "Sam@a.example"));
        }
        let elsewhere: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(!throttle.attempt("2001:db8::ffff".parse().unwrap(), "other@a.example"));
        assert!(!throttle.attempt(elsewhere, "sam@A.example"));
        assert!(!throttle.attempt_own("sam@a.example"));
        assert!(throttle.attempt(elsewhere, "other@a.example"));
        throttle.succeeded(ip, "sam@a.example");
        assert!(throttle.attempt(ip, "sam@a.example"));
    }

    #[test]
    fn codes_have_a_limit_of_their_own_that_a_right_password_does_not_lift() {
        let throttle = Throttle::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..MAX_CODES {
            assert!(throttle.attempt_code("sam@a.example"));
            throttle.succeeded(ip, "sam@a.example");
        }
        assert!(!throttle.attempt_code("sam@a.example"));
        throttle.code_succeeded("sam@a.example");
        assert!(throttle.attempt_code("sam@a.example"));
    }

    #[test]
    fn a_full_table_locks_nobody_out_and_keeps_the_worst_offenders() {
        let throttle = Throttle::default();
        let bad: IpAddr = "192.0.2.66".parse().unwrap();
        while throttle.attempt(bad, "sam@a.example") {}
        for n in 0..MAX_KEYS as u32 {
            let ip = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n));
            assert!(throttle.attempt(ip, &format!("u{n}@b.example")), "{n}");
        }
        assert!(throttle.counters.lock().unwrap().len() <= MAX_KEYS);
        assert!(!throttle.attempt(bad, "kim@a.example"));
        assert!(!throttle.attempt("192.0.2.9".parse().unwrap(), "sam@a.example"));
    }
}
