//! Which of an Exchange route's servers to try first. New messages are spread
//! over the servers; every server is still tried before a message defers.
use dashmap::DashMap;
use std::time::Duration;
use tokio::time::Instant;

/// How long a server that failed a session is tried after the others.
pub const FAILED_LAST_FOR: Duration = Duration::from_secs(60);

/// Holds one entry per configured domain and server.
#[derive(Default)]
pub struct HostRotation {
    turns: DashMap<String, usize>,
    failed: DashMap<String, Instant>,
}

impl HostRotation {
    /// The order to try `hosts` in for the next message to `domain`: each
    /// server in turn, then any that failed in the last minute.
    pub fn order<T>(&self, domain: &str, hosts: Vec<T>, name: impl Fn(&T) -> String) -> Vec<T> {
        let turn = {
            let mut turn = self.turns.entry(domain.to_string()).or_insert(0);
            let this = *turn;
            *turn = this.wrapping_add(1);
            this
        };
        let (mut up, mut down): (Vec<T>, Vec<T>) = hosts
            .into_iter()
            .partition(|host| !self.failed_recently(&name(host)));
        for group in [&mut up, &mut down] {
            if !group.is_empty() {
                let by = turn % group.len();
                group.rotate_left(by);
            }
        }
        up.append(&mut down);
        up
    }

    pub fn record(&self, host: &str, ok: bool) {
        if ok {
            self.failed.remove(host);
        } else {
            self.failed.insert(host.to_string(), Instant::now());
        }
    }

    fn failed_recently(&self, host: &str) -> bool {
        self.failed
            .get(host)
            .is_some_and(|at| at.elapsed() < FAILED_LAST_FOR)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn order(rotation: &HostRotation) -> String {
        rotation
            .order("a.example", vec!["a", "b", "c"], |host| host.to_string())
            .concat()
    }

    #[tokio::test(start_paused = true)]
    async fn servers_take_turns_and_a_failed_one_goes_last_for_a_while() {
        let rotation = HostRotation::default();
        let turns: Vec<String> = (0..4).map(|_| order(&rotation)).collect();
        assert_eq!(turns, ["abc", "bca", "cab", "abc"]);
        // The servers left share the load evenly, and the failed one is
        // still there to fall back on.
        rotation.record("b", false);
        let turns: Vec<String> = (0..4).map(|_| order(&rotation)).collect();
        assert_eq!(turns, ["acb", "cab", "acb", "cab"]);
        tokio::time::advance(FAILED_LAST_FOR).await;
        assert_eq!(order(&rotation), "cab");
        assert_eq!(order(&rotation), "abc");
        // A success brings it back at once.
        rotation.record("a", false);
        assert_eq!(order(&rotation), "bca");
        rotation.record("a", true);
        assert_eq!(order(&rotation), "cab");
        for host in ["a", "b", "c"] {
            rotation.record(host, false);
        }
        assert_eq!(order(&rotation).len(), 3);
    }
}
