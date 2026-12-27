//! Per-IP and process-wide connection caps. The guard releases the slot on drop.
use currawong_core::telemetry::SMTP_ACTIVE_CONNECTIONS;
use dashmap::DashMap;
use std::{
    net::IpAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

#[derive(Debug)]
pub struct ConnectionLimits {
    max_global: usize,
    max_per_ip: u32,
    global: AtomicUsize,
    per_ip: DashMap<IpAddr, u32>,
}

pub struct ConnGuard {
    limits: Arc<ConnectionLimits>,
    ip: IpAddr,
}

impl ConnectionLimits {
    pub fn new(max_global: usize, max_per_ip: u32) -> Arc<Self> {
        Arc::new(Self {
            max_global,
            max_per_ip,
            global: AtomicUsize::new(0),
            per_ip: DashMap::new(),
        })
    }

    pub fn active(&self) -> usize {
        self.global.load(Ordering::Acquire)
    }

    pub fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        if self.max_global == 0 || self.max_per_ip == 0 {
            return None;
        }
        let global = self.global.fetch_add(1, Ordering::AcqRel);
        if global >= self.max_global {
            self.global.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        let mut over = false;
        self.per_ip
            .entry(ip)
            .and_modify(|count| {
                if *count >= self.max_per_ip {
                    over = true;
                } else {
                    *count += 1;
                }
            })
            .or_insert(1);
        if over {
            self.global.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        metrics::gauge!(SMTP_ACTIVE_CONNECTIONS).increment(1.0);
        Some(ConnGuard {
            limits: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.limits.global.fetch_sub(1, Ordering::AcqRel);
        metrics::gauge!(SMTP_ACTIVE_CONNECTIONS).decrement(1.0);
        if let dashmap::mapref::entry::Entry::Occupied(mut entry) =
            self.limits.per_ip.entry(self.ip)
        {
            let count = entry.get_mut();
            *count = count.saturating_sub(1);
            if *count == 0 {
                entry.remove();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn per_ip_cap_releases_on_drop() {
        let limits = ConnectionLimits::new(10, 1);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let guard = limits.try_acquire(ip).unwrap();
        assert_eq!(limits.active(), 1);
        assert!(limits.try_acquire(ip).is_none());
        drop(guard);
        assert_eq!(limits.active(), 0);
        assert_eq!(limits.per_ip.len(), 0);
        assert!(limits.try_acquire(ip).is_some());
    }

    #[test]
    fn zero_limits_reject_without_leaking_entries() {
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let zero_ip = ConnectionLimits::new(10, 0);
        assert!(zero_ip.try_acquire(ip).is_none());
        assert_eq!(zero_ip.active(), 0);
        assert_eq!(zero_ip.per_ip.len(), 0);

        let zero_global = ConnectionLimits::new(0, 5);
        assert!(zero_global.try_acquire(ip).is_none());
        assert_eq!(zero_global.active(), 0);
        assert_eq!(zero_global.per_ip.len(), 0);
    }

    #[test]
    fn concurrent_acquire_and_drop_never_exceeds_per_ip_or_leaks() {
        let limits = ConnectionLimits::new(64, 2);
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 11));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let limits = Arc::clone(&limits);
                let in_flight = Arc::clone(&in_flight);
                let peak = Arc::clone(&peak);
                scope.spawn(move || {
                    for _ in 0..2000 {
                        if let Some(guard) = limits.try_acquire(ip) {
                            let now = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                            peak.fetch_max(now, Ordering::AcqRel);
                            std::thread::yield_now();
                            in_flight.fetch_sub(1, Ordering::AcqRel);
                            drop(guard);
                        }
                    }
                });
            }
        });
        assert!(peak.load(Ordering::Acquire) <= 2);
        assert_eq!(limits.active(), 0);
        assert_eq!(limits.per_ip.len(), 0);
    }
}
