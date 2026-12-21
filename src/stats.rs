//! Live traffic counters shared between the proxy listeners and the dashboard.

use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct Traffic {
    pub up: AtomicU64,
    pub down: AtomicU64,
    pub active: AtomicU64,
    pub total: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct TrafficSnapshot {
    pub up: u64,
    pub down: u64,
    pub active: u64,
    pub total: u64,
}

impl Traffic {
    pub fn add_up(&self, n: u64) {
        self.up.fetch_add(n, Ordering::Relaxed);
    }
    pub fn add_down(&self, n: u64) {
        self.down.fetch_add(n, Ordering::Relaxed);
    }
    pub fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            up: self.up.load(Ordering::Relaxed),
            down: self.down.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
            total: self.total.load(Ordering::Relaxed),
        }
    }
}

/// Decrements the active-connections counter when dropped.
pub struct ActiveGuard<'a>(&'a Traffic);

impl<'a> ActiveGuard<'a> {
    pub fn new(traffic: &'a Traffic) -> Self {
        traffic.active.fetch_add(1, Ordering::Relaxed);
        traffic.total.fetch_add(1, Ordering::Relaxed);
        Self(traffic)
    }
}

impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}
