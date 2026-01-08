//! Exhaustive model for the wake-before-park scheduling flag.

use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use loom::thread;

#[test]
fn concurrent_wakes_publish_at_least_one_ready_notification() {
    loom::model(|| {
        let queued = Arc::new(AtomicBool::new(false));
        let notifications = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();
        for _ in 0..2 {
            let queued = queued.clone();
            let notifications = notifications.clone();
            threads.push(thread::spawn(move || {
                if !queued.swap(true, Ordering::AcqRel) {
                    notifications.fetch_add(1, Ordering::Release);
                }
            }));
        }
        for thread in threads {
            thread.join().unwrap();
        }
        assert!(queued.load(Ordering::Acquire));
        assert_eq!(notifications.load(Ordering::Acquire), 1);
    });
}
