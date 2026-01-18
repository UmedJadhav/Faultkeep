//! Process-isolated Linux descriptor lifecycle test.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::fd::AsRawFd;

use faultkeep_runtime_kernel::linux_fd::EventNotifier;

#[test]
fn owned_descriptors_return_to_the_process_baseline() {
    let before = descriptor_count();
    for _ in 0..4_096 {
        let notifier = EventNotifier::new().expect("create notifier");
        let raw = notifier.as_fd().as_raw_fd();
        assert!(fs::metadata(format!("/proc/self/fd/{raw}")).is_ok());
        drop(notifier);
        assert!(fs::metadata(format!("/proc/self/fd/{raw}")).is_err());
    }
    assert_eq!(descriptor_count(), before);
}

fn descriptor_count() -> usize {
    fs::read_dir("/proc/self/fd")
        .expect("read process descriptors")
        .count()
}
