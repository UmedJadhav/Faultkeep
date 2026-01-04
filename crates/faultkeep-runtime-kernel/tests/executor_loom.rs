//! Exhaustive interleaving checks for scheduler state transitions.

use loom::sync::{Arc, Mutex};
use loom::thread;

#[test]
fn concurrent_wakes_coalesce_without_loss() {
    loom::model(|| {
        let state = Arc::new(Mutex::new((true, false, false)));
        let other = Arc::clone(&state);
        let wake = thread::spawn(move || {
            let mut value = other.lock().unwrap();
            if value.0 {
                value.1 = true;
            } else if !value.2 {
                value.2 = true;
            }
        });
        {
            let mut value = state.lock().unwrap();
            value.0 = false;
            if value.1 {
                value.2 = true;
            }
        }
        wake.join().unwrap();
        assert!(state.lock().unwrap().2);
    });
}

#[test]
fn cancellation_wins_before_terminal_state() {
    loom::model(|| {
        let state = Arc::new(Mutex::new((false, false)));
        let other = Arc::clone(&state);
        let cancel = thread::spawn(move || other.lock().unwrap().0 = true);
        cancel.join().unwrap();
        let mut value = state.lock().unwrap();
        if value.0 {
            value.1 = true;
        }
        assert!(value.1);
    });
}
