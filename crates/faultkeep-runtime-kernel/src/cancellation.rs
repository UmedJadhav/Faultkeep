//! Hierarchical, wakeable cancellation.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::task::{Context, Poll, Waker};

/// A node in a bounded cancellation tree.
#[derive(Clone)]
pub struct CancellationToken {
    inner: Arc<Node>,
}

struct Node {
    cancelled: AtomicBool,
    max_children: usize,
    children: Mutex<Vec<Weak<Node>>>,
    waiters: Mutex<Vec<Waker>>,
}

impl CancellationToken {
    /// Creates a root token with a limit on each node's live children.
    pub fn new(max_children: usize) -> Result<Self, CancellationError> {
        if max_children == 0 {
            return Err(CancellationError::InvalidCapacity);
        }
        Ok(Self {
            inner: Arc::new(Node {
                cancelled: AtomicBool::new(false),
                max_children,
                children: Mutex::new(Vec::new()),
                waiters: Mutex::new(Vec::new()),
            }),
        })
    }

    /// Creates a child cancelled when either it or an ancestor is cancelled.
    pub fn child(&self) -> Result<Self, CancellationError> {
        let mut children = lock(&self.inner.children);
        children.retain(|child| child.strong_count() != 0);
        if children.len() == self.inner.max_children {
            return Err(CancellationError::Full);
        }
        let child = Self::new(self.inner.max_children)?;
        if self.is_cancelled() {
            child.cancel();
        }
        children.push(Arc::downgrade(&child.inner));
        Ok(child)
    }

    /// Cancels this token and all live descendants. Repeated calls are harmless.
    pub fn cancel(&self) {
        cancel_node(&self.inner);
    }

    /// Reports whether cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::Acquire)
    }

    /// Returns a future completed by cancellation.
    pub fn cancelled(&self) -> Cancelled {
        Cancelled {
            token: self.clone(),
            registered: None,
        }
    }
}

fn cancel_node(node: &Arc<Node>) {
    if node.cancelled.swap(true, Ordering::AcqRel) {
        return;
    }
    let waiters = std::mem::take(&mut *lock(&node.waiters));
    let children: Vec<_> = lock(&node.children)
        .iter()
        .filter_map(Weak::upgrade)
        .collect();
    for waiter in waiters {
        waiter.wake();
    }
    for child in children {
        cancel_node(&child);
    }
}

/// Future returned by [`CancellationToken::cancelled`].
pub struct Cancelled {
    token: CancellationToken,
    registered: Option<Waker>,
}

impl Future for Cancelled {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.token.is_cancelled() {
            return Poll::Ready(());
        }
        if self
            .registered
            .as_ref()
            .is_none_or(|waker| !waker.will_wake(cx.waker()))
        {
            if let Some(previous) = self.registered.take() {
                lock(&self.token.inner.waiters).retain(|waker| !waker.will_wake(&previous));
            }
            lock(&self.token.inner.waiters).push(cx.waker().clone());
            self.registered = Some(cx.waker().clone());
        }
        if self.token.is_cancelled() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Drop for Cancelled {
    fn drop(&mut self) {
        if let Some(waker) = self.registered.take() {
            lock(&self.token.inner.waiters).retain(|waiter| !waiter.will_wake(&waker));
        }
    }
}

/// Cancellation tree construction errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancellationError {
    /// A zero child capacity is invalid.
    InvalidCapacity,
    /// The parent already has the configured number of live children.
    Full,
}

impl std::fmt::Display for CancellationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl std::error::Error for CancellationError {}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
