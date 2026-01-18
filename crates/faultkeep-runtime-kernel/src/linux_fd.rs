//! Linux file-descriptor ownership and readiness primitives.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{Errno, FdFlags, fcntl_dupfd_cloexec, fcntl_getfd, fcntl_setfd, read, write};

/// The recoverable condition reported by a nonblocking descriptor operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryReason {
    /// The operation was interrupted by a signal before making progress.
    Interrupted,
    /// The descriptor cannot make progress without first becoming ready.
    WouldBlock,
}

/// The result of one nonblocking read attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadAttempt {
    /// Bytes were copied into the supplied buffer.
    Progress(usize),
    /// The peer performed an orderly shutdown.
    EndOfFile,
    /// The operation may be attempted again for the stated reason.
    Retry(RetryReason),
}

/// The result of one nonblocking write attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteAttempt {
    /// Bytes were copied from the supplied buffer. This may be less than its length.
    Progress(usize),
    /// The operation may be attempted again for the stated reason.
    Retry(RetryReason),
}

/// Classifies retryable descriptor errors without conflating signal interruption and readiness.
#[must_use]
pub fn retry_reason(error: Errno) -> Option<RetryReason> {
    if error == Errno::INTR {
        Some(RetryReason::Interrupted)
    } else if error == Errno::AGAIN {
        Some(RetryReason::WouldBlock)
    } else {
        None
    }
}

/// A uniquely owned descriptor configured as nonblocking and close-on-exec.
#[derive(Debug)]
pub struct NonblockingFd {
    inner: OwnedFd,
}

impl NonblockingFd {
    /// Takes ownership and applies the required descriptor flags while preserving existing flags.
    pub fn new(inner: OwnedFd) -> Result<Self, Errno> {
        let status = fcntl_getfl(&inner)?;
        fcntl_setfl(&inner, status | OFlags::NONBLOCK)?;
        let descriptor = fcntl_getfd(&inner)?;
        fcntl_setfd(&inner, descriptor | FdFlags::CLOEXEC)?;
        Ok(Self { inner })
    }

    /// Duplicates this descriptor with close-on-exec applied atomically.
    pub fn try_clone(&self) -> Result<Self, Errno> {
        Self::new(fcntl_dupfd_cloexec(&self.inner, 0)?)
    }

    /// Returns the owned descriptor.
    #[must_use]
    pub fn into_inner(self) -> OwnedFd {
        self.inner
    }

    /// Reports whether both required flags are currently applied.
    pub fn has_required_flags(&self) -> Result<bool, Errno> {
        Ok(fcntl_getfl(&self.inner)?.contains(OFlags::NONBLOCK)
            && fcntl_getfd(&self.inner)?.contains(FdFlags::CLOEXEC))
    }
}

impl AsFd for NonblockingFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.as_fd()
    }
}

/// Performs one read without hiding interruption, readiness, EOF, or partial progress.
pub fn read_once(fd: impl AsFd, buffer: &mut [u8]) -> Result<ReadAttempt, Errno> {
    match read(fd, buffer) {
        Ok(0) => Ok(ReadAttempt::EndOfFile),
        Ok(bytes) => Ok(ReadAttempt::Progress(bytes)),
        Err(error) => {
            retry_reason(error).map_or(Err(error), |reason| Ok(ReadAttempt::Retry(reason)))
        }
    }
}

/// Performs one write without hiding interruption, readiness, or partial progress.
pub fn write_once(fd: impl AsFd, buffer: &[u8]) -> Result<WriteAttempt, Errno> {
    match write(fd, buffer) {
        Ok(bytes) => Ok(WriteAttempt::Progress(bytes)),
        Err(error) => {
            retry_reason(error).map_or(Err(error), |reason| Ok(WriteAttempt::Retry(reason)))
        }
    }
}
