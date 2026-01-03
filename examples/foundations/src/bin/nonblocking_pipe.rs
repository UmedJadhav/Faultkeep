//! Demonstrates partial progress and capacity exhaustion on a nonblocking pipe.

#[cfg(target_os = "linux")]
mod linux {
    use rustix::{
        io::{Errno, read, write},
        pipe::{PipeFlags, fcntl_getpipe_size, pipe_with},
    };
    use std::io;

    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        let (reader, writer) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK)?;
        let capacity = fcntl_getpipe_size(&writer)?;
        let payload_length = capacity
            .checked_mul(2)
            .ok_or_else(|| io::Error::other("pipe payload size overflowed"))?;
        let payload = vec![0x5a_u8; payload_length];
        let mut total_written = 0_usize;
        let mut partial_write = None;

        loop {
            match write(&writer, &payload) {
                Ok(written) => {
                    total_written = total_written
                        .checked_add(written)
                        .ok_or_else(|| io::Error::other("pipe byte counter overflowed"))?;
                    if written < payload.len() {
                        partial_write = Some(written);
                    }
                }
                Err(Errno::AGAIN) => break,
                Err(error) => return Err(error.into()),
            }
        }

        let partial_write = partial_write
            .ok_or_else(|| io::Error::other("oversized nonblocking write was not partial"))?;

        let mut drained = [0_u8; 4096];
        let drained = read(&reader, &mut drained)?;
        let resumed = write(&writer, &payload).or_else(|error| {
            if error == Errno::AGAIN {
                Ok(0)
            } else {
                Err(error)
            }
        })?;

        println!(
            "capacity={capacity} filled_bytes={total_written} eagain=true first_partial={partial_write} drained={drained} resumed={resumed}"
        );
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux::run()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("this observation lab requires Linux");
}
