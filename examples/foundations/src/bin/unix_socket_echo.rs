//! Runs a Unix-domain socket echo exchange and exposes its socket path.

#[cfg(unix)]
mod unix {
    use std::{
        env, fs,
        io::{self, Read, Write},
        os::unix::net::{UnixListener, UnixStream},
        path::{Path, PathBuf},
        process, thread,
        time::Duration,
    };

    struct SocketFile(PathBuf);

    impl SocketFile {
        fn create() -> Self {
            Self(env::temp_dir().join(format!("faultkeep-echo-{}.sock", process::id())))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for SocketFile {
        fn drop(&mut self) {
            if let Err(error) = fs::remove_file(&self.0)
                && error.kind() != io::ErrorKind::NotFound
            {
                eprintln!("failed to remove {}: {error}", self.0.display());
            }
        }
    }

    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        let hold = hold_duration()?;
        let socket = SocketFile::create();
        let listener = UnixListener::bind(socket.path())?;
        println!("socket={}", socket.path().display());
        println!("inspect with: ss -xl | grep -- {}", socket.path().display());

        let server = thread::spawn(move || -> io::Result<()> {
            let (mut stream, _) = listener.accept()?;
            let mut request = [0_u8; 4];
            stream.read_exact(&mut request)?;
            stream.write_all(&request)
        });

        let mut client = UnixStream::connect(socket.path())?;
        client.write_all(b"ping")?;
        let mut response = [0_u8; 4];
        client.read_exact(&mut response)?;
        server
            .join()
            .map_err(|_| io::Error::other("socket server thread panicked"))??;

        println!("echo={}", String::from_utf8_lossy(&response));
        if !hold.is_zero() {
            println!("holding socket for {} ms", hold.as_millis());
            thread::sleep(hold);
        }
        Ok(())
    }

    fn hold_duration() -> Result<Duration, Box<dyn std::error::Error>> {
        let mut arguments = env::args().skip(1);
        let Some(flag) = arguments.next() else {
            return Ok(Duration::from_secs(5));
        };
        if flag != "--hold-ms" {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "expected --hold-ms").into());
        }
        let value = arguments
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing hold duration"))?;
        Ok(Duration::from_millis(value.parse()?))
    }
}

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    unix::run()
}

#[cfg(not(unix))]
fn main() {
    println!("this observation lab requires a Unix host");
}
