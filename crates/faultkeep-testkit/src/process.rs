//! Scripted child processes for deterministic process-lifecycle tests.

use std::{
    ffi::{OsStr, OsString},
    io,
    path::PathBuf,
    process::{Child, Command, Stdio},
};

/// One action performed by the scripted child helper.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChildAction {
    /// Writes text to standard output.
    Stdout(String),
    /// Writes text to standard error.
    Stderr(String),
    /// Reads one line from standard input and echoes it to standard output.
    ReadLine,
    /// Exits immediately with the supplied status code.
    Exit(u8),
}

/// Builder for a deterministic helper process.
#[derive(Clone, Debug)]
pub struct ScriptedChild {
    executable: PathBuf,
    actions: Vec<ChildAction>,
}

impl ScriptedChild {
    /// Creates a child script using the supplied helper executable.
    #[must_use]
    pub fn new(executable: impl Into<PathBuf>) -> Self {
        Self {
            executable: executable.into(),
            actions: Vec::new(),
        }
    }

    /// Appends an action.
    #[must_use]
    pub fn action(mut self, action: ChildAction) -> Self {
        self.actions.push(action);
        self
    }

    /// Spawns the helper with piped standard streams.
    ///
    /// # Errors
    ///
    /// Returns an error if the process cannot be spawned.
    pub fn spawn(&self) -> io::Result<Child> {
        let mut command = Command::new(&self.executable);
        for action in &self.actions {
            match action {
                ChildAction::Stdout(value) => {
                    command.args([OsStr::new("--stdout"), value.as_ref()])
                }
                ChildAction::Stderr(value) => {
                    command.args([OsStr::new("--stderr"), value.as_ref()])
                }
                ChildAction::ReadLine => command.arg("--read-line"),
                ChildAction::Exit(code) => {
                    command.args([OsString::from("--exit"), OsString::from(code.to_string())])
                }
            };
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
    }
}

/// Executes encoded child actions and returns the requested exit code.
///
/// This is public so the workspace helper binary can delegate protocol parsing
/// to the library; callers should normally use [`ScriptedChild`].
///
/// # Errors
///
/// Returns an error for malformed arguments or standard-stream failures.
#[doc(hidden)]
pub fn run_script(arguments: impl IntoIterator<Item = OsString>) -> io::Result<u8> {
    use std::io::{BufRead, Write};

    let mut arguments = arguments.into_iter();
    let mut exit_code = 0_u8;
    while let Some(action) = arguments.next() {
        match action.to_str() {
            Some("--stdout") => {
                let value = required_value(&mut arguments, "--stdout")?;
                writeln!(io::stdout().lock(), "{}", value.to_string_lossy())?;
            }
            Some("--stderr") => {
                let value = required_value(&mut arguments, "--stderr")?;
                writeln!(io::stderr().lock(), "{}", value.to_string_lossy())?;
            }
            Some("--read-line") => {
                let mut line = String::new();
                io::stdin().lock().read_line(&mut line)?;
                write!(io::stdout().lock(), "stdin:{line}")?;
            }
            Some("--exit") => {
                let value = required_value(&mut arguments, "--exit")?;
                exit_code = value
                    .to_str()
                    .ok_or_else(|| invalid_input("exit code is not UTF-8"))?
                    .parse()
                    .map_err(|_| invalid_input("exit code is not an unsigned byte"))?;
            }
            _ => return Err(invalid_input("unknown scripted child action")),
        }
    }
    Ok(exit_code)
}

fn required_value(
    arguments: &mut impl Iterator<Item = OsString>,
    action: &str,
) -> io::Result<OsString> {
    arguments
        .next()
        .ok_or_else(|| invalid_input(&format!("missing value for {action}")))
}

fn invalid_input(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
