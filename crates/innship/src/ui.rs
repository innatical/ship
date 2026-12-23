//! How innship talks on the terminal, on top of innterm.

use std::fmt::Display;

pub use innterm::{
    Progress, accent as em, bold, bullet, dim, done, eprint, eprintln, error, heading, init, next, note, print, problem, red, step, styles,
    warn, yellow,
};

/// A project's name before a line about it, when a command covers several.
pub fn label(name: &str) -> String {
    format!("{}: ", bold(name))
}

/// Shows `message` as progress while `work` runs, leaving `finished` with a ✓ when it works.
pub fn spin<T>(message: impl Display, finished: impl Display, work: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    let progress = Progress::start(message);
    let result = work();
    if result.is_ok() {
        progress.done(finished);
    }
    result
}
