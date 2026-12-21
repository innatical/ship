//! How innship talks on the terminal. Messages go to stderr and results meant for scripts go to stdout. Colors
//! appear on terminals and in GitHub Actions logs, and never with NO_COLOR or when output is piped.

use std::{
    fmt::{self, Display},
    io::{IsTerminal, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::Duration,
};

pub use anstream::{eprint, eprintln, print};
use anstyle::{AnsiColor, Color, Style};

const GREEN: Style = fg(AnsiColor::Green);
const YELLOW: Style = fg(AnsiColor::Yellow);
const RED: Style = fg(AnsiColor::Red);
const CYAN: Style = fg(AnsiColor::Cyan);
const BOLD: Style = Style::new().bold();
const DIM: Style = Style::new().dimmed();

const fn fg(color: AnsiColor) -> Style {
    Style::new().fg_color(Some(Color::Ansi(color)))
}

/// Turns colors on in GitHub Actions, whose logs show them though they aren't a terminal.
pub fn init() {
    let forced = std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()) && in_github_actions();
    if forced {
        anstream::ColorChoice::AlwaysAnsi.write_global();
    }
}

fn in_github_actions() -> bool {
    std::env::var("GITHUB_ACTIONS").is_ok_and(|v| v == "true")
}

/// Text in a style, which anstream strips again when colors are off.
pub struct Paint<T>(Style, T);

impl<T: Display> Display for Paint<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}{:#}", self.0, self.1, self.0)
    }
}

pub fn bold<T: Display>(text: T) -> Paint<T> {
    Paint(BOLD, text)
}

pub fn dim<T: Display>(text: T) -> Paint<T> {
    Paint(DIM, text)
}

/// Something to look for or type: a path, version, key, channel or command.
pub fn em<T: Display>(text: T) -> Paint<T> {
    Paint(CYAN, text)
}

pub fn green<T: Display>(text: T) -> Paint<T> {
    Paint(GREEN, text)
}

pub fn yellow<T: Display>(text: T) -> Paint<T> {
    Paint(YELLOW, text)
}

pub fn red<T: Display>(text: T) -> Paint<T> {
    Paint(RED, text)
}

/// Something that finished.
pub fn done(message: impl Display) {
    eprintln!("{} {message}", green("✓"));
}

/// Something starting, for the log.
pub fn step(message: impl Display) {
    eprintln!("{} {message}", em("→"));
}

pub fn warn(message: impl Display) {
    eprintln!("{} {message}", Paint(YELLOW.bold(), "warning:"));
    annotate("warning", &message.to_string());
}

pub fn note(message: impl Display) {
    eprintln!("{} {message}", Paint(CYAN.bold(), "note:"));
}

/// Something wrong that doesn't stop the command by itself.
pub fn problem(message: impl Display) {
    eprintln!("{} {message}", red("✗"));
    annotate("error", &message.to_string());
}

/// The start of a block of explanation, such as a plan before "Go ahead?".
pub fn heading(message: impl Display) {
    eprintln!("\n{}", bold(message));
}

pub fn bullet(message: impl Display) {
    eprintln!("  {} {message}", dim("•"));
}

/// What to do next, after a command finished.
pub fn next(message: impl Display) {
    eprintln!("\n{} {message}", Paint(BOLD, "Next:"));
}

/// The error a command failed with, and what caused it, one per line.
pub fn error(error: &anyhow::Error) {
    let mut chain = error.chain();
    let first = chain.next().map(ToString::to_string).unwrap_or_default();
    eprintln!("{} {first}", Paint(RED.bold(), "error:"));
    for cause in chain {
        eprintln!("  {} {cause}", dim("caused by:"));
    }
    annotate("error", &format!("{error:#}"));
}

/// A project's name before a line about it, when a command covers several.
pub fn label(name: &str) -> String {
    format!("{}: ", Paint(BOLD, name))
}

/// A GitHub Actions annotation, which shows the message on the run's summary page. It goes to stderr, so it never
/// mixes with what a command prints for scripts.
fn annotate(level: &str, message: &str) {
    if in_github_actions() {
        let escaped = message.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
        let message = anstream::adapter::strip_str(&escaped).to_string();
        std::eprintln!("::{level} title=innship::{message}");
    }
}

/// A line that spins on a terminal while something slow happens, and is replaced by a ✓ or cleared when it ends.
/// Without a terminal it prints the line once, so logs still show what was happening.
pub struct Spinner {
    running: Option<(Arc<AtomicBool>, JoinHandle<()>)>,
}

impl Spinner {
    pub fn start(message: impl Display) -> Self {
        let message = message.to_string();
        if !std::io::stderr().is_terminal() {
            step(&message);
            return Self { running: None };
        }
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (stop, message) = (stop.clone(), message.clone());
            std::thread::spawn(move || {
                let frames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
                for frame in frames.iter().cycle() {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    eprint!("\r\x1b[2K{} {message}", em(frame));
                    std::io::stderr().flush().ok();
                    std::thread::sleep(Duration::from_millis(80));
                }
            })
        };
        Self {
            running: Some((stop, thread)),
        }
    }

    /// Stops spinning and leaves `message` with a ✓.
    pub fn done(mut self, message: impl Display) {
        self.clear();
        done(message);
    }

    fn clear(&mut self) {
        if let Some((stop, thread)) = self.running.take() {
            stop.store(true, Ordering::Relaxed);
            let _ = thread.join();
            eprint!("\r\x1b[2K");
            std::io::stderr().flush().ok();
        }
    }
}

impl Drop for Spinner {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Runs `work` behind a spinner, leaving `finished` with a ✓ when it works.
pub fn spin<T>(message: impl Display, finished: impl Display, work: impl FnOnce() -> anyhow::Result<T>) -> anyhow::Result<T> {
    let spinner = Spinner::start(message);
    let result = work();
    if result.is_ok() {
        spinner.done(finished);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paints_and_strips() {
        let painted = format!("{} {}", green("✓"), em("1.2.3"));
        assert!(painted.contains("\x1b[32m✓\x1b[0m"), "{painted:?}");
        assert_eq!(anstream::adapter::strip_str(&painted).to_string(), "✓ 1.2.3");
    }
}
