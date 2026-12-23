//! Questions on the terminal. Everything here refuses to wait for an answer when nobody is there to give one.

use std::io::{BufRead, Write};

use anyhow::{Context, Result, bail};
pub use innterm::prompt::{hidden, interactive};
use innterm::ratatui::{crossterm::terminal, text::Line};

use crate::ui::{self, eprint, eprintln};

/// Asks a yes or no question. `yes` answers it without asking, as `--yes` does.
pub fn confirm(question: &str, yes: bool) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    if !interactive() {
        bail!("{question} Pass --yes to answer yes without being asked.");
    }
    innterm::prompt::confirm(question, false)
}

/// Asks for a line of text, offering `default` when there is one.
pub fn ask(question: &str, default: Option<&str>) -> Result<String> {
    if !interactive() {
        bail!("{question} Set it in innship.toml or pass it as a flag.");
    }
    innterm::prompt::ask(question, default)
}

/// Asks for one of `options`, each a value and what it means. The first is the default.
pub fn choose(question: &str, options: &[(&str, &str)]) -> Result<String> {
    if !interactive() {
        let values: Vec<&str> = options.iter().map(|(value, _)| *value).collect();
        bail!("{question} Choose one of {} in innship.toml or with a flag.", values.join(", "));
    }
    let picked = innterm::prompt::choose(question, options)?;
    Ok(options[picked].0.to_owned())
}

/// Waits for Enter after showing what to do.
pub fn wait(instructions: &str) -> Result<()> {
    if !interactive() {
        bail!("{instructions}\ninnship can't wait for this without a terminal.");
    }
    eprintln!("{instructions}");
    wait_for_enter("Press Enter once it's done.")
}

/// Shows a secret until Enter is pressed, then clears it from the screen.
pub fn show_secret(instructions: &str, secret: &str) -> Result<()> {
    if !interactive() {
        bail!("{instructions}\ninnship won't print a secret without a terminal.");
    }
    let hint = "Press Enter once it's stored.";
    eprintln!("{instructions}\n\n    {}\n", ui::bold(secret));
    wait_for_enter(hint)?;
    erase(&format!("\n    {secret}\n\n{hint} "));
    Ok(())
}

/// Clears what was just printed, given as plain text, from the screen.
pub fn erase(printed: &str) {
    let columns = terminal::size().map_or(80, |(columns, _)| columns);
    // ui's eprint drops this with NO_COLOR, which would leave the text on the screen.
    std::eprint!("\x1b[{}A\r\x1b[J", rows(printed, columns.into()));
}

fn rows(text: &str, columns: usize) -> usize {
    text.lines()
        .map(|line| Line::raw(line).width().div_ceil(columns.max(1)).max(1))
        .sum()
}

fn wait_for_enter(hint: &str) -> Result<()> {
    eprint!("{} ", ui::dim(hint));
    std::io::stderr().flush().ok();
    std::io::stdin()
        .lock()
        .read_line(&mut String::new())
        .context("couldn't read from the terminal")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::rows;

    #[test]
    fn counts_wrapped_rows() {
        assert_eq!(rows("\n    secret\n\nPress Enter ", 80), 4);
        assert_eq!(rows("1234567890\n12345678901\n", 10), 3);
    }
}
