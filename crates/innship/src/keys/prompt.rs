//! Questions on the terminal. Everything here refuses to wait for an answer when nobody is there to give one.

use std::io::{BufRead, IsTerminal, Write};

use anyhow::{Context, Result, bail};

use crate::ui::{self, eprint, eprintln};

/// Whether someone can answer questions.
pub fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Asks a yes or no question. `yes` answers it without asking, as `--yes` does.
pub fn confirm(question: &str, yes: bool) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    if !interactive() {
        bail!("{question} Pass --yes to answer yes without being asked.");
    }
    eprint!("{} {} ", ui::bold(question), ui::dim("[y/N]"));
    Ok(read_line()?.trim().eq_ignore_ascii_case("y"))
}

/// Asks for a line of text, offering `default` when there is one.
pub fn ask(question: &str, default: Option<&str>) -> Result<String> {
    if !interactive() {
        bail!("{question} Set it in innship.toml or pass it as a flag.");
    }
    loop {
        match default {
            Some(default) if !default.is_empty() => eprint!("{} {} ", ui::bold(question), ui::dim(format!("[{default}]"))),
            _ => eprint!("{} ", ui::bold(question)),
        }
        let answer = read_line()?.trim().to_owned();
        match (answer.is_empty(), default) {
            (false, _) => return Ok(answer),
            (true, Some(default)) => return Ok(default.to_owned()),
            (true, None) => eprintln!("{}", ui::yellow("This one needs an answer.")),
        }
    }
}

/// Asks for one of `options`, each a value and what it means. The first is the default.
pub fn choose(question: &str, options: &[(&str, &str)]) -> Result<String> {
    if !interactive() {
        let values: Vec<&str> = options.iter().map(|(value, _)| *value).collect();
        bail!("{question} Choose one of {} in innship.toml or with a flag.", values.join(", "));
    }
    eprintln!("{}", ui::bold(question));
    for (number, (value, meaning)) in options.iter().enumerate() {
        eprintln!("  {} {} {}", ui::em(format!("{}.", number + 1)), ui::bold(value), ui::dim(meaning));
    }
    loop {
        eprint!("{} {} ", ui::bold(format!("Choose 1-{}", options.len())), ui::dim("[1]"));
        let answer = read_line()?.trim().to_owned();
        if answer.is_empty() {
            return Ok(options[0].0.to_owned());
        }
        let picked = answer
            .parse::<usize>()
            .ok()
            .and_then(|n| options.get(n.wrapping_sub(1)))
            .or_else(|| options.iter().find(|(value, _)| value.eq_ignore_ascii_case(&answer)));
        match picked {
            Some((value, _)) => return Ok((*value).to_owned()),
            None => eprintln!("{}", ui::yellow("Pick a number from the list.")),
        }
    }
}

/// Waits for Enter after showing what to do.
pub fn wait(instructions: &str) -> Result<()> {
    if !interactive() {
        bail!("{instructions}\ninnship can't wait for this without a terminal.");
    }
    eprintln!("{instructions}");
    eprint!("{} ", ui::dim("Press Enter once it's done."));
    read_line()?;
    Ok(())
}

/// Reads a line typed without echo, such as a passphrase or a pasted secret.
pub fn hidden(question: &str) -> Result<String> {
    if !interactive() {
        bail!("{question} needs a terminal");
    }
    rpassword::prompt_password(format!("{question} ")).context("couldn't read from the terminal")
}

/// Shows a secret until Enter is pressed, then clears it from the screen.
pub fn show_secret(instructions: &str, secret: &str) -> Result<()> {
    if !interactive() {
        bail!("{instructions}\ninnship won't print a secret without a terminal.");
    }
    eprintln!("{instructions}\n\n    {}\n", ui::bold(secret));
    eprint!("{} ", ui::dim("Press Enter once it's stored."));
    read_line()?;
    eprint!("\x1b[4A\x1b[J");
    Ok(())
}

fn read_line() -> Result<String> {
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .context("couldn't read from the terminal")?;
    Ok(line)
}
