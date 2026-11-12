//! Terminal helpers: colors, prompts, sizes.

use std::io::{BufRead, IsTerminal, Write};

pub struct Style {
    pub color: bool,
}

impl Style {
    pub fn new(mode: &str, stream_is_tty: bool) -> Self {
        let color = match mode {
            "always" => true,
            "never" => false,
            _ => stream_is_tty && std::env::var_os("NO_COLOR").is_none(),
        };
        Style { color }
    }
    pub fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    pub fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    pub fn red(&self, s: &str) -> String {
        self.paint("31", s)
    }
    pub fn green(&self, s: &str) -> String {
        self.paint("32", s)
    }
    pub fn yellow(&self, s: &str) -> String {
        self.paint("33", s)
    }
    pub fn cyan(&self, s: &str) -> String {
        self.paint("36", s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    pub fn blue(&self, s: &str) -> String {
        self.paint("34", s)
    }
}

/// Width of `s` on screen: characters without ANSI escape sequences.
pub fn visible_width(s: &str) -> usize {
    let mut n = 0;
    let mut esc = false;
    for c in s.chars() {
        if esc {
            esc = c != 'm';
        } else if c == '\x1b' {
            esc = true;
        } else {
            n += 1;
        }
    }
    n
}

/// Pad `s` (which may contain colour codes) to `width` visible characters.
pub fn pad_right(s: &str, width: usize) -> String {
    let w = visible_width(s);
    format!("{s}{}", " ".repeat(width.saturating_sub(w)))
}

pub fn human_bytes(b: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut v = b as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

pub fn stdin_is_tty() -> bool {
    std::io::stdin().is_terminal()
}

/// Ask a question on stderr and read one line from stdin. Returns the
/// lowercased first character, or `None` on EOF / empty answer.
pub fn ask(question: &str) -> Option<char> {
    let mut err = std::io::stderr();
    let _ = write!(err, "{question} ");
    let _ = err.flush();
    let mut line = String::new();
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => line.trim().chars().next().map(|c| c.to_ascii_lowercase()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sizes() {
        assert_eq!(human_bytes(13), "13 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024 / 2), "1.5 GiB");
    }

    #[test]
    fn visible_width_ignores_escapes() {
        let st = Style::new("always", true);
        assert_eq!(visible_width(&st.red("abc")), 3);
        assert_eq!(pad_right(&st.red("ab"), 4), format!("{}  ", st.red("ab")));
    }

    #[test]
    fn never_colors_when_disabled() {
        assert_eq!(Style::new("never", true).red("x"), "x");
        assert_eq!(Style::new("always", false).red("x"), "\x1b[31mx\x1b[0m");
    }
}
