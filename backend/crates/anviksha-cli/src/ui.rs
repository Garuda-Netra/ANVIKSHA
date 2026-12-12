//! Terminal rendering, official ANVIKSHA branding, keyboard/numbered selection,
//! and graceful Ctrl+C / EOF handling.

use std::io::{BufRead, IsTerminal, Write};

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal;

use anviksha_core::{
    PLATFORM_MOTTO, PLATFORM_MOTTO_ENGLISH, PLATFORM_NAME, PLATFORM_NAME_DEVANAGARI,
};

use crate::error::{CliError, CliResult};
use crate::menu::MenuAction;

const DEFAULT_WIDTH: usize = 80;
const MIN_WIDTH: usize = 56;
const MAX_WIDTH: usize = 96;

/// Interactive terminal interface abstracting real TTY and deterministic test buffers.
pub trait TerminalSession {
    fn width(&self) -> usize;
    fn use_color(&self) -> bool;
    fn write_line(&mut self, line: &str) -> CliResult<()>;
    fn read_line(&mut self, prompt: &str) -> CliResult<String>;
    fn select_from_list(
        &mut self,
        title: &str,
        items: &[MenuDisplayItem<'_>],
        allow_back: bool,
    ) -> CliResult<MenuAction<usize>>;
}

/// Display descriptor for a selectable menu entry.
#[derive(Debug, Clone, Copy)]
pub struct MenuDisplayItem<'a> {
    pub number: usize,
    pub label: &'a str,
    pub description: &'a str,
}

/// Buffered, deterministic terminal implementation used for piped I/O and automated tests.
pub struct BufferedTerminal<R: BufRead, W: Write> {
    reader: R,
    writer: W,
    width: usize,
    use_color: bool,
}

impl<R: BufRead, W: Write> BufferedTerminal<R, W> {
    pub fn new(reader: R, writer: W, width: usize, use_color: bool) -> Self {
        Self {
            reader,
            writer,
            width: width.clamp(MIN_WIDTH, MAX_WIDTH),
            use_color,
        }
    }

    pub fn into_writer(self) -> W {
        self.writer
    }
}

impl<R: BufRead, W: Write> TerminalSession for BufferedTerminal<R, W> {
    fn width(&self) -> usize {
        self.width
    }

    fn use_color(&self) -> bool {
        self.use_color
    }

    fn write_line(&mut self, line: &str) -> CliResult<()> {
        writeln!(self.writer, "{line}").map_err(|_| CliError::IoFailure {
            operation: "write_line",
        })
    }

    fn read_line(&mut self, prompt: &str) -> CliResult<String> {
        write!(self.writer, "{prompt}").map_err(|_| CliError::IoFailure {
            operation: "write_prompt",
        })?;
        self.writer.flush().map_err(|_| CliError::IoFailure {
            operation: "flush_prompt",
        })?;
        let mut buf = String::new();
        let n = self
            .reader
            .read_line(&mut buf)
            .map_err(|_| CliError::IoFailure {
                operation: "read_line",
            })?;
        if n == 0 {
            return Err(CliError::Interrupted);
        }
        Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_owned())
    }

    fn select_from_list(
        &mut self,
        title: &str,
        items: &[MenuDisplayItem<'_>],
        allow_back: bool,
    ) -> CliResult<MenuAction<usize>> {
        render_menu_block(self, title, items, None, allow_back)?;
        let prompt = if allow_back {
            "Select option (1-N, b=Back, 0/q=Exit): "
        } else {
            "Select option (1-4, or 0/q to Exit): "
        };
        let raw = self.read_line(prompt)?;
        parse_menu_line_action(&raw, items.len(), allow_back)
    }
}

/// Interactive terminal backed by `std::io` + `crossterm` keyboard navigation when TTY.
pub struct LiveTerminal {
    width: usize,
    is_tty: bool,
    use_color: bool,
}

impl LiveTerminal {
    pub fn detect() -> Self {
        let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        let width = terminal::size()
            .map(|(w, _)| usize::from(w))
            .unwrap_or(DEFAULT_WIDTH)
            .clamp(MIN_WIDTH, MAX_WIDTH);
        Self {
            width,
            is_tty,
            use_color: is_tty && std::env::var_os("NO_COLOR").is_none(),
        }
    }
}

struct RawModeGuard;

impl RawModeGuard {
    fn enter() -> Option<Self> {
        terminal::enable_raw_mode().ok().map(|()| Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

impl TerminalSession for LiveTerminal {
    fn width(&self) -> usize {
        self.width
    }

    fn use_color(&self) -> bool {
        self.use_color
    }

    fn write_line(&mut self, line: &str) -> CliResult<()> {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{line}").map_err(|_| CliError::IoFailure {
            operation: "write_line",
        })
    }

    fn read_line(&mut self, prompt: &str) -> CliResult<String> {
        {
            let mut out = std::io::stdout().lock();
            write!(out, "{prompt}").map_err(|_| CliError::IoFailure {
                operation: "write_prompt",
            })?;
            out.flush().map_err(|_| CliError::IoFailure {
                operation: "flush_prompt",
            })?;
        }
        let mut buf = String::new();
        let n = std::io::stdin()
            .lock()
            .read_line(&mut buf)
            .map_err(|_| CliError::IoFailure {
                operation: "read_line",
            })?;
        if n == 0 {
            return Err(CliError::Interrupted);
        }
        Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_owned())
    }

    fn select_from_list(
        &mut self,
        title: &str,
        items: &[MenuDisplayItem<'_>],
        allow_back: bool,
    ) -> CliResult<MenuAction<usize>> {
        if !self.is_tty || items.is_empty() {
            render_menu_block(self, title, items, None, allow_back)?;
            let prompt = if allow_back {
                "Select option (1-N, b=Back, 0/q=Exit): "
            } else {
                "Select option (1-4, or 0/q to Exit): "
            };
            let raw = self.read_line(prompt)?;
            return parse_menu_line_action(&raw, items.len(), allow_back);
        }

        let Some(_raw_guard) = RawModeGuard::enter() else {
            render_menu_block(self, title, items, None, allow_back)?;
            let raw = self.read_line("Select option: ")?;
            return parse_menu_line_action(&raw, items.len(), allow_back);
        };

        let mut cursor = 0usize;
        render_menu_block_crlf(self, title, items, Some(cursor), allow_back)?;

        loop {
            let ev = event::read().map_err(|_| CliError::IoFailure {
                operation: "read_key_event",
            })?;
            if let Event::Key(key) = ev {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if key.modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
                {
                    return Err(CliError::Interrupted);
                }
                match key.code {
                    KeyCode::Up | KeyCode::Char('k') => {
                        cursor = if cursor == 0 {
                            items.len() - 1
                        } else {
                            cursor - 1
                        };
                        render_menu_block_crlf(self, title, items, Some(cursor), allow_back)?;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        cursor = (cursor + 1) % items.len();
                        render_menu_block_crlf(self, title, items, Some(cursor), allow_back)?;
                    }
                    KeyCode::Enter => return Ok(MenuAction::Select(cursor)),
                    KeyCode::Esc | KeyCode::Char('b') | KeyCode::Char('B') if allow_back => {
                        return Ok(MenuAction::Back);
                    }
                    KeyCode::Char('0') | KeyCode::Char('q') | KeyCode::Char('Q') => {
                        return Ok(MenuAction::Exit);
                    }
                    KeyCode::Char(c) if c.is_ascii_digit() => {
                        if let Some(d) = c.to_digit(10) {
                            let idx = d as usize;
                            if idx >= 1 && idx <= items.len() {
                                return Ok(MenuAction::Select(idx - 1));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn parse_menu_line_action(
    raw: &str,
    count: usize,
    allow_back: bool,
) -> CliResult<MenuAction<usize>> {
    if allow_back {
        crate::menu::parse_submenu_choice(raw, count)
    } else {
        let trimmed = raw.trim().to_ascii_lowercase();
        match trimmed.as_str() {
            "0" | "q" | "quit" | "exit" => Ok(MenuAction::Exit),
            _ => match trimmed.parse::<usize>() {
                Ok(n) if n >= 1 && n <= count => Ok(MenuAction::Select(n - 1)),
                _ => Err(CliError::InvalidSelection {
                    reason: format!(
                        "`{}` is invalid; choose 1-{count} or 0/q to exit",
                        raw.trim()
                    ),
                }),
            },
        }
    }
}

/// Renders official ANVIKSHA branding header sized safely to terminal width.
pub fn render_branding_banner(term: &mut dyn TerminalSession) -> CliResult<()> {
    let w = term.width();
    let rule = "=".repeat(w);
    let accent_start = if term.use_color() {
        "\x1b[38;5;178m"
    } else {
        ""
    };
    let bronze_start = if term.use_color() {
        "\x1b[38;5;136m"
    } else {
        ""
    };
    let reset = if term.use_color() { "\x1b[0m" } else { "" };

    term.write_line(&format!("{bronze_start}{rule}{reset}"))?;
    term.write_line(&format!(
        "{accent_start}{PLATFORM_NAME} ({PLATFORM_NAME_DEVANAGARI}){reset}"
    ))?;
    term.write_line("Tagline: \"The Eye of Intelligence.\"")?;
    term.write_line(&format!(
        "{bronze_start}Sanskrit Motto: \"{PLATFORM_MOTTO}\"{reset}"
    ))?;
    term.write_line(&format!(
        "English Translation: \"{PLATFORM_MOTTO_ENGLISH}\""
    ))?;
    term.write_line(&format!("{bronze_start}{rule}{reset}"))?;
    Ok(())
}

fn render_menu_block(
    term: &mut dyn TerminalSession,
    title: &str,
    items: &[MenuDisplayItem<'_>],
    selected_idx: Option<usize>,
    allow_back: bool,
) -> CliResult<()> {
    let w = term.width();
    let sub_rule = "-".repeat(w.min(64));
    let accent = if term.use_color() {
        "\x1b[38;5;178m"
    } else {
        ""
    };
    let reset = if term.use_color() { "\x1b[0m" } else { "" };

    term.write_line("")?;
    term.write_line(&format!("{accent}{title}{reset}"))?;
    term.write_line(&sub_rule)?;

    for (idx, item) in items.iter().enumerate() {
        let marker = if selected_idx == Some(idx) { ">" } else { " " };
        let line = format!("{marker} {}. {}", item.number, item.label);
        term.write_line(&line)?;
        if !item.description.is_empty() {
            for wrapped in wrap_text(item.description, w.saturating_sub(6)) {
                term.write_line(&format!("     {wrapped}"))?;
            }
        }
    }

    term.write_line(&sub_rule)?;
    if allow_back {
        term.write_line("  [B] Back    [0/Q] Exit")?;
    } else {
        term.write_line("  [0/Q] Exit")?;
    }
    Ok(())
}

fn render_menu_block_crlf(
    term: &mut LiveTerminal,
    title: &str,
    items: &[MenuDisplayItem<'_>],
    selected_idx: Option<usize>,
    allow_back: bool,
) -> CliResult<()> {
    let w = term.width;
    let sub_rule = "-".repeat(w.min(64));
    let accent = if term.use_color { "\x1b[38;5;178m" } else { "" };
    let reset = if term.use_color { "\x1b[0m" } else { "" };
    let mut out = std::io::stdout().lock();
    let mut emit = |s: &str| {
        write!(out, "{s}\r\n").map_err(|_| CliError::IoFailure {
            operation: "write_raw_menu",
        })
    };

    emit("")?;
    emit(&format!("{accent}{title}{reset}"))?;
    emit(&sub_rule)?;
    for (idx, item) in items.iter().enumerate() {
        let marker = if selected_idx == Some(idx) { ">" } else { " " };
        emit(&format!("{marker} {}. {}", item.number, item.label))?;
        if !item.description.is_empty() {
            for wrapped in wrap_text(item.description, w.saturating_sub(6)) {
                emit(&format!("     {wrapped}"))?;
            }
        }
    }
    emit(&sub_rule)?;
    if allow_back {
        emit("  [B] Back    [0/Q] Exit")?;
    } else {
        emit("  [0/Q] Exit")?;
    }
    emit("Use Up/Down + Enter (or type 1-N, 0/q to Exit):")?;
    out.flush().map_err(|_| CliError::IoFailure {
        operation: "flush_raw_menu",
    })
}

/// Word-wraps prose deterministically within `max_width` columns.
pub fn wrap_text(text: &str, max_width: usize) -> Vec<String> {
    let cap = max_width.max(24);
    let mut lines = Vec::new();
    let mut current = String::new();

    for word in text.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
        } else if current.len() + 1 + word.len() <= cap {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(current);
            current = word.to_owned();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}
