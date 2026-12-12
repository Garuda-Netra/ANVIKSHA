//! Strict 4-option main menu definition and safe navigation parsing.

use crate::error::{CliError, CliResult};

/// The strictly four main options required in ANVIKSHA's CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MainMenuOption {
    NormalSearch,
    DeepSearch,
    AdvancedDeepSearch,
    Settings,
}

/// Ordered slice of the exact four main menu entries.
pub const MAIN_MENU_OPTIONS: [MainMenuOption; 4] = [
    MainMenuOption::NormalSearch,
    MainMenuOption::DeepSearch,
    MainMenuOption::AdvancedDeepSearch,
    MainMenuOption::Settings,
];

impl MainMenuOption {
    pub const fn number(&self) -> usize {
        match self {
            Self::NormalSearch => 1,
            Self::DeepSearch => 2,
            Self::AdvancedDeepSearch => 3,
            Self::Settings => 4,
        }
    }

    pub const fn title(&self) -> &'static str {
        match self {
            Self::NormalSearch => "Normal Search",
            Self::DeepSearch => "Deep Search",
            Self::AdvancedDeepSearch => "Advanced Deep Search",
            Self::Settings => "Settings",
        }
    }

    pub const fn subtitle(&self) -> &'static str {
        match self {
            Self::NormalSearch => "Basic profile & public identity discovery",
            Self::DeepSearch => "Posts, comments, engagement, media & historical timelines",
            Self::AdvancedDeepSearch => "Cross-platform correlation, infrastructure & CVEs",
            Self::Settings => "Redacted runtime configuration, connectors, storage & DB status",
        }
    }
}

/// Result of parsing user selection inside a numbered/keyboard menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuAction<T> {
    Select(T),
    Back,
    Exit,
}

/// Parses a main-menu input string strictly into 1..=4 or the separate Exit control.
pub fn parse_main_menu_input(raw: &str) -> CliResult<MenuAction<MainMenuOption>> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "1" => Ok(MenuAction::Select(MainMenuOption::NormalSearch)),
        "2" => Ok(MenuAction::Select(MainMenuOption::DeepSearch)),
        "3" => Ok(MenuAction::Select(MainMenuOption::AdvancedDeepSearch)),
        "4" => Ok(MenuAction::Select(MainMenuOption::Settings)),
        "0" | "q" | "quit" | "exit" => Ok(MenuAction::Exit),
        "" => Err(CliError::InvalidSelection {
            reason: "please enter 1-4 to select an option, or 0/q to exit".to_owned(),
        }),
        _ => Err(CliError::InvalidSelection {
            reason: format!(
                "`{}` is not a valid main menu option; choose 1-4 (or 0/q to exit)",
                raw.trim()
            ),
        }),
    }
}

/// Generic submenu parser supporting `1..=count`, `b`/`back`, and `0`/`q`/`exit`.
pub fn parse_submenu_choice(raw: &str, max_choice: usize) -> CliResult<MenuAction<usize>> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "b" | "back" => return Ok(MenuAction::Back),
        "0" | "q" | "quit" | "exit" => return Ok(MenuAction::Exit),
        "" => {
            return Err(CliError::InvalidSelection {
                reason: format!("enter 1-{max_choice}, 'b' for Back, or 'q' to Exit"),
            });
        }
        _ => {}
    }

    match trimmed.parse::<usize>() {
        Ok(num) if num >= 1 && num <= max_choice => Ok(MenuAction::Select(num - 1)),
        _ => Err(CliError::InvalidSelection {
            reason: format!(
                "`{}` is invalid; choose 1-{max_choice}, 'b' (Back), or '0'/'q' (Exit)",
                raw.trim()
            ),
        }),
    }
}

/// Parses confirmation `[y/N]` safely (empty input defaults to `false` for safety).
pub fn parse_yes_no(raw: &str) -> CliResult<bool> {
    let trimmed = raw.trim().to_ascii_lowercase();
    match trimmed.as_str() {
        "y" | "yes" => Ok(true),
        "" | "n" | "no" => Ok(false),
        _ => Err(CliError::InvalidSelection {
            reason: "please respond with 'y' (yes) or 'n' (no)".to_owned(),
        }),
    }
}
