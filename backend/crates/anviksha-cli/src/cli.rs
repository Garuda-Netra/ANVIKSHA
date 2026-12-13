//! Clap-based command-line argument parser supporting both interactive and direct modes.

use std::fmt;

use clap::{Parser, Subcommand, ValueEnum};

use crate::menu::MainMenuOption;
use crate::validation::NormalInputKind;

/// ANVIKSHA (अन्वीक्षा) — The Eye of Intelligence.
#[derive(Parser, Debug, Clone, PartialEq, Eq)]
#[command(
    name = "anviksha",
    version,
    about = "ANVIKSHA (अन्वीक्षा) — The Eye of Intelligence (॥ सत्यस्य अन्वेषणम् ॥)",
    long_about = "Linux-native OSINT, digital forensics, and intelligence investigation CLI.\nDefaults to interactive terminal mode when no subcommand is specified."
)]
pub struct CliArgs {
    #[command(subcommand)]
    pub command: Option<CliCommand>,
}

/// Non-interactive or mode-entry subcommands aligned with the 4 main investigation options.
#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Launch interactive 4-option investigation terminal (default).
    Interactive,
    /// Option 1 — Normal Search: basic profile and public information lookup.
    NormalSearch(NormalSearchArgs),
    /// Option 2 — Deep Search: posts, comments, media, engagement, and timelines.
    DeepSearch(ScopeTargetArgs),
    /// Option 3 — Advanced Deep Search: cross-platform correlation, infrastructure, and CVEs.
    AdvancedSearch(ScopeTargetArgs),
    /// Option 4 — Settings: inspect redacted configuration, storage, connectors, and DB status.
    Settings {
        #[arg(long, value_enum)]
        section: Option<SettingsSectionArg>,
    },
    /// Authenticate or inspect active OIDC session (`login`, `status`, `logout`).
    Auth(AuthArgs),
    /// List, inspect, or create authorized investigation cases.
    Cases(CasesArgs),
    /// Run cross-platform correlation, inspect entities/relationships, review edges, and view timelines.
    Intel(IntelArgs),
}

/// Non-interactive intelligence correlation & review subcommands.
#[derive(clap::Args, Debug, Clone, PartialEq, Eq)]
pub struct IntelArgs {
    #[command(subcommand)]
    pub action: IntelCommand,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum IntelCommand {
    /// Run cross-platform correlation across all case findings and verified vault evidence.
    Correlate {
        #[arg(long)]
        case: Option<String>,
    },
    /// List persisted intelligence entities in a case.
    Entities {
        #[arg(long)]
        case: Option<String>,
        #[arg(long)]
        entity_type: Option<String>,
    },
    /// Inspect an individual entity, its adjacent relationships, and timeline events.
    Entity {
        #[arg(long)]
        case: Option<String>,
        #[arg(long)]
        id: String,
    },
    /// List case intelligence relationships filtered by review state or conflicts.
    Relationships {
        #[arg(long)]
        case: Option<String>,
        #[arg(long)]
        state: Option<String>,
        #[arg(long, default_value_t = false)]
        conflicts_only: bool,
    },
    /// Inspect full relationship evidence, review decisions, and correlation history.
    Relationship {
        #[arg(long)]
        case: Option<String>,
        #[arg(long)]
        id: String,
    },
    /// Submit an optimistic-locked human review decision for a relationship.
    Review {
        #[arg(long)]
        case: Option<String>,
        #[arg(long)]
        id: String,
        #[arg(long)]
        state: String,
        #[arg(long)]
        version: u64,
        #[arg(long)]
        reason: String,
    },
    /// Display the unified chronological case investigation timeline.
    Timeline {
        #[arg(long)]
        case: Option<String>,
    },
    /// Query cross-platform profiles, content, conflicts, or multi-source entities.
    Query {
        #[arg(long)]
        case: Option<String>,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        param: Option<String>,
    },
}

/// Non-interactive OIDC authentication subcommands.
#[derive(clap::Args, Debug, Clone, PartialEq, Eq)]
pub struct AuthArgs {
    #[command(subcommand)]
    pub action: AuthCommand,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum AuthCommand {
    /// Start OIDC Authorization Code Flow with PKCE via system browser.
    Login {
        /// Store tokens only in process memory (not applicable across standalone invocations).
        #[arg(long, default_value_t = false)]
        no_keyring: bool,
    },
    /// Inspect non-secret session & trusted investigator identity status.
    Status,
    /// Clear locally stored OIDC credentials.
    Logout,
}

/// Non-interactive case management subcommands.
#[derive(clap::Args, Debug, Clone, PartialEq, Eq)]
pub struct CasesArgs {
    #[command(subcommand)]
    pub action: CasesCommand,
}

#[derive(Subcommand, Debug, Clone, PartialEq, Eq)]
pub enum CasesCommand {
    /// List cases accessible to the authenticated investigator.
    List,
    /// Fetch and verify details for a specific authorized case ID.
    Show {
        #[arg(long)]
        id: String,
    },
    /// Create a new case (requires LeadInvestigator or Admin role).
    Create {
        #[arg(long)]
        id: String,
        #[arg(long)]
        code: String,
        #[arg(long)]
        title: String,
    },
}

/// CLI arguments for Option 1 (`normal-search`), keeping `value` redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, clap::Args)]
pub struct NormalSearchArgs {
    #[arg(long)]
    pub case: Option<String>,
    #[arg(long = "type", value_enum)]
    pub input_type: NormalInputArg,
    #[arg(long)]
    pub value: String,
    #[arg(long, default_value_t = false)]
    pub confirm: bool,
}

impl fmt::Debug for NormalSearchArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalSearchArgs")
            .field("case", &self.case)
            .field("input_type", &self.input_type)
            .field("value", &"[REDACTED]")
            .field("confirm", &self.confirm)
            .finish()
    }
}

/// CLI arguments for Option 2 (`deep-search`) and Option 3 (`advanced-search`).
#[derive(Clone, PartialEq, Eq, clap::Args)]
pub struct ScopeTargetArgs {
    #[arg(long)]
    pub case: Option<String>,
    #[arg(long)]
    pub scope: Option<String>,
    #[arg(long)]
    pub target: Option<String>,
    #[arg(long, default_value_t = false)]
    pub confirm: bool,
}

impl fmt::Debug for ScopeTargetArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopeTargetArgs")
            .field("scope", &self.scope)
            .field("target", &self.target.as_ref().map(|_| "[REDACTED]"))
            .field("confirm", &self.confirm)
            .finish()
    }
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum NormalInputArg {
    PhoneNumber,
    Email,
    Username,
    ProfileUrl,
    PostUrl,
}

impl From<NormalInputArg> for NormalInputKind {
    fn from(arg: NormalInputArg) -> Self {
        match arg {
            NormalInputArg::PhoneNumber => Self::PhoneNumber,
            NormalInputArg::Email => Self::Email,
            NormalInputArg::Username => Self::Username,
            NormalInputArg::ProfileUrl => Self::ProfileUrl,
            NormalInputArg::PostUrl => Self::PostUrl,
        }
    }
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsSectionArg {
    Application,
    Config,
    Connectors,
    Api,
    Storage,
    Database,
    All,
}

impl CliCommand {
    pub const fn corresponding_main_option(&self) -> Option<MainMenuOption> {
        match self {
            Self::Interactive | Self::Auth(_) | Self::Cases(_) | Self::Intel(_) => None,
            Self::NormalSearch(_) => Some(MainMenuOption::NormalSearch),
            Self::DeepSearch(_) => Some(MainMenuOption::DeepSearch),
            Self::AdvancedSearch(_) => Some(MainMenuOption::AdvancedDeepSearch),
            Self::Settings { .. } => Some(MainMenuOption::Settings),
        }
    }
}
