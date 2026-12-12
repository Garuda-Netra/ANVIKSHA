//! Option 4 — Settings interface displaying secret-safe runtime diagnostics,
//! authentication controls, and case management.

use crate::backend::{CliBackend, SystemStatusReport};
use crate::cli::SettingsSectionArg;
use crate::error::{CliError, CliResult};
use crate::menu::MenuAction;
use crate::ui::{MenuDisplayItem, TerminalSession};
use crate::workflows::{run_auth_interactive, run_case_management_interactive, WorkflowExit};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsItem {
    ApplicationInfo,
    ConfigurationStatus,
    ConnectorStatus,
    ApiConnectionStatus,
    EvidenceStorageStatus,
    DatabaseStatus,
    AuthenticationSession,
    CaseManagement,
}

const SETTINGS_REPORT_ITEMS: [SettingsItem; 6] = [
    SettingsItem::ApplicationInfo,
    SettingsItem::ConfigurationStatus,
    SettingsItem::ConnectorStatus,
    SettingsItem::ApiConnectionStatus,
    SettingsItem::EvidenceStorageStatus,
    SettingsItem::DatabaseStatus,
];

const SETTINGS_MENU_ITEMS: [SettingsItem; 8] = [
    SettingsItem::ApplicationInfo,
    SettingsItem::ConfigurationStatus,
    SettingsItem::ConnectorStatus,
    SettingsItem::ApiConnectionStatus,
    SettingsItem::EvidenceStorageStatus,
    SettingsItem::DatabaseStatus,
    SettingsItem::AuthenticationSession,
    SettingsItem::CaseManagement,
];

impl SettingsItem {
    const fn label(&self) -> &'static str {
        match self {
            Self::ApplicationInfo => "Application Information",
            Self::ConfigurationStatus => "Configuration Status (Redacted)",
            Self::ConnectorStatus => "Connector Status",
            Self::ApiConnectionStatus => "API Connection Status",
            Self::EvidenceStorageStatus => "Evidence Storage Status",
            Self::DatabaseStatus => "Database Status (Redacted)",
            Self::AuthenticationSession => "Authentication & OIDC Session",
            Self::CaseManagement => "Case Management (List / Select / Create)",
        }
    }
}

/// Interactive Option 4 — Settings menu. Never prints passwords, tokens, or API keys.
pub fn run_settings_interactive(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
) -> CliResult<WorkflowExit> {
    let items: Vec<MenuDisplayItem<'_>> = SETTINGS_MENU_ITEMS
        .iter()
        .enumerate()
        .map(|(i, s)| MenuDisplayItem {
            number: i + 1,
            label: s.label(),
            description: "",
        })
        .collect();

    loop {
        let choice =
            match term.select_from_list("OPTION 4 — SETTINGS (Secrets Redacted)", &items, true) {
                Ok(act) => act,
                Err(CliError::InvalidSelection { reason }) => {
                    term.write_line(&format!("Error: {reason}"))?;
                    continue;
                }
                Err(e) => return Err(e),
            };

        let section = match choice {
            MenuAction::Select(idx) => SETTINGS_MENU_ITEMS[idx],
            MenuAction::Back => return Ok(WorkflowExit::BackToMain),
            MenuAction::Exit => return Ok(WorkflowExit::ExitApp),
        };

        match section {
            SettingsItem::AuthenticationSession => {
                if matches!(run_auth_interactive(term, backend)?, WorkflowExit::ExitApp) {
                    return Ok(WorkflowExit::ExitApp);
                }
            }
            SettingsItem::CaseManagement => {
                if matches!(
                    run_case_management_interactive(term, backend)?,
                    WorkflowExit::ExitApp
                ) {
                    return Ok(WorkflowExit::ExitApp);
                }
            }
            _ => {
                let report = backend.inspect_status();
                render_settings_section(term, &report, section)?;
            }
        }
    }
}

/// Direct CLI command rendering for `anviksha settings`.
pub fn run_settings_direct(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
    section: Option<SettingsSectionArg>,
) -> CliResult<()> {
    let report = backend.inspect_status();
    match section.unwrap_or(SettingsSectionArg::All) {
        SettingsSectionArg::Application => {
            render_settings_section(term, &report, SettingsItem::ApplicationInfo)
        }
        SettingsSectionArg::Config => {
            render_settings_section(term, &report, SettingsItem::ConfigurationStatus)
        }
        SettingsSectionArg::Connectors => {
            render_settings_section(term, &report, SettingsItem::ConnectorStatus)
        }
        SettingsSectionArg::Api => {
            render_settings_section(term, &report, SettingsItem::ApiConnectionStatus)
        }
        SettingsSectionArg::Storage => {
            render_settings_section(term, &report, SettingsItem::EvidenceStorageStatus)
        }
        SettingsSectionArg::Database => {
            render_settings_section(term, &report, SettingsItem::DatabaseStatus)
        }
        SettingsSectionArg::All => {
            for item in SETTINGS_REPORT_ITEMS {
                render_settings_section(term, &report, item)?;
            }
            Ok(())
        }
    }
}

fn render_settings_section(
    term: &mut dyn TerminalSession,
    report: &SystemStatusReport,
    section: SettingsItem,
) -> CliResult<()> {
    term.write_line("")?;
    term.write_line(&format!("[{}]", section.label()))?;
    match section {
        SettingsItem::ApplicationInfo => {
            term.write_line(&format!("  Platform   : {} (अन्वीक्षा)", report.app_name))?;
            term.write_line(&format!("  CLI Version: {}", report.app_version))?;
            term.write_line(&format!("  Environment: {}", report.environment))?;
            term.write_line(&format!("  Auth State : {}", report.auth_status))?;
            term.write_line(&format!("  OIDC       : {}", report.oidc_status))?;
            term.write_line(&format!(
                "  Active Case: {}",
                report.active_case_id.as_deref().unwrap_or("NONE")
            ))?;
        }
        SettingsItem::ConfigurationStatus => {
            term.write_line(&format!("  Status     : {}", report.config_status))?;
            if let Some(ref summary) = report.config_redacted_summary {
                term.write_line(&format!("  Summary    : {summary}"))?;
            }
            term.write_line("  Secrets    : Never displayed in CLI output.")?;
        }
        SettingsItem::ConnectorStatus => {
            if report.connector_statuses.is_empty() {
                term.write_line(
                    "  API Connectors : NOT_EXPOSED (API does not expose connector inventory endpoint)",
                )?;
            } else {
                for c in &report.connector_statuses {
                    term.write_line(&format!(
                        "  - {:<16} | {} | {}",
                        c.name, c.credential_state, c.availability_note
                    ))?;
                }
            }
        }
        SettingsItem::ApiConnectionStatus => {
            term.write_line(&format!("  API Status : {}", report.api_connection_status))?;
            term.write_line(&format!("  Auth State : {}", report.auth_status))?;
            term.write_line(&format!("  OIDC       : {}", report.oidc_status))?;
        }
        SettingsItem::EvidenceStorageStatus => {
            term.write_line(&format!(
                "  Storage    : {}",
                report.evidence_storage_status
            ))?;
        }
        SettingsItem::DatabaseStatus => {
            term.write_line(&format!("  Database   : {}", report.database_status))?;
        }
        SettingsItem::AuthenticationSession | SettingsItem::CaseManagement => {}
    }
    Ok(())
}
