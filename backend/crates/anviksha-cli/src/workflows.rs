//! Investigation, case management, and authentication workflows for `anviksha-cli`.

use anviksha_core::CaseId;

use crate::api_client::{
    ApiCaseSummary, ApiIntelEntityDetail, ApiIntelEntitySummary, ApiIntelQueryResponse,
    ApiIntelRelationshipDetail, ApiIntelRelationshipSummary, ApiUnifiedTimeline,
};
use crate::backend::{
    AdvancedSearchRequest, AdvancedSearchScope, CapabilityAvailability, CliBackend, CliFindingView,
    DeepSearchRequest, DeepSearchScope, SearchExecutionOutcome, ADVANCED_SEARCH_SCOPES,
    DEEP_SEARCH_SCOPES,
};
use crate::cli::{
    AuthArgs, AuthCommand, CasesArgs, CasesCommand, IntelArgs, IntelCommand, NormalSearchArgs,
    ScopeTargetArgs,
};
use crate::error::{CliError, CliResult};
use crate::menu::{parse_yes_no, MenuAction};
use crate::ui::{MenuDisplayItem, TerminalSession};
use crate::validation::{
    validate_extended_input, validate_normal_input, ExtendedInputKind, NormalInputKind,
    NORMAL_INPUT_KINDS,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowExit {
    Completed,
    BackToMain,
    ExitApp,
}

/// Interactive workflow for Option 1 — Normal Search.
pub fn run_normal_search_interactive(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
) -> CliResult<WorkflowExit> {
    if backend.has_api_configured() {
        match ensure_authenticated_and_case_interactive(term, backend)? {
            Some(exit) => return Ok(exit),
            None => {}
        }
    }

    let items: Vec<MenuDisplayItem<'_>> = NORMAL_INPUT_KINDS
        .iter()
        .enumerate()
        .map(|(i, k)| MenuDisplayItem {
            number: i + 1,
            label: k.label(),
            description: "",
        })
        .collect();

    loop {
        let choice = match term.select_from_list(
            "OPTION 1 — NORMAL SEARCH :: Select Input Type",
            &items,
            true,
        ) {
            Ok(act) => act,
            Err(CliError::InvalidSelection { reason }) => {
                term.write_line(&format!("Error: {reason}"))?;
                continue;
            }
            Err(e) => return Err(e),
        };

        let kind = match choice {
            MenuAction::Select(idx) => NORMAL_INPUT_KINDS[idx],
            MenuAction::Back => return Ok(WorkflowExit::BackToMain),
            MenuAction::Exit => return Ok(WorkflowExit::ExitApp),
        };

        let raw_val = term.read_line(kind.prompt_hint())?;
        let validated = match validate_normal_input(kind, &raw_val) {
            Ok(v) => v,
            Err(err) => {
                term.write_line(&format!("Validation error: {err}"))?;
                continue;
            }
        };

        term.write_line("")?;
        term.write_line("Confirm Normal Search Parameters:")?;
        if let Some(cid) = backend.selected_case() {
            term.write_line(&format!("  Active Case : {}", cid.as_str()))?;
        }
        term.write_line(&format!("  Mode        : Normal Search"))?;
        term.write_line(&format!("  Input Type  : {}", validated.label))?;
        term.write_line(&format!(
            "  Target (masked): {}",
            validated.redacted_preview
        ))?;
        let confirm_raw = term.read_line("Proceed with search? [y/N]: ")?;
        match parse_yes_no(&confirm_raw) {
            Ok(true) => {}
            Ok(false) => {
                term.write_line("Search cancelled; returning to Normal Search menu.")?;
                continue;
            }
            Err(err) => {
                term.write_line(&format!("{err}"))?;
                continue;
            }
        }

        match backend.execute_normal_search(kind, &validated.domain_input) {
            Ok(outcome) => render_outcome(term, &outcome)?,
            Err(err) => {
                render_interactive_backend_error(
                    term,
                    &err,
                    Some("Note: ANVIKSHA never fabricates profiles, timestamps, or findings when disconnected."),
                )?;
            }
        }

        return Ok(WorkflowExit::Completed);
    }
}

/// Direct CLI invocation for `anviksha normal-search`.
pub fn run_normal_search_direct(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
    args: &NormalSearchArgs,
) -> CliResult<()> {
    let kind: NormalInputKind = args.input_type.into();
    let validated = validate_normal_input(kind, &args.value)?;

    if !args.confirm {
        term.write_line(&format!(
            "Target validated ({}: {}). Re-run with `--confirm` or use interactive mode to dispatch.",
            validated.label, validated.redacted_preview
        ))?;
        return Ok(());
    }

    select_explicit_case_if_needed(backend, args.case.as_deref())?;
    let outcome = backend.execute_normal_search(kind, &validated.domain_input)?;
    render_outcome(term, &outcome)
}

/// Interactive workflow for Option 2 — Deep Search.
pub fn run_deep_search_interactive(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
) -> CliResult<WorkflowExit> {
    term.write_line("")?;
    term.write_line("OPTION 2 — DEEP SEARCH :: Scope & Limitations")?;
    term.write_line(
        "  Supports public posts/comments, available engagement metadata, public media links,",
    )?;
    term.write_line("  historical change snapshots, and evidence-backed chronological timelines.")?;
    term.write_line(
        "  Limitation: Deleted content CANNOT be claimed recovered unless preserved evidence",
    )?;
    term.write_line("  or an authorized archive explicitly confirms it.")?;

    if backend.has_api_configured() {
        match ensure_authenticated_and_case_interactive(term, backend)? {
            Some(exit) => return Ok(exit),
            None => {}
        }
    }

    let items: Vec<MenuDisplayItem<'_>> = DEEP_SEARCH_SCOPES
            .iter()
            .enumerate()
            .map(|(i, s)| MenuDisplayItem {
                number: i + 1,
                label: s.label(),
                description: match backend.deep_scope_capability(*s) {
                    CapabilityAvailability::Supported => match s {
                        DeepSearchScope::PublicPostsAndComments => {
                            "Supported for Bluesky handles/URLs and allowlisted Mastodon instances"
                        }
                        DeepSearchScope::EngagementInformation => {
                            "Supported for Bluesky & Mastodon public engagement (reposts/boosts lack timestamps on public APIs)"
                        }
                        DeepSearchScope::PublicMediaReferences => {
                            "Supported for Bluesky & Mastodon public media URL references only (no downloads)"
                        }
                        DeepSearchScope::HistoricalActivity => {
                            "Supported via ANVIKSHA snapshots; uncaptured deleted content unavailable"
                        }
                        DeepSearchScope::EvidenceBackedTimeline => "Supported",
                    },
                    CapabilityAvailability::Unsupported { reason } => reason,
                },
            })
            .collect();

    loop {
        let choice = match term.select_from_list("Select Deep Search Focus", &items, true) {
            Ok(act) => act,
            Err(CliError::InvalidSelection { reason }) => {
                term.write_line(&format!("Error: {reason}"))?;
                continue;
            }
            Err(e) => return Err(e),
        };

        let scope = match choice {
            MenuAction::Select(idx) => DEEP_SEARCH_SCOPES[idx],
            MenuAction::Back => return Ok(WorkflowExit::BackToMain),
            MenuAction::Exit => return Ok(WorkflowExit::ExitApp),
        };

        if backend.has_api_configured() {
            if let CapabilityAvailability::Unsupported { reason } =
                backend.deep_scope_capability(scope)
            {
                term.write_line("")?;
                term.write_line(&format!("[UNSUPPORTED CAPABILITY: {}]", scope.label()))?;
                term.write_line(reason)?;
                term.write_line("Refusing to silently downgrade Deep Search to Normal Search.")?;
                continue;
            }
        }

        let url_kind_items = [
            MenuDisplayItem {
                number: 1,
                label: "Post / Status URL",
                description: "Inspect a public Bluesky post, Mastodon status, or Reddit post URL (/r/<sub>/comments/<id>), replies, media refs, and engagement",
            },
            MenuDisplayItem {
                number: 2,
                label: "Profile / Subreddit URL",
                description:
                    "Inspect a public Bluesky profile, allowlisted Mastodon profile, or Reddit /user/<name> or /r/<subreddit> URL",
            },
            MenuDisplayItem {
                number: 3,
                label: "Handle / Username",
                description: "Inspect a Bluesky ATProto handle, Mastodon default-instance username, or Reddit username",
            },
        ];

        let target_kind_act =
            match term.select_from_list("Select Target Identifier Type", &url_kind_items, true) {
                Ok(act) => act,
                Err(CliError::InvalidSelection { reason }) => {
                    term.write_line(&format!("Error: {reason}"))?;
                    continue;
                }
                Err(e) => return Err(e),
            };

        let ext_kind = match target_kind_act {
            MenuAction::Select(0) => ExtendedInputKind::PostUrl,
            MenuAction::Select(1) => ExtendedInputKind::ProfileUrl,
            MenuAction::Select(_) => ExtendedInputKind::Username,
            MenuAction::Back => continue,
            MenuAction::Exit => return Ok(WorkflowExit::ExitApp),
        };

        let prompt = match ext_kind {
            ExtendedInputKind::Username => {
                "Enter ATProto handle, Mastodon local username, or Reddit username: "
            }
            _ => "Enter public https:// URL (Bluesky, allowlisted Mastodon, or Reddit /user/ or /r/): ",
        };
        let raw_url = term.read_line(prompt)?;
        let target = match validate_extended_input(ext_kind, &raw_url) {
            Ok(v) => v,
            Err(err) => {
                term.write_line(&format!("Validation error: {err}"))?;
                continue;
            }
        };

        term.write_line(&format!(
            "Confirm Deep Search ({}) for {}: {} [y/N]",
            scope.label(),
            target.label,
            target.redacted_preview
        ))?;
        let confirm = term.read_line("Proceed? [y/N]: ")?;
        if !matches!(parse_yes_no(&confirm), Ok(true)) {
            term.write_line("Deep Search cancelled.")?;
            continue;
        }

        let req = DeepSearchRequest { scope, target };
        match backend.execute_deep_search(&req) {
            Ok(outcome) => render_outcome(term, &outcome)?,
            Err(err) => {
                render_interactive_backend_error(
                    term,
                    &err,
                    Some(
                        "Note: No synthetic comments, likes, or deleted-post claims are generated.",
                    ),
                )?;
            }
        }

        return Ok(WorkflowExit::Completed);
    }
}

/// Direct CLI invocation for `anviksha deep-search`.
pub fn run_deep_search_direct(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
    args: &ScopeTargetArgs,
) -> CliResult<()> {
    let scope_key = args.scope.as_deref().unwrap_or("posts-comments");
    let scope = DEEP_SEARCH_SCOPES
        .iter()
        .copied()
        .find(|s| s.cli_key() == scope_key)
        .ok_or_else(|| CliError::InvalidSelection {
            reason: format!(
                "unknown deep-search scope `{scope_key}`; supported: posts-comments, engagement, media, historical, timeline"
            ),
        })?;

    if backend.has_api_configured() {
        if let CapabilityAvailability::Unsupported { reason } = backend.deep_scope_capability(scope)
        {
            return Err(CliError::UnsupportedCapability {
                scope: scope.label(),
                reason: reason.to_owned(),
            });
        }
    }

    let raw_target = args.target.as_deref().ok_or(CliError::InvalidInput {
        field: "target",
        reason: "--target URL is required in non-interactive deep-search mode",
    })?;

    let target = validate_extended_input(ExtendedInputKind::PostUrl, raw_target)
        .or_else(|_| validate_extended_input(ExtendedInputKind::ProfileUrl, raw_target))
        .or_else(|_| validate_extended_input(ExtendedInputKind::Username, raw_target))?;

    if !args.confirm {
        term.write_line(&format!(
            "Deep Search validated ({} -> {}). Re-run with `--confirm` to dispatch.",
            scope.label(),
            target.redacted_preview
        ))?;
        return Ok(());
    }

    select_explicit_case_if_needed(backend, args.case.as_deref())?;
    let req = DeepSearchRequest { scope, target };
    let outcome = backend.execute_deep_search(&req)?;
    render_outcome(term, &outcome)
}

/// Interactive workflow for Option 3 — Advanced Deep Search.
pub fn run_advanced_search_interactive(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
) -> CliResult<WorkflowExit> {
    term.write_line("")?;
    term.write_line("OPTION 3 — ADVANCED DEEP SEARCH :: Capabilities & Boundaries")?;
    for s in ADVANCED_SEARCH_SCOPES {
        term.write_line(&format!("  * {}: {}", s.label(), s.readiness_note()))?;
    }
    term.write_line(
        "  Rule: Correlation never verifies identity without evidence, and CVEs are never exploited.",
    )?;

    if backend.has_api_configured() {
        match ensure_authenticated_and_case_interactive(term, backend)? {
            Some(exit) => return Ok(exit),
            None => {}
        }
    }

    let items: Vec<MenuDisplayItem<'_>> = ADVANCED_SEARCH_SCOPES
        .iter()
        .enumerate()
        .map(|(i, s)| MenuDisplayItem {
            number: i + 1,
            label: s.label(),
            description: s.readiness_note(),
        })
        .collect();

    loop {
        let choice = match term.select_from_list("Select Advanced Deep Search Module", &items, true)
        {
            Ok(act) => act,
            Err(CliError::InvalidSelection { reason }) => {
                term.write_line(&format!("Error: {reason}"))?;
                continue;
            }
            Err(e) => return Err(e),
        };

        let scope = match choice {
            MenuAction::Select(idx) => ADVANCED_SEARCH_SCOPES[idx],
            MenuAction::Back => return Ok(WorkflowExit::BackToMain),
            MenuAction::Exit => return Ok(WorkflowExit::ExitApp),
        };

        if backend.has_api_configured() {
            if let CapabilityAvailability::Unsupported { reason } =
                backend.advanced_scope_capability(scope)
            {
                term.write_line("")?;
                term.write_line(&format!("[UNSUPPORTED CAPABILITY: {}]", scope.label()))?;
                term.write_line(reason)?;
                term.write_line(
                    "Refusing to replace unsupported scope with a generic Normal Search.",
                )?;
                continue;
            }
            if matches!(
                scope,
                AdvancedSearchScope::CrossPlatformCorrelation
                    | AdvancedSearchScope::EvidenceBackedRelationships
            ) {
                match run_intel_interactive_menu(term, backend)? {
                    WorkflowExit::Completed => return Ok(WorkflowExit::Completed),
                    WorkflowExit::BackToMain => continue,
                    WorkflowExit::ExitApp => return Ok(WorkflowExit::ExitApp),
                }
            }
        }

        let target_types = [
            MenuDisplayItem {
                number: 1,
                label: "Domain",
                description: "DNS/RDAP/infrastructure target (e.g. example.org)",
            },
            MenuDisplayItem {
                number: 2,
                label: "IP Address",
                description: "Public IPv4 or IPv6 address",
            },
            MenuDisplayItem {
                number: 3,
                label: "CVE Identifier",
                description: "Vulnerability ID in CVE-YYYY-NNNN format",
            },
            MenuDisplayItem {
                number: 4,
                label: "Username",
                description: "Handle for conservative cross-platform correlation",
            },
            MenuDisplayItem {
                number: 5,
                label: "Email Address",
                description: "Email for authorized/supported intelligence checks",
            },
        ];

        let kind_act = match term.select_from_list("Select Target Kind", &target_types, true) {
            Ok(act) => act,
            Err(CliError::InvalidSelection { reason }) => {
                term.write_line(&format!("Error: {reason}"))?;
                continue;
            }
            Err(e) => return Err(e),
        };

        let ext_kind = match kind_act {
            MenuAction::Select(0) => ExtendedInputKind::Domain,
            MenuAction::Select(1) => ExtendedInputKind::IpAddress,
            MenuAction::Select(2) => ExtendedInputKind::CveId,
            MenuAction::Select(3) => ExtendedInputKind::Username,
            MenuAction::Select(_) => ExtendedInputKind::Email,
            MenuAction::Back => continue,
            MenuAction::Exit => return Ok(WorkflowExit::ExitApp),
        };

        let raw_target = term.read_line(&format!("Enter {} value: ", ext_kind.label()))?;
        let target = match validate_extended_input(ext_kind, &raw_target) {
            Ok(v) => v,
            Err(err) => {
                term.write_line(&format!("Validation error: {err}"))?;
                continue;
            }
        };

        term.write_line(&format!(
            "Confirm Advanced Search ({}) for {}: {}",
            scope.label(),
            target.label,
            target.redacted_preview
        ))?;
        let confirm = term.read_line("Proceed? [y/N]: ")?;
        if !matches!(parse_yes_no(&confirm), Ok(true)) {
            term.write_line("Advanced Search cancelled.")?;
            continue;
        }

        let req = AdvancedSearchRequest { scope, target };
        match backend.execute_advanced_search(&req) {
            Ok(outcome) => render_outcome(term, &outcome)?,
            Err(err) => render_interactive_backend_error(term, &err, None)?,
        }

        return Ok(WorkflowExit::Completed);
    }
}

/// Direct CLI invocation for `anviksha advanced-search`.
pub fn run_advanced_search_direct(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
    args: &ScopeTargetArgs,
) -> CliResult<()> {
    let scope_key = args.scope.as_deref().unwrap_or("correlation");
    let scope = ADVANCED_SEARCH_SCOPES
        .iter()
        .copied()
        .find(|s| s.cli_key() == scope_key)
        .ok_or_else(|| CliError::InvalidSelection {
            reason: format!(
                "unknown advanced-search scope `{scope_key}`; supported: correlation, infrastructure, attack-surface, cve, relationships"
            ),
        })?;

    if backend.has_api_configured() {
        if let CapabilityAvailability::Unsupported { reason } =
            backend.advanced_scope_capability(scope)
        {
            return Err(CliError::UnsupportedCapability {
                scope: scope.label(),
                reason: reason.to_owned(),
            });
        }
    }

    let raw_target = args.target.as_deref().ok_or(CliError::InvalidInput {
        field: "target",
        reason: "--target is required in non-interactive advanced-search mode",
    })?;

    let target = validate_extended_input(ExtendedInputKind::CveId, raw_target)
        .or_else(|_| validate_extended_input(ExtendedInputKind::IpAddress, raw_target))
        .or_else(|_| validate_extended_input(ExtendedInputKind::Domain, raw_target))
        .or_else(|_| validate_extended_input(ExtendedInputKind::Email, raw_target))
        .or_else(|_| validate_extended_input(ExtendedInputKind::Username, raw_target))?;

    if !args.confirm {
        term.write_line(&format!(
            "Advanced Search validated ({} -> {}). Re-run with `--confirm` to dispatch.",
            scope.label(),
            target.redacted_preview
        ))?;
        return Ok(());
    }

    select_explicit_case_if_needed(backend, args.case.as_deref())?;
    let req = AdvancedSearchRequest { scope, target };
    let outcome = backend.execute_advanced_search(&req)?;
    render_outcome(term, &outcome)
}

/// Interactive authentication submenu (used inside Settings; keeps main menu strictly 4 options).
pub fn run_auth_interactive(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
) -> CliResult<WorkflowExit> {
    let items = [
        MenuDisplayItem {
            number: 1,
            label: "Login via OIDC PKCE (System Browser)",
            description: "Uses Authorization Code + S256 PKCE without password prompts",
        },
        MenuDisplayItem {
            number: 2,
            label: "Inspect Session & Trusted Investigator Identity",
            description: "Displays DB-resolved identity, role, expiry, and keyring status",
        },
        MenuDisplayItem {
            number: 3,
            label: "Logout (Clear Local Credentials)",
            description: "Clears local keyring/RAM tokens cleanly",
        },
    ];

    loop {
        let choice = match term.select_from_list("AUTHENTICATION & SESSION", &items, true) {
            Ok(c) => c,
            Err(CliError::InvalidSelection { reason }) => {
                term.write_line(&format!("Error: {reason}"))?;
                continue;
            }
            Err(e) => return Err(e),
        };

        match choice {
            MenuAction::Back => return Ok(WorkflowExit::BackToMain),
            MenuAction::Exit => return Ok(WorkflowExit::ExitApp),
            MenuAction::Select(0) => {
                let sess_info = backend.session_status();
                let mut persist = sess_info.token_store_available;
                if !persist {
                    term.write_line(&format!(
                        "Notice: OS credential store `{}` is unavailable on this host.",
                        sess_info.token_store_backend
                    ))?;
                    let confirm = term.read_line(
                        "Continue with ephemeral RAM-only session (no disk storage)? [y/N]: ",
                    )?;
                    if !matches!(parse_yes_no(&confirm), Ok(true)) {
                        term.write_line("Login cancelled.")?;
                        continue;
                    }
                    persist = false;
                }

                let mut url_printer = |url: &str, opened: bool| -> CliResult<()> {
                    term.write_line("")?;
                    if opened {
                        term.write_line("Opened system browser for OIDC PKCE authentication.")?;
                    } else {
                        term.write_line("Open this URL in your browser to authenticate:")?;
                    }
                    term.write_line(&format!("  {url}"))?;
                    term.write_line("Waiting for localhost loopback callback...")?;
                    Ok(())
                };

                match backend.auth_login(persist, &mut url_printer) {
                    Ok(view) => {
                        term.write_line("Authentication succeeded.")?;
                        render_session_status(term, &view)?;
                    }
                    Err(err) => render_interactive_backend_error(term, &err, None)?,
                }
            }
            MenuAction::Select(1) => {
                let view = backend.session_status();
                render_session_status(term, &view)?;
            }
            MenuAction::Select(_) => match backend.auth_logout() {
                Ok(rep) => {
                    term.write_line("")?;
                    term.write_line(&format!(
                        "Local credentials cleared: {}",
                        rep.local_credentials_cleared
                    ))?;
                    term.write_line(&format!(
                        "Server-side revocation   : {}",
                        if rep.server_revocation_supported {
                            "supported"
                        } else {
                            "NOT_IMPLEMENTED (stateless JWTs expire at `exp`)"
                        }
                    ))?;
                    term.write_line(&format!("Notice: {}", rep.notice))?;
                }
                Err(err) => render_interactive_backend_error(term, &err, None)?,
            },
        }
    }
}

/// Interactive case management submenu (used inside Settings & when selecting an active case).
pub fn run_case_management_interactive(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
) -> CliResult<WorkflowExit> {
    let items = [
        MenuDisplayItem {
            number: 1,
            label: "List Accessible Cases",
            description: "Queries GET /api/v1/cases with authenticated investigator permissions",
        },
        MenuDisplayItem {
            number: 2,
            label: "Select Active Case",
            description: "Verifies case access via API before assigning active context",
        },
        MenuDisplayItem {
            number: 3,
            label: "View Active Case Details",
            description: "Displays verified metadata for the currently selected case",
        },
        MenuDisplayItem {
            number: 4,
            label: "Create New Case",
            description: "Creates a case (requires LeadInvestigator or Admin role)",
        },
    ];

    loop {
        let choice = match term.select_from_list("CASE MANAGEMENT", &items, true) {
            Ok(c) => c,
            Err(CliError::InvalidSelection { reason }) => {
                term.write_line(&format!("Error: {reason}"))?;
                continue;
            }
            Err(e) => return Err(e),
        };

        match choice {
            MenuAction::Back => return Ok(WorkflowExit::BackToMain),
            MenuAction::Exit => return Ok(WorkflowExit::ExitApp),
            MenuAction::Select(0) => match backend.list_cases() {
                Ok(cases) => render_case_list(term, &cases)?,
                Err(err) => render_interactive_backend_error(term, &err, None)?,
            },
            MenuAction::Select(1) => match select_case_from_api_prompt(term, backend)? {
                Some(WorkflowExit::ExitApp) => return Ok(WorkflowExit::ExitApp),
                _ => {}
            },
            MenuAction::Select(2) => {
                let Some(active) = backend.selected_case() else {
                    term.write_line("No case is currently selected.")?;
                    continue;
                };
                match backend.select_case(&active) {
                    Ok(case) => render_case_detail(term, &case)?,
                    Err(err) => render_interactive_backend_error(term, &err, None)?,
                }
            }
            MenuAction::Select(_) => {
                let id = term.read_line("Enter new Case ID (e.g. case-2026-01): ")?;
                let code = term.read_line("Enter Case Code (e.g. INV-2026-01): ")?;
                let title = term.read_line("Enter Case Title: ")?;
                match backend.create_case(&id, &code, &title) {
                    Ok(created) => {
                        term.write_line("Case created successfully:")?;
                        render_case_detail(term, &created)?;
                        if let Ok(cid) = CaseId::new(&created.id) {
                            let _ = backend.select_case(&cid);
                        }
                    }
                    Err(err) => render_interactive_backend_error(term, &err, None)?,
                }
            }
        }
    }
}

/// Direct `anviksha auth ...` execution.
pub fn run_auth_direct(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
    args: &AuthArgs,
) -> CliResult<()> {
    match args.action {
        AuthCommand::Login { no_keyring } => {
            let persist = !no_keyring;
            let mut on_url = |url: &str, opened: bool| -> CliResult<()> {
                if opened {
                    term.write_line("Opened system browser for OIDC PKCE login.")?;
                } else {
                    term.write_line("Open this authorization URL in a browser:")?;
                }
                term.write_line(&format!("  {url}"))?;
                Ok(())
            };
            let view = backend.auth_login(persist, &mut on_url)?;
            render_session_status(term, &view)
        }
        AuthCommand::Status => {
            let view = backend.session_status();
            render_session_status(term, &view)
        }
        AuthCommand::Logout => {
            let rep = backend.auth_logout()?;
            term.write_line(&rep.notice)
        }
    }
}

/// Direct `anviksha cases ...` execution.
pub fn run_cases_direct(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
    args: &CasesArgs,
) -> CliResult<()> {
    match &args.action {
        CasesCommand::List => {
            let cases = backend.list_cases()?;
            render_case_list(term, &cases)
        }
        CasesCommand::Show { id } => {
            let cid = CaseId::new(id).map_err(|_| CliError::InvalidInput {
                field: "id",
                reason: "invalid case identifier format",
            })?;
            let case = backend.select_case(&cid)?;
            render_case_detail(term, &case)
        }
        CasesCommand::Create { id, code, title } => {
            let created = backend.create_case(id, code, title)?;
            render_case_detail(term, &created)
        }
    }
}

fn ensure_authenticated_and_case_interactive(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
) -> CliResult<Option<WorkflowExit>> {
    let sess = backend.session_status();
    if !sess.authenticated || sess.expired {
        term.write_line("")?;
        term.write_line(if sess.expired {
            "[SESSION EXPIRED] Re-authenticate via Settings -> Authentication before running searches."
        } else {
            "[AUTHENTICATION REQUIRED] Sign in via Settings -> Authentication (OIDC PKCE) first."
        })?;
        return Ok(Some(WorkflowExit::BackToMain));
    }

    if backend.selected_case().is_some() {
        return Ok(None);
    }

    term.write_line("")?;
    term.write_line("No active case is currently selected. Select an authorized case first:")?;
    match select_case_from_api_prompt(term, backend)? {
        Some(WorkflowExit::ExitApp) => Ok(Some(WorkflowExit::ExitApp)),
        Some(WorkflowExit::BackToMain) => Ok(Some(WorkflowExit::BackToMain)),
        Some(WorkflowExit::Completed) => {
            if backend.selected_case().is_some() {
                Ok(None)
            } else {
                Ok(Some(WorkflowExit::BackToMain))
            }
        }
        None => Ok(Some(WorkflowExit::BackToMain)),
    }
}

fn select_case_from_api_prompt(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
) -> CliResult<Option<WorkflowExit>> {
    let cases = match backend.list_cases() {
        Ok(list) => list,
        Err(err) => {
            render_interactive_backend_error(term, &err, None)?;
            return Ok(Some(WorkflowExit::BackToMain));
        }
    };

    if cases.is_empty() {
        term.write_line("No accessible cases found for this investigator.")?;
        return Ok(Some(WorkflowExit::BackToMain));
    }

    let labels: Vec<String> = cases
        .iter()
        .map(|c| format!("{} — {} [{}]", c.case_code, c.title, c.status))
        .collect();
    let items: Vec<MenuDisplayItem<'_>> = cases
        .iter()
        .enumerate()
        .map(|(i, c)| MenuDisplayItem {
            number: i + 1,
            label: c.id.as_str(),
            description: labels[i].as_str(),
        })
        .collect();

    loop {
        let act = match term.select_from_list("Select Authorized Case", &items, true) {
            Ok(a) => a,
            Err(CliError::InvalidSelection { reason }) => {
                term.write_line(&format!("Error: {reason}"))?;
                continue;
            }
            Err(e) => return Err(e),
        };

        return match act {
            MenuAction::Back => Ok(Some(WorkflowExit::BackToMain)),
            MenuAction::Exit => Ok(Some(WorkflowExit::ExitApp)),
            MenuAction::Select(idx) => {
                let raw_id = &cases[idx].id;
                let cid = CaseId::new(raw_id).map_err(|_| CliError::ApiRequestFailed {
                    status_code: None,
                    error_code: "INVALID_CASE_ID".to_owned(),
                    message: "API returned invalid case ID".to_owned(),
                    request_id: None,
                })?;
                match backend.select_case(&cid) {
                    Ok(case) => {
                        term.write_line(&format!("Selected active case: {}", case.id))?;
                        Ok(Some(WorkflowExit::Completed))
                    }
                    Err(err) => {
                        render_interactive_backend_error(term, &err, None)?;
                        Ok(Some(WorkflowExit::BackToMain))
                    }
                }
            }
        };
    }
}

fn select_explicit_case_if_needed(
    backend: &dyn CliBackend,
    raw_case: Option<&str>,
) -> CliResult<()> {
    if !backend.has_api_configured() {
        return Ok(());
    }
    if let Some(cid_str) = raw_case {
        let cid = CaseId::new(cid_str).map_err(|_| CliError::InvalidInput {
            field: "case",
            reason: "invalid --case identifier format",
        })?;
        backend.select_case(&cid)?;
        return Ok(());
    }
    if backend.selected_case().is_none() {
        return Err(CliError::InvalidInput {
            field: "case",
            reason: "--case <CASE_ID> is required when dispatching investigations to the API",
        });
    }
    Ok(())
}

fn render_interactive_backend_error(
    term: &mut dyn TerminalSession,
    err: &CliError,
    extra_note: Option<&str>,
) -> CliResult<()> {
    term.write_line("")?;
    match err {
        CliError::BackendUnavailable { reason } => {
            term.write_line("[SERVICE UNAVAILABLE]")?;
            term.write_line(reason)?;
        }
        CliError::AuthenticationRequired { reason } => {
            term.write_line("[401 UNAUTHENTICATED]")?;
            term.write_line(reason)?;
        }
        CliError::PermissionDenied { reason, request_id } => {
            term.write_line("[403 PERMISSION DENIED]")?;
            if let Some(rid) = request_id {
                term.write_line(&format!("{reason} (request_id={rid})"))?;
            } else {
                term.write_line(reason)?;
            }
        }
        CliError::ResourceNotFound {
            resource,
            request_id,
        } => {
            term.write_line("[404 RESOURCE NOT FOUND]")?;
            if let Some(rid) = request_id {
                term.write_line(&format!("{resource} (request_id={rid})"))?;
            } else {
                term.write_line(resource)?;
            }
        }
        CliError::UnsupportedCapability { scope, reason } => {
            term.write_line(&format!("[UNSUPPORTED CAPABILITY: {scope}]"))?;
            term.write_line(reason)?;
        }
        other => {
            term.write_line("[ERROR]")?;
            term.write_line(&other.to_string())?;
        }
    }
    if let Some(note) = extra_note {
        term.write_line(note)?;
    }
    Ok(())
}

fn render_outcome(
    term: &mut dyn TerminalSession,
    outcome: &SearchExecutionOutcome,
) -> CliResult<()> {
    term.write_line("")?;
    term.write_line(&format!("Investigation Mode : {}", outcome.mode.as_str()))?;
    if let Some(ref inv_id) = outcome.investigation_id {
        term.write_line(&format!("Investigation ID   : {inv_id}"))?;
    }
    if let Some(ref cid) = outcome.case_id {
        term.write_line(&format!("Case ID            : {cid}"))?;
    }
    if let Some(ref rid) = outcome.request_id {
        term.write_line(&format!("API Request ID     : {rid}"))?;
    }
    term.write_line(&format!("Status             : {}", outcome.status_label))?;
    term.write_line(&format!("Summary            : {}", outcome.summary))?;

    if !outcome.connector_reports.is_empty() {
        term.write_line("Connector Reports:")?;
        for rep in &outcome.connector_reports {
            term.write_line(&format!(
                "  - {} (dispatch={}, state={}, results={:?})",
                rep.connector_id, rep.status_at_dispatch, rep.state, rep.result_count
            ))?;
        }
    }
    if !outcome.skipped_connectors.is_empty() {
        term.write_line("Skipped Connectors:")?;
        for (id, st) in &outcome.skipped_connectors {
            term.write_line(&format!("  - {id} ({st})"))?;
        }
    }
    if !outcome.findings.is_empty() {
        term.write_line("Findings:")?;
        for f in &outcome.findings {
            render_finding(term, f)?;
        }
    }
    Ok(())
}

fn render_finding(term: &mut dyn TerminalSession, f: &CliFindingView) -> CliResult<()> {
    term.write_line(&format!(
        "  * [{}] {} | origin={} | confidence={} | evidence={}",
        f.status, f.finding_id, f.origin_classification, f.confidence_level, f.evidence_id
    ))?;
    term.write_line(&format!(
        "    source={} ({}) | collected_at={}",
        f.source_id, f.source_locator, f.collected_at
    ))?;
    match (
        f.source_timestamp_utc.as_deref(),
        f.source_timestamp_unavailable_reason.as_deref(),
    ) {
        (Some(ts), _) => term.write_line(&format!("    source_timestamp_utc={ts}"))?,
        (None, Some(reason)) => {
            term.write_line(&format!("    source_timestamp=UNAVAILABLE ({reason})"))?
        }
        (None, None) => term.write_line("    source_timestamp=UNAVAILABLE")?,
    }
    if let Some(ref sha) = f.evidence_sha256 {
        term.write_line(&format!("    evidence_sha256={sha}"))?;
    }
    term.write_line(&format!("    detail: {}", f.summary_or_status_detail))
}

fn render_session_status(
    term: &mut dyn TerminalSession,
    view: &crate::backend::SessionStatusView,
) -> CliResult<()> {
    term.write_line("")?;
    term.write_line("[SESSION & AUTHENTICATION STATUS]")?;
    term.write_line(&format!("  API Configured    : {}", view.api_configured))?;
    term.write_line(&format!("  OIDC Configured   : {}", view.oidc_configured))?;
    if let Some(ref iss) = view.oidc_issuer {
        term.write_line(&format!("  OIDC Issuer       : {iss}"))?;
    }
    term.write_line(&format!(
        "  Credential Store  : {} (available={})",
        view.token_store_backend, view.token_store_available
    ))?;
    term.write_line(&format!("  Authenticated     : {}", view.authenticated))?;
    if view.authenticated {
        term.write_line(&format!("  Expired           : {}", view.expired))?;
        term.write_line(&format!("  Refresh Supported : {}", view.has_refresh_token))?;
    }
    if let Some(ref id) = view.trusted_identity {
        term.write_line(&format!(
            "  Investigator      : {} ({}, role={}, active={})",
            id.investigator_id, id.username, id.role, id.active
        ))?;
        term.write_line(&format!(
            "  Authorized Cases  : {}",
            if id.authorized_case_ids.is_empty() {
                "none".to_owned()
            } else {
                id.authorized_case_ids.join(", ")
            }
        ))?;
    }
    term.write_line(&format!(
        "  Active Case       : {}",
        view.active_case_id.as_deref().unwrap_or("NONE")
    ))?;
    Ok(())
}

fn render_case_list(term: &mut dyn TerminalSession, cases: &[ApiCaseSummary]) -> CliResult<()> {
    term.write_line("")?;
    term.write_line(&format!("[ACCESSIBLE CASES ({})]", cases.len()))?;
    if cases.is_empty() {
        term.write_line("  No cases authorized for this investigator.")?;
        return Ok(());
    }
    for c in cases {
        term.write_line(&format!(
            "  - {} | code={} | title={} | status={} | lead={}",
            c.id, c.case_code, c.title, c.status, c.lead_investigator_id
        ))?;
    }
    Ok(())
}

fn render_case_detail(term: &mut dyn TerminalSession, c: &ApiCaseSummary) -> CliResult<()> {
    term.write_line("")?;
    term.write_line("[CASE DETAILS]")?;
    term.write_line(&format!("  Case ID         : {}", c.id))?;
    term.write_line(&format!("  Case Code       : {}", c.case_code))?;
    term.write_line(&format!("  Title           : {}", c.title))?;
    term.write_line(&format!("  Status          : {}", c.status))?;
    term.write_line(&format!("  Lead            : {}", c.lead_investigator_id))?;
    term.write_line(&format!("  Created At      : {}", c.created_at))?;
    Ok(())
}

/// Interactive cross-platform correlation, entity/relationship inspection, review, and timeline menu
/// exposed cleanly inside Option 3 (Advanced Deep Search).
fn run_intel_interactive_menu(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
) -> CliResult<WorkflowExit> {
    let items = [
        MenuDisplayItem {
            number: 1,
            label: "Run Case Correlation",
            description:
                "Correlate findings and verified vault evidence into persistent graph edges",
        },
        MenuDisplayItem {
            number: 2,
            label: "View Case Entities",
            description: "List persisted cross-platform entities with redacted labels",
        },
        MenuDisplayItem {
            number: 3,
            label: "Inspect Entity Detail & Content",
            description: "Inspect a single entity ID, connected edges, and content timeline",
        },
        MenuDisplayItem {
            number: 4,
            label: "View Relationships & Conflicts",
            description: "List suggested/accepted/rejected/needs-review edges and conflicts",
        },
        MenuDisplayItem {
            number: 5,
            label: "Inspect Relationship Evidence",
            description: "View signals, conflicts, evidence IDs, and review history for an edge",
        },
        MenuDisplayItem {
            number: 6,
            label: "Submit Review Decision",
            description: "Accept, reject, or mark a relationship NEEDS_REVIEW with reason",
        },
        MenuDisplayItem {
            number: 7,
            label: "View Unified Case Timeline",
            description: "Chronological timeline preserving unavailable source timestamps",
        },
        MenuDisplayItem {
            number: 8,
            label: "Query Cross-Platform Intelligence",
            description: "Query profiles by username, conflicting evidence, or multi-source nodes",
        },
    ];

    loop {
        let act = match term.select_from_list("INTELLIGENCE CORRELATION & REVIEW", &items, true) {
            Ok(a) => a,
            Err(CliError::InvalidSelection { reason }) => {
                term.write_line(&format!("Error: {reason}"))?;
                continue;
            }
            Err(e) => return Err(e),
        };

        match act {
            MenuAction::Back => return Ok(WorkflowExit::BackToMain),
            MenuAction::Exit => return Ok(WorkflowExit::ExitApp),
            MenuAction::Select(0) => match backend.correlate_case() {
                Ok(sum) => {
                    term.write_line(&format!(
                        "Correlated case `{}`: entities={}, relationships={}, rejected_preserved={}, conflicts={}, history={}, timeline_events={}",
                        sum.case_id,
                        sum.entities_persisted,
                        sum.relationships_persisted,
                        sum.rejected_preserved_count,
                        sum.conflict_count,
                        sum.history_entries_recorded,
                        sum.timeline_event_count
                    ))?;
                }
                Err(err) => render_interactive_backend_error(term, &err, None)?,
            },
            MenuAction::Select(1) => match backend.list_intel_entities(None) {
                Ok(list) => render_intel_entities(term, &list)?,
                Err(err) => render_interactive_backend_error(term, &err, None)?,
            },
            MenuAction::Select(2) => {
                let eid = term.read_line("Enter Entity ID: ")?;
                match backend.get_intel_entity(eid.trim()) {
                    Ok(detail) => render_intel_entity_detail(term, &detail)?,
                    Err(err) => render_interactive_backend_error(term, &err, None)?,
                }
            }
            MenuAction::Select(3) => match backend.list_intel_relationships(None, false) {
                Ok(list) => render_intel_relationships(term, &list)?,
                Err(err) => render_interactive_backend_error(term, &err, None)?,
            },
            MenuAction::Select(4) => {
                let rid = term.read_line("Enter Relationship ID: ")?;
                match backend.get_intel_relationship(rid.trim()) {
                    Ok(detail) => render_intel_relationship_detail(term, &detail)?,
                    Err(err) => render_interactive_backend_error(term, &err, None)?,
                }
            }
            MenuAction::Select(5) => {
                let rid = term.read_line("Enter Relationship ID: ")?;
                let state = term.read_line("Enter new state (ACCEPTED/REJECTED/NEEDS_REVIEW): ")?;
                let ver_raw = term.read_line("Enter expected version number: ")?;
                let reason = term.read_line("Enter mandatory review reason: ")?;
                let ver: u64 = match ver_raw.trim().parse() {
                    Ok(v) if v >= 1 => v,
                    _ => {
                        term.write_line("Invalid expected_version (must be integer >= 1).")?;
                        continue;
                    }
                };
                match backend.review_intel_relationship(rid.trim(), state.trim(), ver, &reason) {
                    Ok(updated) => render_intel_relationships(term, &[updated])?,
                    Err(err) => render_interactive_backend_error(term, &err, None)?,
                }
            }
            MenuAction::Select(6) => match backend.get_case_timeline() {
                Ok(tl) => render_unified_timeline(term, &tl)?,
                Err(err) => render_interactive_backend_error(term, &err, None)?,
            },
            MenuAction::Select(_) => {
                let kind = term.read_line(
                    "Query kind (profiles_by_username / conflicting_evidence / multi_source_entities / content_by_entity): ",
                )?;
                let param = term.read_line("Optional parameter (username/entity_id or blank): ")?;
                let p_opt = if param.trim().is_empty() {
                    None
                } else {
                    Some(param.trim())
                };
                match backend.query_intel(kind.trim(), p_opt) {
                    Ok(res) => render_intel_query_result(term, &res)?,
                    Err(err) => render_interactive_backend_error(term, &err, None)?,
                }
            }
        }
    }
}

/// Direct `anviksha intel ...` CLI command execution.
pub fn run_intel_direct(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
    args: &IntelArgs,
) -> CliResult<()> {
    let case_opt = match &args.action {
        IntelCommand::Correlate { case }
        | IntelCommand::Entities { case, .. }
        | IntelCommand::Entity { case, .. }
        | IntelCommand::Relationships { case, .. }
        | IntelCommand::Relationship { case, .. }
        | IntelCommand::Review { case, .. }
        | IntelCommand::Timeline { case }
        | IntelCommand::Query { case, .. } => case.as_deref(),
    };
    select_explicit_case_if_needed(backend, case_opt)?;

    match &args.action {
        IntelCommand::Correlate { .. } => {
            let sum = backend.correlate_case()?;
            term.write_line("")?;
            term.write_line("[INTELLIGENCE CORRELATION COMPLETE]")?;
            term.write_line(&format!("  Case ID               : {}", sum.case_id))?;
            term.write_line(&format!(
                "  Entities Persisted    : {}",
                sum.entities_persisted
            ))?;
            term.write_line(&format!(
                "  Relationships Stored  : {}",
                sum.relationships_persisted
            ))?;
            term.write_line(&format!(
                "  Rejected Preserved    : {}",
                sum.rejected_preserved_count
            ))?;
            term.write_line(&format!("  Conflicts Detected    : {}", sum.conflict_count))?;
            term.write_line(&format!(
                "  History Entries       : {}",
                sum.history_entries_recorded
            ))?;
            term.write_line(&format!(
                "  Timeline Events       : {}",
                sum.timeline_event_count
            ))?;
            term.write_line(&format!("  Assessed At (UTC)     : {}", sum.assessed_at))
        }
        IntelCommand::Entities { entity_type, .. } => {
            let list = backend.list_intel_entities(entity_type.as_deref())?;
            render_intel_entities(term, &list)
        }
        IntelCommand::Entity { id, .. } => {
            let detail = backend.get_intel_entity(id)?;
            render_intel_entity_detail(term, &detail)
        }
        IntelCommand::Relationships {
            state,
            conflicts_only,
            ..
        } => {
            let list = backend.list_intel_relationships(state.as_deref(), *conflicts_only)?;
            render_intel_relationships(term, &list)
        }
        IntelCommand::Relationship { id, .. } => {
            let detail = backend.get_intel_relationship(id)?;
            render_intel_relationship_detail(term, &detail)
        }
        IntelCommand::Review {
            id,
            state,
            version,
            reason,
            ..
        } => {
            let updated = backend.review_intel_relationship(id, state, *version, reason)?;
            term.write_line("")?;
            term.write_line("[RELATIONSHIP REVIEW RECORDED]")?;
            render_intel_relationships(term, &[updated])
        }
        IntelCommand::Timeline { .. } => {
            let tl = backend.get_case_timeline()?;
            render_unified_timeline(term, &tl)
        }
        IntelCommand::Query { kind, param, .. } => {
            let res = backend.query_intel(kind, param.as_deref())?;
            render_intel_query_result(term, &res)
        }
    }
}

fn render_intel_entities(
    term: &mut dyn TerminalSession,
    entities: &[ApiIntelEntitySummary],
) -> CliResult<()> {
    term.write_line("")?;
    term.write_line(&format!("[INTELLIGENCE ENTITIES ({})]", entities.len()))?;
    for e in entities {
        term.write_line(&format!(
            "  * {} | {} | {} | platforms=[{}] | origin={} | evidence=[{}]",
            e.entity_id,
            e.entity_type,
            e.redacted_label,
            e.source_platforms.join(","),
            e.origin_classification,
            e.evidence_ids.join(",")
        ))?;
    }
    Ok(())
}

fn render_intel_entity_detail(
    term: &mut dyn TerminalSession,
    detail: &ApiIntelEntityDetail,
) -> CliResult<()> {
    render_intel_entities(term, std::slice::from_ref(&detail.entity))?;
    render_intel_relationships(term, &detail.relationships)?;
    term.write_line(&format!(
        "  Related Timeline Events: {}",
        detail.timeline_events.len()
    ))?;
    for ev in &detail.timeline_events {
        term.write_line(&format!(
            "    - {} [{} / {}] ts={} | {}",
            ev.event_id,
            ev.kind,
            ev.platform,
            ev.source_timestamp_utc.as_deref().unwrap_or("UNAVAILABLE"),
            ev.summary
        ))?;
    }
    Ok(())
}

fn render_intel_relationships(
    term: &mut dyn TerminalSession,
    rels: &[ApiIntelRelationshipSummary],
) -> CliResult<()> {
    term.write_line("")?;
    term.write_line(&format!("[INTELLIGENCE RELATIONSHIPS ({})]", rels.len()))?;
    for r in rels {
        term.write_line(&format!(
            "  * {} | {} -> {} | {} | state={} (v{}) | score={}/100 | conflicts={} | evidence=[{}]",
            r.relationship_id,
            r.source_entity_id,
            r.target_entity_id,
            r.classification,
            r.review_state,
            r.version,
            r.score,
            r.conflicts.len(),
            r.evidence_ids.join(",")
        ))?;
        term.write_line(&format!("    reason: {}", r.explanation))?;
    }
    Ok(())
}

fn render_intel_relationship_detail(
    term: &mut dyn TerminalSession,
    detail: &ApiIntelRelationshipDetail,
) -> CliResult<()> {
    render_intel_relationships(term, std::slice::from_ref(&detail.relationship))?;
    term.write_line(&format!(
        "  Endpoints: {} ({}) <-> {} ({})",
        detail.source_entity.entity_id,
        detail.source_entity.redacted_label,
        detail.target_entity.entity_id,
        detail.target_entity.redacted_label
    ))?;
    if !detail.decisions.is_empty() {
        term.write_line("  Investigator Review Decisions:")?;
        for d in &detail.decisions {
            term.write_line(&format!(
                "    - {} | {} -> {} by {} at {} | {}",
                d.decision_id,
                d.previous_state,
                d.new_state,
                d.investigator_id,
                d.decided_at,
                d.reason
            ))?;
        }
    }
    if !detail.history.is_empty() {
        term.write_line("  Correlation History:")?;
        for h in &detail.history {
            term.write_line(&format!(
                "    - {} | {} | score={}/100 | independent_ev={} | {}",
                h.history_id, h.classification, h.score, h.independent_evidence_count, h.note
            ))?;
        }
    }
    Ok(())
}

fn render_unified_timeline(
    term: &mut dyn TerminalSession,
    tl: &ApiUnifiedTimeline,
) -> CliResult<()> {
    term.write_line("")?;
    term.write_line(&format!(
        "[UNIFIED CASE TIMELINE: {} ({} events; source={}, capture={}, review={}, unavailable_ts={}, confirmed_del={}, missing_not_deleted={})]",
        tl.case_id,
        tl.events.len(),
        tl.source_event_count,
        tl.collection_event_count,
        tl.investigator_action_count,
        tl.unavailable_timestamp_count,
        tl.confirmed_deletion_count,
        tl.no_longer_visible_count
    ))?;
    for ev in &tl.events {
        term.write_line(&format!(
            "  * {} | {} ({}) | {} | src_ts={} | col_ts={} | confirmed_del={} | {}",
            ev.event_id,
            ev.kind,
            ev.origin_category,
            ev.platform,
            ev.source_timestamp_utc.as_deref().unwrap_or("UNAVAILABLE"),
            ev.collected_at,
            ev.confirmed_deletion,
            ev.summary
        ))?;
    }
    Ok(())
}

fn render_intel_query_result(
    term: &mut dyn TerminalSession,
    res: &ApiIntelQueryResponse,
) -> CliResult<()> {
    term.write_line("")?;
    term.write_line(&format!(
        "[CROSS-PLATFORM QUERY: {} (case={})]",
        res.query_label, res.case_id
    ))?;
    for note in &res.summary_notes {
        term.write_line(&format!("  Note: {note}"))?;
    }
    if !res.entities.is_empty() {
        render_intel_entities(term, &res.entities)?;
    }
    if !res.relationships.is_empty() {
        render_intel_relationships(term, &res.relationships)?;
    }
    if !res.timeline_events.is_empty() {
        term.write_line(&format!(
            "  Timeline Events ({}):",
            res.timeline_events.len()
        ))?;
        for ev in &res.timeline_events {
            term.write_line(&format!(
                "    - {} | {} | ts={} | {}",
                ev.event_id,
                ev.kind,
                ev.source_timestamp_utc.as_deref().unwrap_or("UNAVAILABLE"),
                ev.summary
            ))?;
        }
    }
    Ok(())
}
