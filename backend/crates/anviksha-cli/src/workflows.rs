//! Investigation, case management, and authentication workflows for `anviksha-cli`.

use anviksha_core::CaseId;

use crate::api_client::ApiCaseSummary;
use crate::backend::{
    AdvancedSearchRequest, CapabilityAvailability, CliBackend, CliFindingView, DeepSearchRequest,
    DeepSearchScope, SearchExecutionOutcome, ADVANCED_SEARCH_SCOPES, DEEP_SEARCH_SCOPES,
};
use crate::cli::{
    AuthArgs, AuthCommand, CasesArgs, CasesCommand, NormalSearchArgs, ScopeTargetArgs,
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
