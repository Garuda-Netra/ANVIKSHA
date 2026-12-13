//! Top-level application runner coordinating interactive and CLI invocation modes.

use crate::backend::CliBackend;
use crate::cli::{CliArgs, CliCommand};
use crate::error::{CliError, CliResult};
use crate::menu::{MainMenuOption, MenuAction, MAIN_MENU_OPTIONS};
use crate::settings::{run_settings_direct, run_settings_interactive};
use crate::ui::{render_branding_banner, MenuDisplayItem, TerminalSession};
use crate::workflows::{
    run_advanced_search_direct, run_advanced_search_interactive, run_auth_direct, run_cases_direct,
    run_deep_search_direct, run_deep_search_interactive, run_intel_direct,
    run_normal_search_direct, run_normal_search_interactive, WorkflowExit,
};

/// Executes ANVIKSHA CLI cleanly in either interactive mode or direct subcommand mode.
pub fn run_cli(
    args: CliArgs,
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
) -> CliResult<()> {
    render_branding_banner(term)?;

    let res = match args.command {
        None | Some(CliCommand::Interactive) => run_interactive_loop(term, backend),
        Some(CliCommand::NormalSearch(normal_args)) => {
            run_normal_search_direct(term, backend, &normal_args)
        }
        Some(CliCommand::DeepSearch(scope_args)) => {
            run_deep_search_direct(term, backend, &scope_args)
        }
        Some(CliCommand::AdvancedSearch(scope_args)) => {
            run_advanced_search_direct(term, backend, &scope_args)
        }
        Some(CliCommand::Settings { section }) => run_settings_direct(term, backend, section),
        Some(CliCommand::Auth(auth_args)) => run_auth_direct(term, backend, &auth_args),
        Some(CliCommand::Cases(cases_args)) => run_cases_direct(term, backend, &cases_args),
        Some(CliCommand::Intel(intel_args)) => run_intel_direct(term, backend, &intel_args),
    };

    if matches!(res, Err(CliError::Interrupted)) {
        term.write_line("")?;
        term.write_line("ANVIKSHA session terminated cleanly.")?;
        return Ok(());
    }

    res
}

/// Interactive loop exposing strictly the four required main options plus separate Exit.
pub fn run_interactive_loop(
    term: &mut dyn TerminalSession,
    backend: &dyn CliBackend,
) -> CliResult<()> {
    let menu_items: Vec<MenuDisplayItem<'_>> = MAIN_MENU_OPTIONS
        .iter()
        .map(|opt| MenuDisplayItem {
            number: opt.number(),
            label: opt.title(),
            description: opt.subtitle(),
        })
        .collect();

    loop {
        let choice = match term.select_from_list("MAIN MENU", &menu_items, false) {
            Ok(act) => act,
            Err(CliError::InvalidSelection { reason }) => {
                term.write_line(&format!("Invalid choice: {reason}"))?;
                continue;
            }
            Err(err) => return Err(err),
        };

        let selected = match choice {
            MenuAction::Select(idx) => MAIN_MENU_OPTIONS[idx],
            MenuAction::Back => continue,
            MenuAction::Exit => {
                term.write_line("Exiting ANVIKSHA. Goodbye.")?;
                return Ok(());
            }
        };

        let wf_exit = match selected {
            MainMenuOption::NormalSearch => run_normal_search_interactive(term, backend)?,
            MainMenuOption::DeepSearch => run_deep_search_interactive(term, backend)?,
            MainMenuOption::AdvancedDeepSearch => run_advanced_search_interactive(term, backend)?,
            MainMenuOption::Settings => run_settings_interactive(term, backend)?,
        };

        match wf_exit {
            WorkflowExit::Completed | WorkflowExit::BackToMain => continue,
            WorkflowExit::ExitApp => {
                term.write_line("Exiting ANVIKSHA. Goodbye.")?;
                return Ok(());
            }
        }
    }
}
