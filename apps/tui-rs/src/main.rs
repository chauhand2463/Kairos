//! `kairos-tui` entry point: CLI, terminal guard, input thread, async event loop.

use std::collections::BTreeMap;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use crossterm::cursor::Show;
use crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::{CrosstermBackend, TestBackend};
use tokio::sync::mpsc;

use kairos_tui::app::{App, ConfirmAction, Modal, Tab};
use kairos_tui::config::{CliOverrides, Config};
use kairos_tui::error::TuiError;
use kairos_tui::events::AppEvent;
use kairos_tui::forms::{self, CreateWizard, FormPurpose};
use kairos_tui::{logging, ui};

#[derive(Parser, Debug)]
#[command(
    name = "kairos-tui",
    version,
    about = "Kairos operator console - a Rust + Ratatui client for the Application API"
)]
struct Cli {
    /// Application API base URL (default http://127.0.0.1:8000)
    #[arg(long, value_name = "URL")]
    api_url: Option<String>,
    /// Bearer token value (prefer KAIROS_API_TOKEN or --token-file; visible in process lists)
    #[arg(long, value_name = "TOKEN")]
    token: Option<String>,
    /// File containing the bearer token
    #[arg(long, value_name = "PATH")]
    token_file: Option<PathBuf>,
    /// TOML configuration file (default .kairos/tui.toml)
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
    /// Skip the startup splash
    #[arg(long)]
    no_splash: bool,
    /// Force ASCII glyphs instead of Unicode
    #[arg(long)]
    ascii: bool,
    /// Validate configuration and render every screen headlessly; makes no network calls
    #[arg(long)]
    check: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("kairos-tui: {error}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, TuiError> {
    let overrides = CliOverrides {
        config: cli.config,
        api_url: cli.api_url,
        token: cli.token,
        token_file: cli.token_file,
        ascii: cli.ascii,
        no_splash: cli.no_splash,
        check: cli.check,
    };
    let env: BTreeMap<String, String> = std::env::vars_os()
        .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
        .collect();
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let config = Config::resolve(&overrides, &env, &cwd)?;

    if config.check {
        run_check(&config)?;
        return Ok(ExitCode::SUCCESS);
    }

    let logging_ok = logging::init(&config.log_file);
    tracing::info!(
        api_url = %config.api_url,
        token_source = %config.token_source,
        logging_ok,
        "starting kairos-tui"
    );
    run_tui(config, &cwd)?;
    Ok(ExitCode::SUCCESS)
}

/// Headless self-check used by `--check`: verifies config resolution and renders
/// every tab and modal at each supported breakpoint. Never touches the network.
fn run_check(config: &Config) -> Result<(), TuiError> {
    let sizes: [(u16, u16); 5] = [(40, 12), (60, 20), (80, 24), (120, 40), (160, 50)];
    let mut screens = 0usize;
    let mut modals = 0usize;
    for (width, height) in sizes {
        let backend = TestBackend::new(width, height);
        let mut terminal = Terminal::new(backend)?;
        let mut app = App::offline(config);
        for tab in Tab::ALL {
            app.switch_tab(tab);
            terminal.draw(|frame| ui::render(frame, &mut app))?;
            screens += 1;
        }
        terminal.draw(|frame| ui::render_splash(frame, &app))?;
        modals += 1;

        app.switch_tab(Tab::Dashboard);
        app.open_info("Self-check", vec!["Read-only info modal".to_string()]);
        terminal.draw(|frame| ui::render(frame, &mut app))?;
        modals += 1;

        app.modal = Some(Modal::Form {
            purpose: FormPurpose::ReportGenerate {
                assessment_id: "check".to_string(),
            },
            form: forms::report_generate_form(),
            submitting: false,
        });
        terminal.draw(|frame| ui::render(frame, &mut app))?;
        modals += 1;

        app.modal = Some(Modal::ConfirmStart {
            assessment_id: "check".to_string(),
            name: "Self-check".to_string(),
            expected: "example.invalid".to_string(),
            input: Default::default(),
            lines: vec![
                "Start assessment 'Self-check' (check)?".to_string(),
                "Target origins: http://example.invalid".to_string(),
                "Type the authorized hostname 'example.invalid' to confirm.".to_string(),
            ],
            error: None,
            submitting: false,
        });
        terminal.draw(|frame| ui::render(frame, &mut app))?;
        modals += 1;

        app.modal = Some(Modal::Confirm {
            title: "Delete provider".to_string(),
            lines: vec!["Delete provider 'example'?".to_string()],
            action: ConfirmAction::DeleteProvider {
                provider_id: "example".to_string(),
            },
            error: None,
            submitting: false,
        });
        terminal.draw(|frame| ui::render(frame, &mut app))?;
        modals += 1;

        app.modal = Some(Modal::CreateWizard {
            wizard: CreateWizard::new(chrono::Utc::now()),
        });
        for step in 0..4 {
            if let Some(Modal::CreateWizard { wizard }) = app.modal.as_mut() {
                wizard.step = step;
            }
            terminal.draw(|frame| ui::render(frame, &mut app))?;
            modals += 1;
        }
        app.modal = None;
    }

    println!("kairos-tui {} self-check", env!("CARGO_PKG_VERSION"));
    println!("config: ok");
    println!("api_url: {}", config.api_url);
    println!("token_source: {}", config.token_source);
    println!("ascii: {}", config.ascii);
    println!(
        "rendered: {screens} tab screens and {modals} modal/splash renders across 40x12, 60x20, 80x24, 120x40, 160x50"
    );
    println!("network: no live API calls were made");
    println!("result: OK");
    Ok(())
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut out = io::stdout();
        if let Err(error) = execute!(out, EnterAlternateScreen, EnableBracketedPaste) {
            let _ = disable_raw_mode();
            return Err(error);
        }
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            DisableBracketedPaste,
            LeaveAlternateScreen,
            Show
        );
        let _ = disable_raw_mode();
    }
}

#[tokio::main]
async fn run_tui(config: Config, cwd: &std::path::Path) -> Result<(), TuiError> {
    if !io::stdout().is_terminal() {
        return Err(TuiError::Config(
            "stdout is not an interactive terminal; run with --check for the headless self-check"
                .into(),
        ));
    }
    // Relative paths in the TUI are resolved from the current directory at resolve time.
    let _ = cwd;

    let _guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    terminal.clear()?;

    let (tx, mut rx) = mpsc::unbounded_channel::<AppEvent>();
    let mut app = App::new(&config, tx.clone())?;

    let input_tx = tx.clone();
    let _input_thread = std::thread::spawn(move || {
        while let Ok(ev) = event::read() {
            if input_tx.send(AppEvent::Input(ev)).is_err() {
                break;
            }
        }
    });

    if !config.no_splash {
        terminal.draw(|frame| ui::render_splash(frame, &app))?;
        let remaining = Duration::from_millis(900);
        if let Ok(Some(ev)) = tokio::time::timeout(remaining, rx.recv()).await {
            app.handle_event(ev);
        }
    }

    let mut ticker = tokio::time::interval(Duration::from_millis(200));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        terminal.draw(|frame| ui::render(frame, &mut app))?;
        if app.quit {
            break;
        }
        tokio::select! {
            maybe = rx.recv() => {
                match maybe {
                    Some(ev) => app.handle_event(ev),
                    None => break,
                }
            }
            _ = ticker.tick() => app.handle_event(AppEvent::Tick),
        }
    }

    app.stop_stream();
    Ok(())
}
