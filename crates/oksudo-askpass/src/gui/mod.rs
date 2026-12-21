mod approve;
mod passphrase;

use std::env;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iced::keyboard::{
    self, Key, Modifiers,
    key::{Code, Named, Physical},
};
use iced::widget::Id;
use iced::{Color, Element, Size, Subscription, Task, Theme, window};
use jiff::Timestamp;
use oksudo_core::config::Config;
use oksudo_core::credentials::password_passphrase_requirement;
use oksudo_core::process::{ProcessContext, format_caller_chain, sanitize_display};
use oksudo_core::{AppPaths, Error, Result};
use secrecy::SecretString;
use zeroize::Zeroizing;

const ANTI_FAT_FINGER_DELAY: Duration = Duration::from_millis(350);
const PASSPHRASE_TIMEOUT: Duration = Duration::from_secs(120);
pub(crate) const MUTED_TEXT: Color = Color::from_rgb8(148, 163, 184);

pub fn passphrase_input_id() -> Id {
    Id::new("oksudo-passphrase-input")
}

pub fn has_gui_session() -> bool {
    if env::var_os("OKSUDO_HEADLESS").is_some_and(|v| v == "1" || v == "true") {
        return false;
    }

    #[cfg(target_os = "macos")]
    {
        let in_ssh = ["SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT"]
            .iter()
            .any(|var| env::var_os(var).is_some_and(|v| !v.is_empty()));
        !in_ssh
    }

    #[cfg(not(target_os = "macos"))]
    {
        env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
            || env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
    }
}

pub enum DialogOutcome {
    Approved { passphrase: Option<SecretString> },
    Denied(String),
    Error(Error),
}

#[derive(Clone)]
pub(crate) struct ApprovalContext {
    pub pid: u32,
    pub user: String,
    pub host: String,
    pub target_user: String,
    pub caller_chain: String,
    pub cwd: String,
    pub command_label: String,
    pub command: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone)]
pub(crate) enum Message {
    Tick(Instant),
    Allow,
    Deny,
    PassphraseChanged(String),
    SubmitPassphrase,
    CancelPassphrase,
    KeyPressed(Key, Physical, Modifiers),
    WindowClosed,
}

enum Stage {
    Approve {
        started_at: Instant,
        deadline: Instant,
        allow_enabled: bool,
        remaining_secs: u64,
    },
    Passphrase {
        key_label: String,
        input: Zeroizing<String>,
        deadline: Instant,
        remaining_secs: u64,
        inline_error: Option<String>,
    },
}

impl Stage {
    fn passphrase(key_label: String, now: Instant) -> (Self, Task<Message>) {
        (
            Self::Passphrase {
                key_label,
                input: Zeroizing::new(String::new()),
                deadline: now + PASSPHRASE_TIMEOUT,
                remaining_secs: PASSPHRASE_TIMEOUT.as_secs(),
                inline_error: None,
            },
            iced::widget::operation::focus(passphrase_input_id()),
        )
    }
}

struct AskpassApp {
    paths: AppPaths,
    expiration_hours: u64,
    now_ts: Timestamp,
    approval_ctx: ApprovalContext,
    stage: Stage,
    result_slot: Arc<Mutex<Option<DialogOutcome>>>,
}

impl AskpassApp {
    fn finish(&mut self, outcome: DialogOutcome) -> Task<Message> {
        if let Stage::Passphrase { input, .. } = &mut self.stage {
            input.clear();
        }
        if let Ok(mut guard) = self.result_slot.lock()
            && guard.is_none()
        {
            *guard = Some(outcome);
        }
        iced::exit()
    }

    fn title(&self) -> String {
        match &self.stage {
            Stage::Approve { .. } => "oksudo — Privileged Access Required".to_string(),
            Stage::Passphrase { .. } => "oksudo — Key Passphrase Required".to_string(),
        }
    }

    fn handle_tick(&mut self, now: Instant) -> Task<Message> {
        let (deadline, remaining_secs, timeout_msg) = match &mut self.stage {
            Stage::Approve {
                started_at,
                deadline,
                allow_enabled,
                remaining_secs,
            } => {
                if !*allow_enabled && now.duration_since(*started_at) >= ANTI_FAT_FINGER_DELAY {
                    *allow_enabled = true;
                }
                (*deadline, remaining_secs, "approval dialog timed out")
            }
            Stage::Passphrase {
                deadline,
                remaining_secs,
                ..
            } => (*deadline, remaining_secs, "passphrase dialog timed out"),
        };

        if now >= deadline {
            return self.finish(DialogOutcome::Denied(timeout_msg.into()));
        }
        *remaining_secs = deadline.saturating_duration_since(now).as_secs() + 1;
        Task::none()
    }

    fn handle_allow(&mut self) -> Task<Message> {
        let can_allow = matches!(
            self.stage,
            Stage::Approve {
                allow_enabled: true,
                ..
            }
        );
        if !can_allow {
            return Task::none();
        }

        match password_passphrase_requirement(&self.paths, self.expiration_hours, self.now_ts) {
            Ok(None) => self.finish(DialogOutcome::Approved { passphrase: None }),
            Ok(Some(key_label)) => {
                let (stage, task) = Stage::passphrase(key_label, Instant::now());
                self.stage = stage;
                task
            }
            Err(err) => self.finish(DialogOutcome::Error(err)),
        }
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Tick(now) => self.handle_tick(now),
            Message::Allow => self.handle_allow(),
            Message::Deny => self.finish(DialogOutcome::Denied("denied by user".into())),
            Message::CancelPassphrase => {
                self.finish(DialogOutcome::Denied("passphrase entry cancelled".into()))
            }
            Message::PassphraseChanged(value) => {
                if let Stage::Passphrase {
                    input,
                    inline_error,
                    ..
                } = &mut self.stage
                {
                    *input = Zeroizing::new(value);
                    *inline_error = None;
                }
                Task::none()
            }
            Message::SubmitPassphrase => {
                let submitted = match &mut self.stage {
                    Stage::Passphrase {
                        input,
                        inline_error,
                        ..
                    } => {
                        if input.is_empty() {
                            *inline_error = Some("Passphrase cannot be empty".to_string());
                            return Task::none();
                        }
                        SecretString::from(std::mem::take(&mut **input))
                    }
                    Stage::Approve { .. } => return Task::none(),
                };
                self.finish(DialogOutcome::Approved {
                    passphrase: Some(submitted),
                })
            }
            Message::KeyPressed(key, physical_key, modifiers) => {
                if key == Key::Named(Named::Escape) {
                    return match self.stage {
                        Stage::Approve { .. } => {
                            self.finish(DialogOutcome::Denied("denied by user (Esc)".into()))
                        }
                        Stage::Passphrase { .. } => self.finish(DialogOutcome::Denied(
                            "passphrase entry cancelled (Esc)".into(),
                        )),
                    };
                }
                if matches!(self.stage, Stage::Approve { .. })
                    && modifiers.alt()
                    && !modifiers.control()
                    && !modifiers.logo()
                    && is_y_key(&key, physical_key)
                {
                    return self.handle_allow();
                }
                Task::none()
            }
            Message::WindowClosed => {
                self.finish(DialogOutcome::Denied("dialog closed by user".into()))
            }
        }
    }

    fn view(&self) -> Element<'_, Message> {
        match &self.stage {
            Stage::Approve {
                allow_enabled,
                remaining_secs,
                ..
            } => approve::view(&self.approval_ctx, *allow_enabled, *remaining_secs),
            Stage::Passphrase {
                key_label,
                input,
                remaining_secs,
                inline_error,
                ..
            } => passphrase::view(key_label, input, *remaining_secs, inline_error.as_deref()),
        }
    }

    fn subscription(_state: &Self) -> Subscription<Message> {
        let tick = iced::time::every(Duration::from_millis(100)).map(Message::Tick);
        let keys = keyboard::listen().filter_map(|event| match event {
            keyboard::Event::KeyPressed {
                key,
                physical_key,
                modifiers,
                repeat: false,
                ..
            } => Some(Message::KeyPressed(key, physical_key, modifiers)),
            _ => None,
        });
        let close = window::close_requests().map(|_| Message::WindowClosed);
        Subscription::batch([tick, keys, close])
    }
}

fn is_y_key(key: &Key, physical_key: Physical) -> bool {
    match key {
        Key::Character(c) if c.is_ascii() => c.eq_ignore_ascii_case("y"),
        Key::Character(_) => physical_key == Physical::Code(Code::KeyY),
        _ => false,
    }
}

pub fn run_dialog(
    paths: &AppPaths,
    config: &Config,
    proc_ctx: &ProcessContext,
    user: &str,
    host: &str,
    cwd: &Path,
    now_ts: Timestamp,
) -> Result<DialogOutcome> {
    let initial_stage_key = if config.require_user_confirmation {
        None
    } else {
        match password_passphrase_requirement(paths, config.expiration_hours, now_ts) {
            Ok(None) => return Ok(DialogOutcome::Approved { passphrase: None }),
            Ok(Some(label)) => Some(label),
            Err(err) => return Ok(DialogOutcome::Error(err)),
        }
    };

    let (command_label, command) = match &proc_ctx.shell_script {
        Some(ss) => {
            let label = if ss.prefixes.is_empty() {
                format!("Script ({})", ss.shell)
            } else {
                format!("Script ({}, {})", ss.shell, ss.prefixes.join(" "))
            };
            (label, ss.script.clone())
        }
        None => ("Command".to_string(), sanitize_display(&proc_ctx.command)),
    };

    let approval_ctx = ApprovalContext {
        pid: proc_ctx.ppid,
        user: sanitize_display(user),
        host: sanitize_display(host),
        target_user: sanitize_display(&proc_ctx.target_user),
        caller_chain: format_caller_chain(&proc_ctx.caller_chain, &proc_ctx.process_name),
        cwd: sanitize_display(&cwd.display().to_string()),
        command_label,
        command,
        timeout_secs: config.approval_timeout_seconds,
    };

    let result_slot: Arc<Mutex<Option<DialogOutcome>>> = Arc::new(Mutex::new(None));
    let slot_for_boot = Arc::clone(&result_slot);
    let paths_owned = paths.clone();
    let expiration_hours = config.expiration_hours;

    #[cfg(target_os = "linux")]
    let platform_specific = window::settings::PlatformSpecific {
        application_id: "oksudo".to_string(),
        ..window::settings::PlatformSpecific::default()
    };
    #[cfg(not(target_os = "linux"))]
    let platform_specific = window::settings::PlatformSpecific::default();

    let window_settings = window::Settings {
        size: Size::new(640.0, 480.0),
        min_size: config.dialog_resizable.then_some(Size::new(500.0, 360.0)),
        resizable: config.dialog_resizable,
        position: window::Position::Centered,
        level: window::Level::AlwaysOnTop,
        exit_on_close_request: false,
        platform_specific,
        ..window::Settings::default()
    };

    let run_result = iced::application(
        move || {
            let now = Instant::now();
            let (stage, boot_task) = match &initial_stage_key {
                Some(label) => Stage::passphrase(label.clone(), now),
                None => (
                    Stage::Approve {
                        started_at: now,
                        deadline: now
                            .checked_add(Duration::from_secs(approval_ctx.timeout_secs))
                            .unwrap_or_else(|| now + Duration::from_secs(60)),
                        allow_enabled: false,
                        remaining_secs: approval_ctx.timeout_secs,
                    },
                    Task::none(),
                ),
            };
            (
                AskpassApp {
                    paths: paths_owned.clone(),
                    expiration_hours,
                    now_ts,
                    approval_ctx: approval_ctx.clone(),
                    stage,
                    result_slot: Arc::clone(&slot_for_boot),
                },
                boot_task,
            )
        },
        AskpassApp::update,
        AskpassApp::view,
    )
    .title(AskpassApp::title)
    .theme(|_: &AskpassApp| Theme::TokyoNight)
    .subscription(AskpassApp::subscription)
    .window(window_settings)
    .run();

    if let Err(err) = run_result {
        return Err(Error::Security(format!("GUI dialog failed to open: {err}")));
    }

    let outcome = result_slot
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
        .unwrap_or_else(|| DialogOutcome::Denied("dialog closed without approval".into()));

    Ok(outcome)
}
