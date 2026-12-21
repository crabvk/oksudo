use std::path::{Component, Path};

use rustix::process::getppid;
use rustix::system::uname;

use crate::config::{TRUSTED_SHELL_DIRS, path_basename};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellScriptDisplay {
    pub shell: String,
    pub prefixes: Vec<String>,
    pub script: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessContext {
    pub ppid: u32,
    pub process_name: String,
    pub caller_chain: Vec<String>,
    pub target_user: String,
    pub command: String,
    pub shell_script: Option<ShellScriptDisplay>,
    pub raw_argv: Vec<String>,
}

pub fn parent_pid() -> u32 {
    getppid().map_or(0, |pid| pid.as_raw_nonzero().get().cast_unsigned())
}

pub fn hostname() -> String {
    let info = uname();
    info.nodename().to_string_lossy().into_owned()
}

pub fn current_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

pub fn inspect_parent() -> ProcessContext {
    let ppid = parent_pid();
    inspect_pid(ppid)
}

pub fn inspect_pid(pid: u32) -> ProcessContext {
    let process_name = read_process_name(pid).unwrap_or_else(|| "unknown".to_string());
    let raw_argv = read_cmdline(pid).unwrap_or_default();
    let caller_chain = read_caller_chain(pid, 4);
    let (target_user, command, shell_script) = parse_sudo_argv_detailed(&raw_argv);

    ProcessContext {
        ppid: pid,
        process_name,
        caller_chain,
        target_user,
        command,
        shell_script,
        raw_argv,
    }
}

pub fn is_root_target(target_user: &str) -> bool {
    matches!(target_user, "root" | "#0" | "0")
}

/// Sanitizes untrusted display strings (paths, usernames, process names, reasons)
/// by escaping ASCII/C1 control characters and Unicode bidirectional/format characters so
/// terminal escape sequences, carriage returns, newlines, or directional overrides cannot
/// spoof prompts or audit logs.
pub fn sanitize_display(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if is_unsafe_display_char(ch) {
            push_escaped_char(&mut out, ch);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Sanitizes untrusted multiline script text for approval UI display.
///
/// Preserves `\n` and `\t` for readability while escaping all other control characters
/// (including `\r` even before `\n`, ANSI `\x1b`, NUL, C0/C1 controls) and Unicode
/// bidirectional/format overrides so line-continuation or terminal spoofing is visible.
pub fn sanitize_script_display(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\n' | '\t' => out.push(ch),
            c if is_unsafe_display_char(c) => push_escaped_char(&mut out, c),
            c => out.push(c),
        }
    }
    out
}

fn is_known_shell_name(name: &str) -> bool {
    matches!(
        name,
        "sh" | "bash"
            | "zsh"
            | "fish"
            | "dash"
            | "ash"
            | "ksh"
            | "mksh"
            | "csh"
            | "tcsh"
            | "nu"
            | "nushell"
            | "elvish"
            | "pwsh"
            | "osh"
            | "ysh"
    )
}

fn is_trusted_shell_display_path(shell_arg: &str) -> bool {
    if !shell_arg.contains('/') {
        return true;
    }
    let path = Path::new(shell_arg);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    if TRUSTED_SHELL_DIRS
        .iter()
        .any(|dir| parent == Path::new(dir))
    {
        return true;
    }
    // Canonicalized Homebrew shell binaries on macOS (e.g. /opt/homebrew/Cellar/fish/3.7.1/bin/fish)
    parent.file_name().and_then(|s| s.to_str()) == Some("bin")
        && (parent.starts_with("/opt/homebrew/Cellar") || parent.starts_with("/usr/local/Cellar"))
}

fn detect_shell_script(remaining: &[String], prefixes: &[String]) -> Option<ShellScriptDisplay> {
    let [shell_arg, flag, script_raw] = remaining else {
        return None;
    };
    if flag != "-c" || shell_arg.is_empty() {
        return None;
    }
    let shell_name = path_basename(shell_arg).unwrap_or(shell_arg);
    if !is_known_shell_name(shell_name) {
        return None;
    }
    let display_shell = if is_trusted_shell_display_path(shell_arg) {
        sanitize_display(shell_name)
    } else {
        sanitize_display(shell_arg)
    };
    Some(ShellScriptDisplay {
        shell: display_shell,
        prefixes: prefixes.to_vec(),
        script: sanitize_script_display(script_raw),
    })
}

fn is_safe_ps_sudo_short_cluster(short: &str) -> bool {
    !short.is_empty()
        && short
            .chars()
            .all(|ch| matches!(ch, 'A' | 'E' | 'H' | 'P' | 'S' | 'k' | 'n'))
}

/// Parses `ps -ww -o args=` output into an argv vector.
///
/// Because `ps -o args=` joins argv with unescaped spaces, we only collapse the
/// remainder after `<known-shell> -c ` into a single script argument when the
/// prefix matches the strict, non-space-injectable `sudo ... -- <shell> -c `
/// pattern emitted by `oksudo run` (no `-p`, `-D`, `-R`, or unknown flags before
/// `--`). All other lines fall back to plain whitespace splitting so an attacker
/// cannot smuggle `<shell> -c ` inside a flag value to spoof a script display.
pub fn parse_ps_args_output(raw: &str) -> Option<Vec<String>> {
    let trimmed = raw
        .strip_suffix('\n')
        .unwrap_or(raw)
        .trim_start_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }

    let fallback = || -> Option<Vec<String>> {
        let parts: Vec<String> = trimmed.split_whitespace().map(str::to_string).collect();
        if parts.is_empty() { None } else { Some(parts) }
    };

    let mut parts: Vec<String> = Vec::new();
    let mut rest = trimmed;
    let mut saw_double_dash = false;
    let mut expect_safe_opt_arg = false;

    while !rest.is_empty() {
        let token_end = rest
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(rest.len());
        let token = &rest[..token_end];
        let after_token = &rest[token_end..];

        if saw_double_dash {
            let after_dash_count = parts
                .iter()
                .rposition(|p| p == "--")
                .map_or(0, |pos| parts.len() - pos - 1);
            if after_dash_count == 1
                && token == "-c"
                && let Some(prev) = parts.last()
                && path_basename(prev).is_some_and(is_known_shell_name)
                && let Some(script) = after_token.strip_prefix(' ')
            {
                parts.push(token.to_string());
                parts.push(script.to_string());
                return Some(parts);
            }
            if after_dash_count >= 1 {
                return fallback();
            }
        } else {
            let safe_token = if parts.is_empty() {
                let first = path_basename(token).unwrap_or(token);
                first == "sudo" || first.starts_with("sudo.")
            } else if expect_safe_opt_arg {
                expect_safe_opt_arg = false;
                true
            } else if token == "--" {
                saw_double_dash = true;
                true
            } else if matches!(token, "-u" | "-g" | "--user" | "--group") {
                expect_safe_opt_arg = true;
                true
            } else if token.starts_with("--user=")
                || token.starts_with("--group=")
                || matches!(
                    token,
                    "--reset-timestamp"
                        | "--askpass"
                        | "--preserve-env"
                        | "--set-home"
                        | "--preserve-groups"
                        | "--stdin"
                        | "--non-interactive"
                )
            {
                true
            } else {
                token
                    .strip_prefix('-')
                    .is_some_and(|s| !s.starts_with('-') && is_safe_ps_sudo_short_cluster(s))
            };

            if !safe_token {
                return fallback();
            }
        }

        parts.push(token.to_string());
        rest = after_token.trim_start_matches(|c: char| c.is_ascii_whitespace());
    }

    if parts.is_empty() { None } else { Some(parts) }
}

fn is_unsafe_display_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn push_escaped_char(out: &mut String, ch: char) {
    match ch {
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\x1b' => out.push_str("\\x1b"),
        c if (c as u32) < 0x100 => {
            use std::fmt::Write;
            let _ = write!(out, "\\x{:02x}", c as u32);
        }
        c => {
            use std::fmt::Write;
            let _ = write!(out, "\\u{{{:04x}}}", c as u32);
        }
    }
}

#[derive(Clone, Copy)]
enum LongOptKind {
    NoArg,
    ReqArg,
    OptArgEqOnly,
}

const SUDO_LONG_OPTIONS: &[(&str, LongOptKind)] = &[
    ("askpass", LongOptKind::NoArg),
    ("background", LongOptKind::NoArg),
    ("bell", LongOptKind::NoArg),
    ("chdir", LongOptKind::ReqArg),
    ("chroot", LongOptKind::ReqArg),
    ("close-from", LongOptKind::ReqArg),
    ("command-timeout", LongOptKind::ReqArg),
    ("edit", LongOptKind::NoArg),
    ("group", LongOptKind::ReqArg),
    ("help", LongOptKind::NoArg),
    ("host", LongOptKind::ReqArg),
    ("list", LongOptKind::NoArg),
    ("login", LongOptKind::NoArg),
    ("non-interactive", LongOptKind::NoArg),
    ("other-user", LongOptKind::ReqArg),
    ("preserve-env", LongOptKind::OptArgEqOnly),
    ("preserve-groups", LongOptKind::NoArg),
    ("prompt", LongOptKind::ReqArg),
    ("remove-timestamp", LongOptKind::NoArg),
    ("reset-timestamp", LongOptKind::NoArg),
    ("role", LongOptKind::ReqArg),
    ("set-home", LongOptKind::NoArg),
    ("shell", LongOptKind::NoArg),
    ("stdin", LongOptKind::NoArg),
    ("type", LongOptKind::ReqArg),
    ("user", LongOptKind::ReqArg),
    ("validate", LongOptKind::NoArg),
    ("version", LongOptKind::NoArg),
];

fn resolve_long_option(prefix: &str) -> Option<(&'static str, LongOptKind)> {
    if let Some(&exact) = SUDO_LONG_OPTIONS.iter().find(|(name, _)| *name == prefix) {
        return Some(exact);
    }
    let mut matches = SUDO_LONG_OPTIONS
        .iter()
        .filter(|(name, _)| name.starts_with(prefix));
    let first = *matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(first)
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum SudoMode {
    #[default]
    Command,
    Edit,
    Shell,
    Login,
}

#[derive(Default)]
struct SudoFlags {
    target_user: String,
    mode: SudoMode,
    visible_prefixes: Vec<String>,
    ambiguous: bool,
}

fn is_env_assignment(arg: &str) -> bool {
    let Some((name, _)) = arg.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_long_flag(long: &str, next: Option<&String>, flags: &mut SudoFlags) -> usize {
    let (flag_name, eq_val) = match long.split_once('=') {
        Some((name, val)) => (name, Some(val)),
        None => (long, None),
    };

    let Some((canonical, kind)) = resolve_long_option(flag_name) else {
        flags.ambiguous = true;
        return 1;
    };

    match kind {
        LongOptKind::NoArg => {
            if eq_val.is_some() {
                flags.ambiguous = true;
                return 1;
            }
            match canonical {
                "edit" => flags.mode = SudoMode::Edit,
                "shell" => flags.mode = SudoMode::Shell,
                "login" => flags.mode = SudoMode::Login,
                "preserve-groups" => flags.visible_prefixes.push("-P".to_string()),
                _ => {}
            }
            1
        }
        LongOptKind::OptArgEqOnly => {
            if canonical == "preserve-env" {
                match eq_val {
                    Some(val) => flags
                        .visible_prefixes
                        .push(format!("--preserve-env={}", shell_quote_if_needed(val))),
                    None => flags.visible_prefixes.push("-E".to_string()),
                }
            }
            1
        }
        LongOptKind::ReqArg => {
            let (val, step) = if let Some(v) = eq_val {
                (Some(v.to_string()), 1)
            } else if let Some(v) = next {
                (Some(v.clone()), 2)
            } else {
                flags.ambiguous = true;
                (None, 1)
            };
            if let Some(v) = val {
                match canonical {
                    "user" => flags.target_user = v,
                    "group" => flags
                        .visible_prefixes
                        .push(format!("-g {}", shell_quote_if_needed(&v))),
                    "chdir" => flags
                        .visible_prefixes
                        .push(format!("-D {}", shell_quote_if_needed(&v))),
                    "chroot" => flags
                        .visible_prefixes
                        .push(format!("-R {}", shell_quote_if_needed(&v))),
                    _ => {}
                }
            }
            step
        }
    }
}

fn parse_short_flags(short: &str, next: Option<&String>, flags: &mut SudoFlags) -> usize {
    let chars: Vec<char> = short.chars().collect();
    for (pos, ch) in chars.iter().enumerate() {
        match ch {
            'u' | 'g' | 'D' | 'R' | 'p' | 'h' | 'C' | 'r' | 't' | 'T' | 'U' => {
                let rest: String = chars[pos + 1..].iter().collect();
                let (val, step) = if !rest.is_empty() {
                    (Some(rest), 1)
                } else if let Some(v) = next {
                    (Some(v.clone()), 2)
                } else {
                    flags.ambiguous = true;
                    (None, 1)
                };
                if let Some(v) = val {
                    match ch {
                        'u' => flags.target_user = v,
                        'g' | 'D' | 'R' => flags
                            .visible_prefixes
                            .push(format!("-{ch} {}", shell_quote_if_needed(&v))),
                        _ => {}
                    }
                }
                return step;
            }
            'e' => flags.mode = SudoMode::Edit,
            's' => flags.mode = SudoMode::Shell,
            'i' => flags.mode = SudoMode::Login,
            'E' => flags.visible_prefixes.push("-E".to_string()),
            'P' => flags.visible_prefixes.push("-P".to_string()),
            'A' | 'b' | 'B' | 'H' | 'k' | 'K' | 'l' | 'n' | 'N' | 'S' | 'v' | 'V' => {}
            _ => {
                flags.ambiguous = true;
                return 1;
            }
        }
    }
    1
}

/// Parses `sudo` command-line arguments into `(target_user, display_command)`.
pub fn parse_sudo_argv(argv: &[String]) -> (String, String) {
    let (target_user, command, _) = parse_sudo_argv_detailed(argv);
    (target_user, command)
}

/// Parses `sudo` command-line arguments into `(target_user, single_line_command, optional_shell_script)`.
pub fn parse_sudo_argv_detailed(argv: &[String]) -> (String, String, Option<ShellScriptDisplay>) {
    if argv.is_empty() {
        return ("root".to_string(), "Unknown command".to_string(), None);
    }

    let first_name = path_basename(&argv[0]).unwrap_or(&argv[0]);

    if first_name != "sudo" && !first_name.starts_with("sudo.") {
        return ("root".to_string(), format_command(argv), None);
    }

    let mut flags = SudoFlags {
        target_user: "root".to_string(),
        ..SudoFlags::default()
    };

    let mut idx = 1;
    while idx < argv.len() {
        let arg = &argv[idx];
        if arg == "--" {
            idx += 1;
            break;
        }
        if is_env_assignment(arg) {
            flags.visible_prefixes.push(shell_quote_if_needed(arg));
            idx += 1;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            break;
        }

        let next = argv.get(idx + 1);
        idx += if let Some(long) = arg.strip_prefix("--") {
            parse_long_flag(long, next, &mut flags)
        } else {
            parse_short_flags(&arg[1..], next, &mut flags)
        };
        if flags.ambiguous {
            return (
                sanitize_display(&flags.target_user),
                format_command(argv),
                None,
            );
        }
    }

    let remaining = argv.get(idx..).unwrap_or_default();
    let mut parts = flags.visible_prefixes;
    let mut shell_script = None;
    match flags.mode {
        SudoMode::Edit => {
            parts.push("sudoedit".to_string());
            if !remaining.is_empty() {
                parts.push(format_command(remaining));
            }
        }
        SudoMode::Login => {
            if remaining.is_empty() {
                parts.push("<login shell>".to_string());
            } else {
                parts.push("[-i]".to_string());
                parts.push(format_command(remaining));
            }
        }
        SudoMode::Shell => {
            if remaining.is_empty() {
                parts.push("<shell>".to_string());
            } else {
                parts.push("[-s]".to_string());
                parts.push(format_command(remaining));
            }
        }
        SudoMode::Command => {
            if remaining.is_empty() {
                return (
                    sanitize_display(&flags.target_user),
                    format_command(argv),
                    None,
                );
            }
            shell_script = detect_shell_script(remaining, &parts);
            parts.push(format_command(remaining));
        }
    }

    (
        sanitize_display(&flags.target_user),
        parts.join(" "),
        shell_script,
    )
}

pub fn format_command(args: &[String]) -> String {
    args.iter()
        .map(|arg| shell_quote_if_needed(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_quote_if_needed(arg: &str) -> String {
    if arg.is_empty() {
        return "''".to_string();
    }
    if arg.chars().any(is_unsafe_display_char) {
        let mut out = String::with_capacity(arg.len() + 3);
        out.push_str("$'");
        for ch in arg.chars() {
            match ch {
                '\'' => out.push_str("\\'"),
                '\\' => out.push_str("\\\\"),
                c if is_unsafe_display_char(c) => push_escaped_char(&mut out, c),
                c => out.push(c),
            }
        }
        out.push('\'');
        return out;
    }
    let safe = arg.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '/' | '.' | '_' | '-' | ':' | '=' | '+' | '@' | ',')
    });
    if safe {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

#[cfg(target_os = "linux")]
pub fn read_process_name(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let raw = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(target_os = "linux")]
fn read_cmdline(pid: u32) -> Option<Vec<String>> {
    if pid == 0 {
        return None;
    }
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let mut args: Vec<String> = bytes
        .split(|b| *b == 0)
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect();
    while args.last().is_some_and(String::is_empty) {
        args.pop();
    }
    if args.is_empty() { None } else { Some(args) }
}

#[cfg(target_os = "linux")]
fn read_parent_pid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Process name in parens may contain spaces or ')'; find the last ')'.
    let after_comm = stat.rsplit_once(')')?.1;
    // Fields after ')': state (0), ppid (1), ...
    let ppid_str = after_comm.split_whitespace().nth(1)?;
    ppid_str.parse::<u32>().ok().filter(|&p| p > 1)
}

pub fn format_caller_chain(chain: &[String], fallback: &str) -> String {
    if chain.is_empty() {
        sanitize_display(fallback)
    } else {
        chain
            .iter()
            .map(|item| sanitize_display(item))
            .collect::<Vec<_>>()
            .join(" -> ")
    }
}

fn read_caller_chain(start_pid: u32, max_depth: usize) -> Vec<String> {
    let mut chain = Vec::new();
    let mut current = Some(start_pid);
    while let Some(pid) = current {
        if chain.len() >= max_depth || pid <= 1 {
            break;
        }
        if let Some(name) = read_process_name(pid) {
            chain.push(name);
        }
        current = read_parent_pid(pid);
    }
    chain.reverse();
    chain
}

#[cfg(not(target_os = "linux"))]
pub fn read_process_name(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let output = std::process::Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
}

#[cfg(not(target_os = "linux"))]
fn read_cmdline(pid: u32) -> Option<Vec<String>> {
    if pid == 0 {
        return None;
    }
    let output = std::process::Command::new("/bin/ps")
        .args(["-ww", "-p", &pid.to_string(), "-o", "args="])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    parse_ps_args_output(&raw)
}

#[cfg(not(target_os = "linux"))]
fn read_parent_pid(pid: u32) -> Option<u32> {
    let output = std::process::Command::new("/bin/ps")
        .args(["-p", &pid.to_string(), "-o", "ppid="])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|&p| p > 1)
}
