use std::path::Path;

use rustix::process::getppid;
use rustix::system::uname;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessContext {
    pub ppid: u32,
    pub process_name: String,
    pub caller_chain: Vec<String>,
    pub target_user: String,
    pub command: String,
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
    let (target_user, command) = parse_sudo_argv(&raw_argv);

    ProcessContext {
        ppid: pid,
        process_name,
        caller_chain,
        target_user,
        command,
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
    if argv.is_empty() {
        return ("root".to_string(), "Unknown command".to_string());
    }

    let first_name = Path::new(&argv[0])
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&argv[0]);

    if first_name != "sudo" && !first_name.starts_with("sudo.") {
        return ("root".to_string(), format_command(argv));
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
            return (sanitize_display(&flags.target_user), format_command(argv));
        }
    }

    let remaining = if idx < argv.len() { &argv[idx..] } else { &[] };
    let mut parts = flags.visible_prefixes;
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
                return (sanitize_display(&flags.target_user), format_command(argv));
            }
            parts.push(format_command(remaining));
        }
    }

    (sanitize_display(&flags.target_user), parts.join(" "))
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
        .args(["-p", &pid.to_string(), "-o", "args="])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let parts: Vec<String> = raw.split_whitespace().map(str::to_string).collect();
    if parts.is_empty() { None } else { Some(parts) }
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
