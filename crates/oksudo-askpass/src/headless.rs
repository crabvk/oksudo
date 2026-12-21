use std::env;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufRead, BufReader, Write};

use oksudo_core::audit::{SyslogLevel, syslog};
use oksudo_core::credentials::load_totp_secret;
use oksudo_core::crypto::CachedPrompt;
use oksudo_core::process::{ProcessContext, format_caller_chain, sanitize_display};
use oksudo_core::totp::verify_totp_once;
use oksudo_core::{AppPaths, Result};
use secrecy::{ExposeSecret, SecretString};

pub fn prompt_tty_passphrase(description: &str) -> Option<SecretString> {
    let mut tty_write = File::options().write(true).open("/dev/tty").ok()?;
    let safe_desc = sanitize_display(description);
    let _ = write!(tty_write, "Enter passphrase for {safe_desc}: ");
    let _ = tty_write.flush();
    rpassword::read_password().ok().map(SecretString::from)
}

fn read_tty_totp_code(user: &str, host: &str, proc_ctx: &ProcessContext) -> Option<String> {
    let Ok(mut tty) = File::options().read(true).write(true).open("/dev/tty") else {
        eprintln!("No TOTP code available. Set $TOTP or run from a terminal.");
        return None;
    };

    let chain = format_caller_chain(&proc_ctx.caller_chain, &proc_ctx.process_name);
    let safe_user = sanitize_display(user);
    let safe_host = sanitize_display(host);
    let safe_target = sanitize_display(&proc_ctx.target_user);

    let (cmd_section, footer_summary) = if let Some(ss) = &proc_ctx.shell_script {
        let shell_header = if ss.prefixes.is_empty() {
            ss.shell.clone()
        } else {
            format!("{} ({})", ss.shell, ss.prefixes.join(" "))
        };
        let display_script = ss.script.strip_suffix('\n').unwrap_or(&ss.script);
        let lines: Vec<&str> = display_script.split('\n').collect();
        let line_count = lines.len();
        let width = line_count.to_string().len();
        let mut framed = String::new();
        for (idx, line) in lines.iter().enumerate() {
            let _ = writeln!(framed, "  {:>width$} | {line}", idx + 1);
        }
        let line_word = if line_count == 1 { "line" } else { "lines" };
        (
            format!("Shell:   {shell_header}\nScript:\n{framed}"),
            format!("Authorize as {safe_target} via {shell_header} ({line_count} {line_word})\n"),
        )
    } else {
        let safe_cmd = sanitize_display(&proc_ctx.command);
        (
            format!("Command: {safe_cmd}\n"),
            format!("Authorize as {safe_target}\n"),
        )
    };

    let _ = write!(
        tty,
        "\n{}\nSUDO AUTHENTICATION REQUIRED\n{}\n\
         User:    {safe_user}\n\
         Host:    {safe_host}\n\
         As:      {safe_target}\n\
         Caller:  {chain} ({})\n\
         {cmd_section}\
         {}\n{footer_summary}Enter TOTP code to authorize: ",
        "=".repeat(50),
        "=".repeat(50),
        proc_ctx.ppid,
        "-".repeat(50),
    );
    let _ = tty.flush();

    let mut reader = BufReader::new(tty);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    Some(line.trim().to_string())
}

pub fn prompt_totp(
    paths: &AppPaths,
    prompt: &CachedPrompt,
    user: &str,
    host: &str,
    proc_ctx: &ProcessContext,
) -> Result<bool> {
    let Some(secret) = load_totp_secret(paths, prompt)? else {
        eprintln!("No GUI display and TOTP is not configured. Run 'oksudo totp setup'.");
        return Ok(false);
    };

    let code = match env::var("TOTP") {
        Ok(val) if !val.trim().is_empty() => {
            syslog(SyslogLevel::Info, "TOTP code provided via $TOTP");
            val.trim().to_string()
        }
        _ => match read_tty_totp_code(user, host, proc_ctx) {
            Some(code) => code,
            None => return Ok(false),
        },
    };

    if code.is_empty() {
        return Ok(false);
    }

    if verify_totp_once(&paths.totp_state_file(), secret.expose_secret(), &code)? {
        eprintln!("TOTP verified — access granted\n");
        syslog(SyslogLevel::Info, "Sudo access approved via TOTP");
        Ok(true)
    } else {
        eprintln!("Invalid or already-used TOTP code — access denied\n");
        syslog(
            SyslogLevel::Warning,
            "Invalid or replayed TOTP code provided",
        );
        Ok(false)
    }
}
