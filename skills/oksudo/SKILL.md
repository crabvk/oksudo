---
name: oksudo
description: Run privileged (root or target-user) commands via `oksudo run` with interactive approval. Use whenever a task requires `sudo` or root privileges instead of plain `sudo`.
---

# Running Privileged Commands with `oksudo`

When a command must run as root (or another privileged user), always use `oksudo run` instead of plain `sudo`. Plain `sudo` fails in non-interactive agent shells because it cannot prompt for a password.

`oksudo run` executes the script via `sudo -k -A -- <shell> -c <script>` with `stdin` redirected to `/dev/null` and triggers a fresh GUI approval dialog (or TOTP prompt in headless/SSH sessions) showing the exact full script before decrypting credentials. `stdout` and `stderr` remain inherited, so unprivileged downstream pipes work naturally (`oksudo run <<'EOF' | cmd2`).

## Invocation

- **Short single commands:**
  ```sh
  oksudo run -c 'systemctl status nginx'
  ```
- **Multi-line scripts (preferred for batched work):**
  ```sh
  oksudo run -s bash <<'EOF'
  set -euo pipefail
  cmd1
  cmd2
  EOF
  ```
- **Supported flags:**
  - `-s`, `--shell <shell>` — shell to execute (defaults to `shell.default` in `~/.config/oksudo/config.toml`, e.g., `bash` or `fish`; must be permitted by `shell.allowed`)
  - `-u`, `--user <user>` — run as target user
  - `-g`, `--group <group>` — run with target group
  - `-E`, `--preserve-env` — preserve caller environment variables
  - `-D`, `--chdir <dir>` — change working directory before running the script

## Safety & Confirmation

- Ask the user for confirmation before running any root command that modifies the system.
- Present the entire batched script once for confirmation rather than confirming each command individually.
- If the user denies the approval dialog (or it times out), do not retry automatically — report the denial and wait for instructions.

## Minimizing Approval Prompts

Each `oksudo run` call opens a fresh approval dialog (`sudo -k`), so batch privileged work into as few calls as possible:

1. **Do all unprivileged work first:** read files, check versions, inspect configs, and plan every privileged step before invoking `oksudo run`.
2. **Batch privileged commands into a single heredoc:** use a single-quoted delimiter (`<<'EOF'`) so variable expansion and quoting are evaluated inside the root shell rather than the caller shell.
3. **Avoid delimiter collisions:** use a distinct outer delimiter (e.g., `<<'OUTER_EOF'`) whenever the batched body contains nested heredocs or lines matching `EOF`.
4. **Only split when strictly necessary:** use a second `oksudo run` call only when a later privileged step genuinely depends on inspecting the output of an earlier privileged step.

## Diagnostics & Configuration (Read-Only for Agents)

- **Do not modify `oksudo` configuration or state.** Never edit `~/.config/oksudo/config.toml`, never read or modify `~/.local/state/oksudo/`, and never run mutating `oksudo` commands (`oksudo set`, `oksudo revoke`, `oksudo totp`, or `oksudo config` with `--default-shell`, `--expire-hours`, or `--no-expire`).
- **Use read-only diagnostics** when `oksudo run` fails before opening a dialog:
  - `oksudo doctor` — verify `sudo`, `oksudo-askpass`, config, credential, and default shell
  - `oksudo status` — check credential state, expiry, and TOTP status
  - `oksudo config --show` — inspect the active TOML policy
  - `oksudo audit --limit 20` — view recent approval/denial/block entries
- **Show the user how to apply changes themselves** when a policy adjustment or credential refresh is needed:
  - Store/refresh password: `oksudo set` (or `oksudo totp set-password` for headless)
  - Change default shell: `oksudo config --default-shell <shell>`
  - Change credential expiry: `oksudo config --expire-hours <N>` or `oksudo config --no-expire`
  - Edit `~/.config/oksudo/config.toml` directly (unknown keys fail closed):
    ```toml
    [policy]
    require_user_confirmation = true
    allowed_paths = ["/home/<user>", "/tmp"]
    allowed_processes = ["sudo"]
    expiration_hours = 168

    [rate_limit]
    max_attempts_per_hour = 30
    lockout_minutes = 15

    [shell]
    default = "bash"
    allowed = ["bash", "sh", "zsh", "fish", "dash"]

    [dialog]
    timeout_seconds = 60
    resizable = false
    ```
