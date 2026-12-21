# oksudo

Stop using `NOPASSWD` sudoers for AI coding agents — approve each `sudo` command in a native desktop dialog.

`oksudo` runs privileged shell scripts through `sudo -k -A -- <shell> -c <script>` (with `stdin` forced to `/dev/null`) and pairs it with `oksudo-askpass`, an approval helper that encrypts your sudo password in-process with [age](https://age-encryption.org/) and displays a CPU-rendered [iced](https://iced.rs/) dialog showing the target user, caller process chain with PID, working directory, shell, and full script before decrypting anything.

![oksudo approval dialog triggered by an AI coding agent running a root command](docs/screenshot.png)

Denying the dialog, pressing `Esc`, closing the window, or letting the 60-second timer expire exits before touching your key or decrypting the password. `Allow` stays disabled for the first 350 ms so a stray click or keypress intended for another window cannot approve a newly focused prompt.

## Why oksudo

AI coding agents run commands non-interactively, so plain `sudo` fails with `Authentication failed`. Compared to the common workarounds:

- **vs. `NOPASSWD` in `/etc/sudoers`:** `NOPASSWD` lets any agent or background script run root commands silently. `oksudo` forces `sudo -k -A` (ignoring cached tickets) and asks you every time.
- **vs. `/etc/sudoers` command allowlists:** Allowlists require predicting every command ahead of time and still skip per-run confirmation.
- **vs. [sudoplz](https://github.com/crypdick/sudoplz):** `oksudo` is a clean-slate Rust rewrite with zero external runtime helpers — no Python, no `age` CLI, no `zenity`, and no `osascript`. On Linux it reads `/proc` directly (showing the caller chain and preserving exact argument quoting), separates XDG config from state, and uses CPU-only `tiny-skia` rendering so dialogs work without Vulkan or OpenGL drivers.
- **vs. `pkexec` / polkit:** `oksudo` keeps your existing `sudo` policy, supports common `sudo` flags (`-u`, `-g`, `-E`, `-D`) and preferred shells (`bash`, `fish`, `zsh`, `sh`), shows the entire heredoc/piped script in the dialog, and falls back to replay-protected TOTP over SSH.

### What oksudo does not do

- **No Windows, [`sudo-rs`](https://github.com/trifectatechfoundation/sudo-rs), or `doas`:** Requires traditional `sudo` 1.9+ (`-A` / `SUDO_ASKPASS`). Neither `sudo-rs` nor `opendoas` supports an askpass helper.
- **Not for shared or production servers:** Built for personal workstations with full-disk encryption. By default `oksudo set` generates an unprotected post-quantum `age` key (`identity.age`) for 1-click approvals; if you want protection against another process running as your user reading `~/.local/state/oksudo/`, use `--passphrase` or a passphrase-protected `--identity` key.

## Install

**Requirements:** Linux (Wayland or X11) or macOS, traditional `sudo` 1.9+, and Rust `>= 1.89`.

```bash
git clone https://github.com/crabvk/oksudo.git
cd oksudo
cargo install --path crates/oksudo
cargo install --path crates/oksudo-askpass
```

For headless servers (compiles `oksudo-askpass` without `iced` / GUI libraries):

```bash
cargo install --path crates/oksudo
cargo install --path crates/oksudo-askpass --no-default-features
```

Verify the installation:

```bash
$ oksudo doctor
[OK]   sudo: Sudo version 1.9.17p2
[OK]   askpass: /home/you/.cargo/bin/oksudo-askpass (mode 755)
[OK]   config: valid (defaults)
[WARN] credential: none stored; run 'oksudo set'
[OK]   shell: bash (/usr/bin/bash)
```

## Common commands

Store your sudo password once (expires after 1 week by default):

```bash
oksudo set                                  # Auto-generates a post-quantum age key (1-click Allow)
oksudo set --identity ~/.ssh/keys/work      # Encrypt to an explicit SSH or age key
oksudo set --passphrase                     # Encrypt with a passphrase (prompts after Allow)
```

Run scripts and manage credentials:

```bash
oksudo run -c 'apt update'                  # Run an inline script via default shell (bash)
oksudo run -s fish -c 'echo 1'              # Override the shell (`-s` / `--shell`)
oksudo run -u postgres -c 'psql -c "SELECT 1"'
oksudo run <<'EOF' | grep foo               # Read multiline script from stdin; stdout pipes to unprivileged grep
set -euo pipefail
cat /etc/hosts
EOF
oksudo doctor --test                        # Run a live `sudo -k -A -- <shell> -c 'echo Success!'` check
oksudo status                               # Show credential state, backend, expiry & TOTP status
oksudo revoke                               # Remove the stored sudo password
oksudo totp setup                           # Enable TOTP fallback for headless/SSH sessions
oksudo audit --limit 20                     # View recent approved, denied, and blocked requests
oksudo config --show                        # Print validated policy TOML
oksudo config --default-shell fish          # Change default shell for `oksudo run`
oksudo config --expire-hours 24             # Change expiry (or `--no-expire` to disable)
```

For AI coding agents, instruct the agent (e.g., in `AGENTS.md` / `CLAUDE.md`) to use `oksudo run -c '...'` or `oksudo run <<'EOF' ... EOF` instead of `sudo`. Because `oksudo run` passes the entire script to `<shell> -c` and redirects `sudo`'s `stdin` to `/dev/null`, the approval dialog always shows the exact script that will execute as root.

## Configuration & security

Config and sensitive state follow XDG separation:

- **Policy (`~/.config/oksudo/config.toml`, dotfiles-safe):**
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
  `policy.allowed_paths` restricts the caller's working directory; `policy.allowed_processes` restricts the direct parent process name; `shell.default` and `shell.allowed` control which shells `oksudo run` may execute; `dialog.resizable` controls whether the GUI approval window can be resized (keep `false` for automatic floating on tiling WMs like Sway). Unknown keys, wrong types, or out-of-range numbers fail closed. See [docs/config.example.toml](docs/config.example.toml) for a commented template.
- **Runtime state (`~/.local/state/oksudo/`, `0o700` dir, `0o600` files):** stores the encrypted credential, key, rate-limit window, TOTP replay state, and `audit.log` (`approved`, `denied`, and `blocked`).
- **Two-binary split:** `oksudo` links zero GUI crates; `oksudo-askpass` duplicates `fd 1` with `FD_CLOEXEC` and redirects stdout to `/dev/null` before opening the GUI so library output can never corrupt the password sent to `sudo`.

For headless TOTP over SSH, `sudo`'s Linux `pam_askpass_service` setting (to prevent fingerprint bypass), Wayland/Sway rules (`app_id="oksudo"`), and full state-file details, see [docs/setup-notes.md](docs/setup-notes.md).

## Status

`oksudo` is **experimental / early preview (`v0.2.0`)** under active development. The core CLI, `age` encryption, security guards, and `iced` dialog are tested on Linux and macOS, but config schemas and flags may still change before `1.0`.

## License

[MIT](LICENSE)
