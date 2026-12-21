# Setup Notes (Linux, Wayland/Sway & Headless TOTP)

## Headless / SSH Sessions (TOTP)

`oksudo-askpass` switches to RFC 6238 TOTP verification when no desktop session is active (no `WAYLAND_DISPLAY`/`DISPLAY` on Linux, an SSH session on macOS, or a `--no-default-features` build).

1. Generate and store a TOTP secret once:
   ```bash
   oksudo totp setup
   # Optional: bind to a specific key or passphrase
   oksudo totp setup --identity ~/.ssh/keys/work
   oksudo totp setup --passphrase
   ```
   Scan the printed `otpauth://` URI or add the base32 secret to your authenticator app.

2. Store a sudo password over SSH without a GUI:
   ```bash
   oksudo totp set-password
   ```

3. Run privileged commands headlessly:
   - **Interactive terminal:** `oksudo-askpass` writes the prompt directly to `/dev/tty` and reads your 6-digit code.
   - **Non-interactive (`$TOTP`):** Because `sudo` strips environment variables under default `env_reset`, passing `TOTP="123456" oksudo run -c '...'` requires preserving `TOTP` in a `sudoers` drop-in:
     ```text
     Defaults:YOUR_USERNAME env_keep += "TOTP"
     ```
     (Similarly, `OKSUDO_HEADLESS=1` only reaches `oksudo-askpass` through `sudo` if `OKSUDO_HEADLESS` is added to `env_keep`.)

Each TOTP code is single-use: `oksudo-askpass` tracks the last accepted 30-second time step in `~/.local/state/oksudo/totp-state.json` and rejects replays within the ±1 step window.

## Linux: Preventing Biometric / Fingerprint Bypass

`sudo -A` tells `sudo` how to read a password, not how PAM authenticates you. If `/etc/pam.d/sudo` allows fingerprint or facial auth first, `sudo` can execute commands without calling `oksudo-askpass`.

On `sudo` 1.9.9+, configure [`pam_askpass_service`](https://www.sudo.ws/docs/man/sudoers.man/#pam_askpass_service) to require a password for `-A` calls while leaving normal `sudo` unchanged:

1. Copy `/etc/pam.d/sudo` to `/etc/pam.d/oksudo-askpass` and replace the biometric/common auth include with password-only authentication (for local Unix accounts: `auth required pam_unix.so`; adapt if you use SSSD, LDAP, or MFA).
2. Add a `sudoers` drop-in via `sudo visudo -f /etc/sudoers.d/oksudo-askpass`:
   ```text
   Defaults:YOUR_USERNAME pam_askpass_service="oksudo-askpass"
   ```
3. Validate and test:
   ```bash
   oksudo run -c 'visudo -c'
   oksudo doctor --test
   ```

## Linux: Wayland & Sway

Many Linux distributions keep `DISPLAY` in `sudoers` `env_keep` by default but strip `WAYLAND_DISPLAY` and `XDG_RUNTIME_DIR`, causing `oksudo-askpass` to fall back to XWayland. To run natively on Wayland under `sudo -A`, add to a `sudoers` drop-in:

```text
Defaults:YOUR_USERNAME env_keep += "WAYLAND_DISPLAY XDG_RUNTIME_DIR"
```

On Wayland, the approval dialog sets `app_id="oksudo"` (and X11 `WM_CLASS="oksudo"` under XWayland), so you can match it in Sway:

```text
for_window [app_id="oksudo"] floating enable, sticky enable
```

## State Directory Reference

All runtime state lives in `$XDG_STATE_HOME/oksudo` (default `~/.local/state/oksudo/`, `0o700` directory, `0o600` files):

- `identity.age` — auto-generated post-quantum `age` key used by default
- `credential.json` — base64-encoded binary `age` ciphertext + metadata (UTC RFC 3339 timestamps)
- `totp.json` — encrypted TOTP secret
- `totp-state.json` — last accepted TOTP time step (prevents replay)
- `rate-limit.json` — locked sliding-window attempt counter (fail-closed on corruption)
- `audit.log` — JSONL log of `approved`, `denied`, and `blocked` requests
