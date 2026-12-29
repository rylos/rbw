# Unlocking

The same options as the official clients' security settings, from `F2` in
the TUI, `rbw security` or `rbw config set`. They apply without restarting
the agent.

| Official client | rbw-enhanced |
|---|---|
| Session timeout (1 min … 4 h, custom, never) | `lock_timeout 1h` / `90m` / `never` |
| Lock when idle, on sleep | `lock_on_idle true`, `lock_on_sleep true` (from logind) |
| Timeout action: lock / log out | `timeout_action lock` / `forget` |
| Unlock with PIN | `rbw pin set` (argon2id, 5 attempts) |
| Unlock with system authentication | `system_auth true` (polkit: face, fingerprint, password) |
| Require master password on restart (off) | `rbw remember-password`: the master password is sealed with `systemd-creds` (TPM2 when present) or the Secret Service |
| | `auto_unlock true`: unlock with the saved password without asking |
| | `tui_auth true`: system authentication once per login session to open the TUI |

A common setup: always unlocked after the desktop login, face recognition
only to open the TUI.

```sh
rbw remember-password
rbw config set auto_unlock true
rbw config set tui_auth true
rbw config set lock_timeout never
```

System authentication needs a polkit action and a face or fingerprint module in
the polkit PAM stack: [ryface](https://github.com/rylos/ryface) works as it is,
howdy needs two small system changes. See
[contrib/polkit](../contrib/polkit/README.md).
