<h1 align="center">rbw-enhanced</h1>

<h3 align="center">Your whole Bitwarden vault in the terminal, on screen in 19 ms.</h3>

<p align="center">
Search, copy, type, create and edit everything; unlock with your face, a fingerprint, a PIN or the password.<br>
Written in Rust. Built for power users, usable by anyone.
</p>

<p align="center">
  <a href="https://aur.archlinux.org/packages/rbw-enhanced"><img alt="AUR" src="https://img.shields.io/aur/version/rbw-enhanced?label=AUR"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="Rust" src="https://img.shields.io/badge/Rust-1.88%2B-orange">
  <img alt="Servers: Bitwarden and Vaultwarden" src="https://img.shields.io/badge/servers-Bitwarden%20%7C%20Vaultwarden-175ddc">
  <img alt="Linux" src="https://img.shields.io/badge/Linux-any%20distro-333">
</p>

<p align="center">
  <a href="#light-measured"><b>Light</b></a> ·
  <a href="#why-rbw-enhanced"><b>Why</b></a> ·
  <a href="#the-tui"><b>TUI</b></a> ·
  <a href="#unlocking"><b>Unlocking</b></a> ·
  <a href="#command-line"><b>Command line</b></a> ·
  <a href="#features"><b>Features</b></a> ·
  <a href="#install"><b>Install</b></a> ·
  <a href="#more"><b>More</b></a>
</p>

<p align="center">
  <img src="docs/screenshots/main.png" alt="rbw tui: views, items and the details of the selected one" width="100%">
</p>

An unofficial client for [Bitwarden](https://bitwarden.com/) and
[Vaultwarden](https://github.com/dani-garcia/vaultwarden) servers: a terminal UI for every day, a
command line for scripts, and a small agent that holds the keys. It is a drop-in replacement for
[rbw](https://github.com/doy/rbw) by Jesse Luehrs, which it is built on.

## Light, measured

| | |
|---|---|
| **TUI on screen** | **19 ms** from the command to the full list |
| **`rbw list`** | **11 ms** |
| **`rbw get`** | **17 ms** for one password |
| **Agent memory** | **16 MB** of its own, idle and unlocked (21 MB resident with the program code) |
| **Download** | one **7 MB** package: two binaries, no runtime |

<sub>Measured on 1.15.0.r72 with a vault of 1000 logins, already unlocked, on a Ryzen 7 1800X: wall
time, median of 20 runs. Own memory is the anonymous memory in `smaps_rollup`.</sub>

## Why rbw-enhanced

- **Everything, from the keyboard.** Logins, cards, identities, notes and SSH keys, folders,
  organizations, attachments, trash and archive: one screen, one key each. The mouse works too.
- **Your face opens it.** With [ryface](https://github.com/rylos/ryface) or howdy, or a
  fingerprint or a PIN. The master password can stay sealed on the machine, with the TPM when
  there is one, so the vault is ready at login.
- **It types for you.** Username, Tab, password into the window you came from. With `dotool`
  the symbols come out right on every keyboard layout.
- **Careful with your data.** An edit re-encrypts only what changed and sends the rest back
  untouched, passkeys included. If the entry changed elsewhere, the server refuses it instead of
  losing it.
- **Drop-in.** Same commands, options and config as rbw, and the same output, so scripts and
  tools like [rofi-rbw](https://github.com/fdw/rofi-rbw) keep working.
- **Tested on a real server.** Every write is made against a throwaway Vaultwarden and checked
  with an independent decryptor ([`tests/vw`](tests/vw)).

## The TUI

Type to filter, `Enter` for every action on the entry. The ones you use most come first.

| Keys | |
|---|---|
| <kbd>Ctrl</kbd> + <kbd>P</kbd> <kbd>U</kbd> <kbd>T</kbd> | copy password, username, TOTP code; the clipboard is cleared after 30 s |
| <kbd>Alt</kbd> + <kbd>P</kbd> <kbd>U</kbd> <kbd>T</kbd> | type them into the previous window |
| <kbd>Alt</kbd> + <kbd>A</kbd> | type a whole login: username, Tab, password |
| <kbd>Ctrl</kbd> + <kbd>N</kbd> <kbd>E</kbd> <kbd>D</kbd> | new item, edit in your editor, move to the trash |
| <kbd>F1</kbd> <kbd>F2</kbd> | all the keys, settings |

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/details.png" alt="The fields of an entry, revealed"><br><sub><b>Fields</b>: reveal, copy or type any of them</sub></td>
    <td width="50%"><img src="docs/screenshots/actions.png" alt="The menu with every action on an entry"><br><sub><b>Actions</b>: everything on an entry, with its shortcut</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/new-item.png" alt="Creating a card in an organization's collection"><br><sub><b>New item</b>: any type, in your vault or an organization's</sub></td>
    <td width="50%"><img src="docs/screenshots/generator.png" alt="The password generator"><br><sub><b>Generator</b>: passwords of any kind and length</sub></td>
  </tr>
</table>

<sub>Screenshots from a throwaway server with invented data.</sub>

[All the keys, attachments, typing and the setup for each desktop](docs/tui.md)

## Unlocking

Choose how the vault opens and when it locks, from `F2`, `rbw security` or `rbw config set`.
Changes apply at once.

<p align="center">
  <img src="docs/screenshots/settings.png" alt="The security settings" width="80%"><br>
  <sub><b>Settings</b>: timeout, PIN, system authentication, automatic unlock</sub>
</p>

A comfortable setup: unlocked after the desktop login, your face only to open the TUI.

```sh
rbw remember-password
rbw config set auto_unlock true
rbw config set tui_auth true
rbw config set lock_timeout never
```

[Every option, and what system authentication needs](docs/unlocking.md)

## Command line

```sh
echo "$PW" | rbw add Example me --uri https://example.com --password-stdin \
    --totp otpauth://... --field pin=1234 --hidden-field token=abc --folder Web
rbw add Card --type card                     # login, note, card, identity, ssh-key
rbw add Wiki --org Acme --collection Engineering
rbw list --orgs                              # ids, for names used twice; also --collections
rbw edit Example                             # every field in your editor
echo "$NEW" | rbw edit Example --password-stdin   # old password goes to the history
rbw edit Example --rename Example2 --move-to Archive --favorite true
rbw rm Example                               # to the trash: rbw trash, rbw restore
rbw archive Example                          # rbw unarchive
rbw folder list|add|rename|rm
rbw attachment list|get|add|rm Example
```

## Features

| | |
|---|---|
| **Items** | logins, cards, identities, secure notes, SSH keys; every field, custom ones included |
| **Organize** | folders, favorites, archive, trash and restore, organizations and collections |
| **Attachments** | list, save, open, add and remove |
| **Unlock** | face, fingerprint or password through polkit, PIN, sealed master password (`systemd-creds` or Secret Service) |
| **Lock** | after a timeout, when idle, on sleep |
| **Typing** | `dotool`, `wtype`, `ydotool` or `xdotool`; back to the previous window on Hyprland, niri, sway, KDE and GNOME |
| **Clipboard** | cleared after 30 s from the TUI, and marked secret so clipboard managers skip it |
| **Login** | two-factor, and `persistent_login` to log in again with the API key when the session expires |
| **Scripts** | JSON output, `rbw inject` and `rbw run`, an SSH agent, `rbw status --json` for bars |

## Install

| | |
|---|---|
| Arch Linux | [`rbw-enhanced`](https://aur.archlinux.org/packages/rbw-enhanced) from the AUR (replaces `rbw`) |
| Nix | `nix profile install github:rylos/rbw`, or `nix run github:rylos/rbw -- tui` to try it (flake contributed by the community) |
| From source | `cargo build --release`, then copy `target/release/rbw` and `rbw-agent` to your `PATH` |
| Windows | not natively: the agent needs Unix sockets and `fork`. Use WSL2 and install it there as on Linux, with `pinentry-curses` as the pinentry |

The client and the agent must come from the same build: after upgrading, run
`rbw stop-agent`.

```sh
rbw config set email you@example.com
rbw config set base_url https://vault.example.com   # omit for bitwarden.com
rbw login
rbw tui
```

## More

[TUI in detail](docs/tui.md) · [Unlocking](docs/unlocking.md) ·
[Face and fingerprint setup](contrib/polkit/README.md) ·
[Fixes and additions over rbw](docs/changes.md) · [Changelog](CHANGELOG.md) ·
[rbw documentation](https://github.com/doy/rbw#readme): configuration, profiles, SSH agent, 2FA

## License

[MIT](LICENSE), like [rbw](https://github.com/doy/rbw), written by
[Jesse Luehrs](https://github.com/doy): this fork builds on his work.

<sub>rbw-enhanced is an independent project, not affiliated with or endorsed by Bitwarden, Inc.
Bitwarden is a trademark of its owner, used here only to describe compatibility.</sub>

<p align="center"><sub>Made in Italy 🇮🇹</sub></p>
