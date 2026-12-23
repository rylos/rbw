<h1 align="center">rbw-enhanced</h1>

<h3 align="center">A fast, full read-write Bitwarden client for the Linux terminal.</h3>

<p align="center">
A terminal UI that opens in a blink, every edit the official apps can make, and unlocking
like they do: face, fingerprint, PIN or password.<br>
A drop-in replacement for <a href="https://github.com/doy/rbw">rbw</a>, by Jesse Luehrs, whose commands and output it keeps.
</p>

<p align="center">
  <a href="https://aur.archlinux.org/packages/rbw-enhanced"><img alt="AUR" src="https://img.shields.io/aur/version/rbw-enhanced?label=AUR"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="Rust" src="https://img.shields.io/badge/Rust-1.88%2B-orange">
  <img alt="Tested with Vaultwarden 1.37" src="https://img.shields.io/badge/Vaultwarden-1.37-175ddc">
  <img alt="Linux" src="https://img.shields.io/badge/Linux-any%20distro-333">
</p>

<p align="center">
  <a href="#install"><b>Install</b></a> ·
  <a href="#the-tui"><b>TUI</b></a> ·
  <a href="#unlocking"><b>Unlocking</b></a> ·
  <a href="#writing-to-the-vault"><b>Writing</b></a> ·
  <a href="https://github.com/doy/rbw#readme"><b>rbw docs</b></a>
</p>

<p align="center">
  <img src="docs/screenshots/main.png" alt="rbw tui" width="100%">
</p>

An unofficial client for [Bitwarden](https://bitwarden.com/) and Vaultwarden servers. Search
and copy from the terminal UI, script everything from the command line, and replace the
official desktop client for daily use.

## Why rbw-enhanced

- **Face unlock that works.** With [ryface](https://github.com/rylos/ryface) or howdy, plus
  fingerprint, PIN or password, through polkit. The official desktop client can't use howdy
  on current polkit.
- **Unlocked when you need it.** The master password can be sealed by `systemd-creds` (with
  the TPM when there is one) or kept in the Secret Service, so the vault opens at login and
  the face is asked only to open the TUI.
- **Drop-in for rbw.** Same commands, options and config. The read output (`rbw list --raw`,
  `rbw get --raw`, ...) is unchanged, so scripts and tools like
  [rofi-rbw](https://github.com/fdw/rofi-rbw) keep working.
- **Replaces the desktop client, and rofi-rbw if you like.** The TUI copies credentials and
  also types them into the previous window.
- **Safe writes.** Edits re-encrypt only what changed and keep everything else, passkeys and
  attachments included. `tests/vw/e2e.sh` runs 190 checks against a throwaway Vaultwarden
  1.37 and verifies every write with an independent decryptor.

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

## The TUI

`rbw tui` opens in about the time of `rbw list` and filters as you type
(fuzzy, with `'exact`, `^prefix`, `suffix$`, `!not`); the entries you use
most come first.

| Keys | |
|---|---|
| `^P` `^U` `^T` | copy password, username, TOTP code (cleared after 30 s) |
| `Alt+P` `Alt+U` `Alt+T` | type them into the previous window, like rofi-rbw (see below) |
| `Alt+A` | type username, Tab, password: a whole login form |
| `Enter` | menu with every action on the entry; on a field (`Tab`), copy or type it; on an attachment, save or open it |
| `←` | sidebar: favorites, types, vaults, collections, folders, archive, trash |
| `^N` | new item: login, card, identity, secure note or SSH key, in your vault or an organization's collection |
| `^E` `^D` | edit in your editor, move to the trash |
| `^F` `^A` | favorite, archive |
| `^G` | password generator |
| `^R` `^O` `^S` `^L` | show secrets, open the URL, sync, lock |
| `F2` | settings: security (see below), the attachments folder, after typing |

Attachments are the last rows of the fields (`Tab`, then `End`). Saving one
puts it in your download folder (`XDG_DOWNLOAD_DIR`, or the one set with
`F2` or `rbw config set attachments_dir`), and never over an existing file:
the copy becomes `name (1).ext`. Opening one decrypts it in a private
directory under `$XDG_RUNTIME_DIR`, gone at logout, and hands it to the
default application.

The mouse works too: a click selects, a double or right click opens the
actions, the wheel scrolls; in a popup a click on the selected row changes
it. On the shown notes (^R) a drag copies the text it covers and a double
click copies a word; Shift+drag still selects text in most terminals.

![actions](docs/screenshots/actions.png)
![new item](docs/screenshots/new-item.png)

Typing types with `dotool`, `wtype`, `ydotool` or `xdotool`, whichever is
installed (on KDE Wayland `wtype` doesn't work: use `dotool` or `ydotool`).
`dotool` gets the keyboard layout in use from Hyprland, KDE or GNOME (or
`localectl`), so symbols come out right on non-US keyboards;
`DOTOOL_XKB_LAYOUT`, when set, wins.
Then the TUI quits, like rofi-rbw; `after_typing` (`F2` or `rbw config set
after_typing quit|stay|hide`) can keep it open instead:

* **Hyprland, niri, sway**: the focus goes back to the previous window
  through the compositor. `stay` keeps the TUI open; `hide` also moves its
  window out of sight, so that a floating one doesn't cover the window typed
  into: to the special workspace `special:rbw` on Hyprland, to the
  scratchpad on sway (`scratchpad show` brings it back); niri has neither,
  there `hide` is `stay`.
* **elsewhere** (KDE, GNOME...): the TUI always quits first, its window
  closes, the desktop gives the focus back by itself and a detached `rbw`
  types. That needs the TUI in its own window (`konsole -e rbw tui`):
  started from a shell, typing is refused, or the value would land in the
  terminal.

With `hide` on Hyprland a shortcut can bring the TUI back, for example
(hyprlang syntax):

```sh
addr=$(hyprctl clients -j | jq -r '[.[] | select(.class == "rbw-tui")] | first | .address // empty')
if [ -z "$addr" ]; then exec foot --app-id rbw-tui rbw tui; fi
ws=$(hyprctl activeworkspace -j | jq -r .id)
hyprctl dispatch movetoworkspace "$ws,address:$addr"   # back here, focused
```

## Unlocking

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

![security settings](docs/screenshots/settings.png)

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
[contrib/polkit](contrib/polkit/README.md).

## Writing to the vault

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

Edits fetch the entry from the server, re-encrypt only what changed and send
the rest back untouched: passkeys, attachments, per-item keys and item types
rbw doesn't know about survive. The server's revision check rejects an edit
if the entry changed elsewhere.

## More

* **Persistent login** (`persistent_login true`): when the refresh token is
  rejected (Vaultwarden expires it after 30 days without a sync), the agent
  logs in again with your personal API key instead of asking for the second
  factor. A desktop notification tells you if the login expires anyway.
* **Status for bars:** `rbw status --json` never starts the agent or prompts.
  A [Noctalia](https://github.com/noctalia-dev) bar plugin built on it is in
  [rylos/community-plugins](https://github.com/rylos/community-plugins/tree/rbw/rbw-enhanced).
* **Usage ranking:** `rbw get` and `rbw code` record what you use (ids only);
  the TUI always sorts by it, `sort_by_usage true` also sorts `rbw list`.
* **From upstream pull requests:** rotated refresh tokens are kept (#378),
  batched decryption, so `rbw list` is much faster on big vaults (#359),
  timers survive system sleep (#207), `rbw inject` and `rbw run` (#323).
* **Fixes:** writes failing with 422 on Vaultwarden 1.34+ (#385), edits
  corrupting entries with their own key (#364) or wiping them from an empty
  stdin (#377), cache read while being rewritten, several pinentries for
  commands started together, copying broken when the agent had started
  without a display (from ssh or a script). Copied values are marked as
  secrets, so clipboard managers keep them out of their history.

For everything inherited from rbw (configuration, profiles, SSH agent, 2FA,
`rbw inject`), see the [upstream README](https://github.com/doy/rbw#readme).

## Credits

rbw is written by [Jesse Luehrs](https://github.com/doy); this fork builds
on his work and keeps its MIT license (see [LICENSE](LICENSE)).
