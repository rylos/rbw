# The TUI

`rbw tui` filters as you type (fuzzy, with `'exact`, `^prefix`, `suffix$`, `!not`);
the entries you use most come first. `F1` shows the keys.

| Keys | |
|---|---|
| `^P` `^U` `^T` | copy password, username, TOTP code (cleared after 30 s) |
| `Alt+P` `Alt+U` `Alt+T` | type them into the previous window, like rofi-rbw (see [Typing](#typing)) |
| `Alt+A` | type username, Tab, password: a whole login form |
| `Enter` | menu with every action on the entry; on a field (`Tab`), copy or type it; on an attachment, save or open it |
| `←` | sidebar: favorites, types, vaults, collections, folders, archive, trash |
| `^N` | new item: login, card, identity, secure note or SSH key, in your vault or an organization's collection |
| `^E` `^D` | edit in your editor, move to the trash |
| `^F` `^A` | favorite, archive |
| `^G` | password generator |
| `^R` `^O` `^S` `^L` | show secrets, open the URL, sync, lock |
| `F2` | settings: security (see [Unlocking](unlocking.md)), the attachments folder, after typing |

## Attachments and mouse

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

## Typing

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
