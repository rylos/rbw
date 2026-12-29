# More on what rbw-enhanced adds

* **Persistent login** (`persistent_login true`): when the refresh token is
  rejected (Vaultwarden expires it after 30 days without a sync), the agent
  logs in again with your personal API key instead of asking for the second
  factor. A desktop notification tells you if the login expires anyway.
* **Status for bars:** `rbw status --json` never starts the agent or prompts.
  A [Noctalia](https://github.com/noctalia-dev) bar plugin built on it is in
  [community-plugins](https://github.com/noctalia-dev/community-plugins/tree/main/rbw-enhanced).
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
