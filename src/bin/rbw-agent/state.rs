use sha2::Digest as _;

pub struct State {
    pub priv_key: Option<rbw::locked::Keys>,
    pub org_keys:
        Option<std::collections::HashMap<String, rbw::locked::Keys>>,
    pub timeout: crate::timeout::Timeout,
    pub timeout_duration: std::time::Duration,
    pub sync_timeout: crate::timeout::Timeout,
    pub sync_timeout_duration: std::time::Duration,
    pub notifications_handler: crate::notifications::Handler,
    pub master_password_reprompt: std::collections::HashSet<[u8; 32]>,
    pub master_password_reprompt_initialized: bool,
    // the keys (organization and per-item key) of the entries that have
    // master password reprompt enabled, and of those with an attachment
    // without its own key: such an attachment is decrypted with the entry's
    // keys, so a request for it could carry any secret those keys encrypt
    pub reprompt_entry_keys: std::collections::HashSet<[u8; 32]>,
    pub keyless_attachment_entry_keys: std::collections::HashSet<[u8; 32]>,

    // this is stored here specifically for the use of the ssh agent, because
    // requests made to the ssh agent don't include an environment, and so we
    // can't properly initialize the pinentry process. we work around this by
    // just reusing the last environment we saw being sent to the main agent
    // (there should be at least one in most cases because you need to start
    // the rbw agent in order to make it start serving on the ssh agent
    // socket, and that initial request should come with an environment).
    //
    // we should not use this for any requests on the main agent, those
    // should all send their own environment over.
    pub last_environment: rbw::protocol::Environment,

    // the personal api key, kept after the first api key login so that the
    // next one (when the access token expires) doesn't need the pinentry
    pub api_key: Option<rbw::locked::ApiKey>,
    pub login_expired_notified: bool,

    // how locking and unlocking work, from the config (reloaded without
    // restarting the agent)
    pub settings: Settings,
    // with a pin or system unlock, locking keeps the keys but stops using
    // them until one of those unlocks
    pub soft_locked: bool,
    pub pin_failures: u8,
    // the login session whose rbw tui passed the tui_auth check
    pub tui_session: Option<u32>,

    #[cfg(feature = "clipboard")]
    pub clipboard: Option<arboard::Clipboard>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Settings {
    pub system_auth: bool,
    pub pin: bool,
    pub saved_password: Option<rbw::biometric::SecretStore>,
    pub auto_unlock: bool,
    pub timeout_action: rbw::config::TimeoutAction,
    pub lock_on_sleep: bool,
    pub lock_on_idle: bool,
}

impl Settings {
    pub fn from_config(config: &rbw::config::Config) -> Self {
        Self {
            system_auth: config.system_auth,
            pin: rbw::pin::is_set(),
            saved_password: config.saved_password,
            auto_unlock: config.auto_unlock,
            timeout_action: config.timeout_action,
            lock_on_sleep: config.lock_on_sleep,
            lock_on_idle: config.lock_on_idle,
        }
    }

    // whether a lock can keep the keys
    pub fn quick_unlock(self) -> bool {
        self.system_auth || self.pin
    }
}

impl State {
    pub fn key(&self, org_id: Option<&str>) -> Option<&rbw::locked::Keys> {
        if self.soft_locked {
            return None;
        }
        org_id.map_or(self.priv_key.as_ref(), |id| {
            self.org_keys.as_ref().and_then(|h| h.get(id))
        })
    }

    pub fn needs_unlock(&self) -> bool {
        self.soft_locked || !self.has_keys()
    }

    pub fn has_keys(&self) -> bool {
        self.priv_key.is_some() && self.org_keys.is_some()
    }

    // a zero lock timeout never locks
    pub fn set_timeout(&self) {
        if self.timeout_duration.is_zero() {
            self.timeout.clear();
        } else {
            self.timeout.set(self.timeout_duration);
        }
    }

    // lock: with a pin or system unlock and timeout_action lock the keys
    // stay in memory, so that the next unlock only needs one of those
    pub fn clear(&mut self) {
        if self.settings.quick_unlock()
            && self.settings.timeout_action
                == rbw::config::TimeoutAction::Lock
            && self.has_keys()
        {
            self.soft_locked = true;
            self.timeout.clear();
        } else {
            self.forget_keys();
        }
    }

    pub fn forget_keys(&mut self) {
        self.priv_key = None;
        self.org_keys = None;
        self.soft_locked = false;
        self.timeout.clear();
    }

    pub fn set_sync_timeout(&self) {
        self.sync_timeout.set(self.sync_timeout_duration);
    }

    // the way we structure the client/agent split in rbw makes the master
    // password reprompt feature a bit complicated to implement - it would be
    // a lot easier to just have the client do the prompting, but that would
    // leave it open to someone reading the cipherstring from the local
    // database and passing it to the agent directly, bypassing the client.
    // the agent is the thing that holds the unlocked secrets, so it also
    // needs to be the thing guarding access to master password reprompt
    // entries. we only pass individual cipherstrings to the agent though, so
    // the agent needs to be able to recognize the cipherstrings that need
    // reprompting, without the additional context of the entry they came
    // from. in addition, because the reprompt state is stored in the sync db
    // in plaintext, we can't just read it from the db directly, because
    // someone could just edit the file on disk before making the request.
    //
    // therefore, the solution we choose here is to keep an in-memory set of
    // cipherstrings that we know correspond to entries with master password
    // reprompt enabled. this set is only updated when the agent itself does
    // a sync, so it can't be bypassed by editing the on-disk file directly.
    // if the agent gets a request for any of those cipherstrings that it saw
    // marked as master password reprompt during the most recent sync, it
    // forces a reprompt.
    pub fn set_master_password_reprompt(
        &mut self,
        entries: &[rbw::db::Entry],
    ) {
        self.master_password_reprompt.clear();
        self.reprompt_entry_keys.clear();
        self.keyless_attachment_entry_keys.clear();
        for entry in entries {
            let hash = entry_keys_hash(
                entry.org_id.as_deref(),
                entry.key.as_deref(),
            );
            if entry.attachments.iter().any(|a| a.key.is_none()) {
                self.keyless_attachment_entry_keys.insert(hash);
            }
            if entry.master_password_reprompt() {
                self.reprompt_entry_keys.insert(hash);
            }
        }

        let mut hasher = sha2::Sha256::new();
        let mut insert = |s: Option<&str>| {
            if let Some(s) = s {
                if !s.is_empty() {
                    hasher.update(s);
                    self.master_password_reprompt
                        .insert(hasher.finalize_reset().into());
                }
            }
        };

        for entry in entries {
            if !entry.master_password_reprompt() {
                continue;
            }

            match &entry.data {
                rbw::db::EntryData::Login { password, totp, .. } => {
                    insert(password.as_deref());
                    insert(totp.as_deref());
                }
                rbw::db::EntryData::Card { number, code, .. } => {
                    insert(number.as_deref());
                    insert(code.as_deref());
                }
                rbw::db::EntryData::Identity {
                    ssn,
                    passport_number,
                    ..
                } => {
                    insert(ssn.as_deref());
                    insert(passport_number.as_deref());
                }
                rbw::db::EntryData::SecureNote => {}
                rbw::db::EntryData::SshKey { private_key, .. } => {
                    insert(private_key.as_deref());
                }
            }

            for field in &entry.fields {
                if field.ty == Some(rbw::api::FieldType::Hidden) {
                    insert(field.value.as_deref());
                }
            }

            for attachment in &entry.attachments {
                insert(attachment.key.as_deref());
            }

            // the per-item key decrypts all of the above: passed as an
            // attachment key with the user's or organization's keys, it
            // would hand them out
            insert(entry.key.as_deref());
        }

        self.master_password_reprompt_initialized = true;
    }

    pub fn needs_master_password_reprompt(&self, cipherstring: &str) -> bool {
        let mut sha256 = sha2::Sha256::new();
        sha256.update(cipherstring);
        let hash: [u8; 32] = sha256.finalize().into();
        self.master_password_reprompt.contains(&hash)
    }

    // whether the synced entries have an attachment without its own key
    // encrypted with these keys
    pub fn has_keyless_attachment(
        &self,
        org_id: Option<&str>,
        entry_key: Option<&str>,
    ) -> bool {
        self.keyless_attachment_entry_keys
            .contains(&entry_keys_hash(org_id, entry_key))
    }

    // whether any entry encrypted with these keys has master password
    // reprompt enabled
    pub fn needs_entry_keys_reprompt(
        &self,
        org_id: Option<&str>,
        entry_key: Option<&str>,
    ) -> bool {
        self.reprompt_entry_keys
            .contains(&entry_keys_hash(org_id, entry_key))
    }

    pub fn master_password_reprompt_initialized(&self) -> bool {
        self.master_password_reprompt_initialized
    }

    pub fn last_environment(&self) -> &rbw::protocol::Environment {
        &self.last_environment
    }

    pub fn set_last_environment(
        &mut self,
        environment: rbw::protocol::Environment,
    ) {
        self.last_environment = environment;
    }
}

fn entry_keys_hash(
    org_id: Option<&str>,
    entry_key: Option<&str>,
) -> [u8; 32] {
    let mut sha256 = sha2::Sha256::new();
    for part in [org_id, entry_key] {
        match part {
            Some(s) => {
                sha256.update([1]);
                sha256.update(s.len().to_le_bytes());
                sha256.update(s);
            }
            None => sha256.update([0]),
        }
    }
    sha256.finalize().into()
}
