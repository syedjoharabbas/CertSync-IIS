use crate::util;
use serde::{Deserialize, Serialize};
use std::path::Path;

const MAX_SETS: usize = 500;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BindingChange {
    pub site: String,
    pub binding: String,
    pub old_thumbprint: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ChangeSet {
    pub id: u64,
    pub ts: i64,
    pub server: String,
    pub origin: String,
    pub new_thumbprint: String,
    pub new_not_after: i64,
    pub names: Vec<String>,
    pub bindings: Vec<BindingChange>,
    /// verified | applied | auto-rolled-back | rolled-back
    pub status: String,
    pub detail: String,
    /// While set, sync will not deploy this certificate to this server again.
    pub hold: bool,
    pub iis_backup: String,
}

impl ChangeSet {
    pub fn can_roll_back(&self) -> bool {
        matches!(self.status.as_str(), "verified" | "applied") && self.bindings.iter().any(|b| !b.old_thumbprint.is_empty())
    }
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct History {
    pub next_id: u64,
    pub sets: Vec<ChangeSet>,
}

impl History {
    pub fn load(path: &Path) -> History {
        std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, path: &Path) {
        if let Ok(data) = serde_json::to_vec(self)
            && let Err(e) = util::write_atomic(path, &data) {
                util::log_error(&format!("cannot save change history: {e}"));
            }
    }

    pub fn push(&mut self, mut set: ChangeSet) -> u64 {
        self.next_id += 1;
        set.id = self.next_id;
        self.sets.push(set);
        if self.sets.len() > MAX_SETS {
            let excess = self.sets.len() - MAX_SETS;
            self.sets.drain(..excess);
        }
        self.next_id
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut ChangeSet> {
        self.sets.iter_mut().find(|s| s.id == id)
    }

    pub fn is_held(&self, server: &str, thumbprint: &str) -> bool {
        self.sets
            .iter()
            .any(|s| s.hold && s.server.eq_ignore_ascii_case(server) && s.new_thumbprint.eq_ignore_ascii_case(thumbprint))
    }
}
