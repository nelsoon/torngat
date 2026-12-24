//! Records of one kind that say one uid (#571). The API gives each object a uid of its own, but who
//! writes the customers' keys may write any uid in a record there. [`torngat_seam::record::used`] says
//! which record is used. The others count as present wherever something is concluded from an absence
//! (nothing is released, given back or deleted because of them), and no pass acts on them.

use std::collections::{BTreeMap, BTreeSet};

use torngat_api::{Name, ObjectMeta, Scope};
use torngat_seam::record::{self, Scoped};
use torngat_store::Key;
use uuid::Uuid;

/// How many keys the warning names.
const NAMED: usize = 16;

/// The objects of one kind that are not used, by scope and name.
#[derive(Debug, Default)]
pub(crate) struct Unused {
    objects: BTreeSet<(Scope, Name)>,
    uids: BTreeSet<Uuid>,
    keys: Vec<Key>,
}

impl Unused {
    /// Of the objects of kind `T` whose metadata are `all`.
    pub(crate) fn of<'a, T: Scoped>(all: impl IntoIterator<Item = &'a ObjectMeta>) -> Self {
        let mut by_uid: BTreeMap<Uuid, Vec<&ObjectMeta>> = BTreeMap::new();
        for m in all {
            by_uid.entry(m.uid).or_default().push(m);
        }
        let mut out = Self::default();
        for (uid, said) in by_uid.into_iter().filter(|(_, said)| said.len() > 1) {
            out.uids.insert(uid);
            // They were decoded with these keys.
            let at: Vec<(Key, &ObjectMeta)> = said
                .into_iter()
                .filter_map(|m| Some((T::KEY(&m.scope, &m.name).ok()?, m)))
                .collect();
            let used = record::used(at.iter().map(|(k, _)| k)).cloned();
            for (key, m) in at.into_iter().filter(|(k, _)| Some(k) != used.as_ref()) {
                out.objects.insert((m.scope.clone(), m.name.clone()));
                out.keys.push(key);
            }
        }
        out
    }

    pub(crate) fn has(&self, m: &ObjectMeta) -> bool {
        !self.objects.is_empty() && self.objects.contains(&(m.scope.clone(), m.name.clone()))
    }

    /// The uids that more than one object says.
    pub(crate) fn uids(&self) -> &BTreeSet<Uuid> {
        &self.uids
    }

    /// One warning for all of them, if any, with what comes of it: never what the records say but their
    /// uids.
    pub(crate) fn warn(&self, kind: &str, effect: &str) {
        if !self.keys.is_empty() {
            let keys: Vec<&str> = self.keys.iter().take(NAMED).map(Key::as_str).collect();
            let uids: Vec<&Uuid> = self.uids.iter().take(NAMED).collect();
            tracing::warn!(
                kind,
                effect,
                count = self.keys.len(),
                ?keys,
                ?uids,
                "records with the uid of another record are not used"
            );
        }
    }
}
