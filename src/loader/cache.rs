//! Feed index shared by every scan: definitions are loaded on demand.
//!
//! For each feed file the index keeps the fields that decide whether a scan runs
//! it ([`FeedMeta`]), so a test the scan has no use for is neither read nor kept
//! in memory. A loaded definition is shared by the scans that run it and freed
//! once the last one is done with it.
//!
//! Every lookup checks the feed and its includes on disk, so an edited file or a
//! `noctis feeds update` applies from the next scan, without a restart. A feed
//! that fails to load is not indexed: it is retried, and reported, by each scan.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use crate::error::Result;
use crate::model::test_def::{FeedMeta, TestDef};

/// What identifies one version of a file on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Stamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    /// Device, inode and change time: they tell apart two files of equal size
    /// and modification time (restored by `cp -p`, `rsync -t`, a rename).
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
}

impl Stamp {
    /// `None` when `path` cannot be read.
    pub(super) fn of(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;
        Some(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            identity: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
        })
    }
}

struct Entry {
    meta: FeedMeta,
    deps: Vec<(PathBuf, Option<Stamp>)>,
    def: Weak<TestDef>,
}

impl Entry {
    fn is_fresh(&self) -> bool {
        !self.deps.is_empty()
            && self
                .deps
                .iter()
                .all(|(path, stamp)| stamp.is_some() && Stamp::of(path) == *stamp)
    }
}

#[derive(Default)]
pub struct FeedCache {
    entries: Mutex<HashMap<PathBuf, Arc<Entry>>>,
}

impl FeedCache {
    /// The definition of the feed at `path`, or `None` when `wanted` rejects it.
    ///
    /// The definition returned always satisfies `wanted`. It must be a pure
    /// test: a feed that changes while being looked up is judged twice.
    pub fn load_if(
        &self,
        path: &Path,
        wanted: impl Fn(&FeedMeta) -> bool,
    ) -> Result<Option<Arc<TestDef>>> {
        // The lock is never held while touching the disk.
        let known = self.lock().get(path).cloned();
        if let Some(entry) = known.filter(|e| e.is_fresh()) {
            if !wanted(&entry.meta) {
                return Ok(None);
            }
            if let Some(def) = entry.def.upgrade() {
                return Ok(Some(def));
            }
        }
        // Judge what was just read: the file may differ from its index entry.
        let (meta, def) = self.load(path)?;
        Ok(wanted(&meta).then_some(def))
    }

    /// Read `path` from disk and (re)index it.
    fn load(&self, path: &Path) -> Result<(FeedMeta, Arc<TestDef>)> {
        let (def, deps) = super::load_tracked(path).inspect_err(|_| {
            self.lock().remove(path);
        })?;
        let meta = FeedMeta::from(&def);
        let def = Arc::new(def);
        let entry = Entry {
            meta: meta.clone(),
            deps,
            def: Arc::downgrade(&def),
        };
        self.lock().insert(path.to_path_buf(), Arc::new(entry));
        Ok((meta, def))
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<PathBuf, Arc<Entry>>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use uuid::Uuid;

    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("noctis-cache-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        /// Write a feed named `name`, with `extra` top-level lines.
        fn feed(&self, file: &str, name: &str, extra: &str) -> PathBuf {
            let path = self.0.join(file);
            std::fs::write(
                &path,
                format!(
                    "uid: 00000000-0000-4000-8000-000000000000\nname: {name}\n\
                     severity: info\n{extra}steps: []\n"
                ),
            )
            .unwrap();
            path
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn get(cache: &FeedCache, path: &Path) -> Arc<TestDef> {
        cache.load_if(path, |_| true).unwrap().unwrap()
    }

    #[test]
    fn a_definition_in_use_is_shared() {
        let dir = Dir::new();
        let path = dir.feed("a.yaml", "a", "");
        let cache = FeedCache::default();
        let first = get(&cache, &path);
        assert!(Arc::ptr_eq(&first, &get(&cache, &path)));
    }

    #[test]
    fn a_definition_is_freed_after_use_and_reloaded() {
        let dir = Dir::new();
        let path = dir.feed("a.yaml", "a", "");
        let cache = FeedCache::default();
        let weak = Arc::downgrade(&get(&cache, &path));
        assert!(weak.upgrade().is_none());
        assert_eq!(get(&cache, &path).name, "a");
    }

    #[test]
    fn a_rejected_feed_is_indexed_but_not_kept() {
        let dir = Dir::new();
        let path = dir.feed("a.yaml", "a", "services: [ssh]\n");
        let cache = FeedCache::default();
        for _ in 0..2 {
            let seen = RefCell::new(Vec::new());
            let got = cache.load_if(&path, |m| {
                seen.replace(m.services.clone());
                false
            });
            assert!(got.unwrap().is_none());
            assert_eq!(*seen.borrow(), ["ssh"]);
            let entry = cache.lock().get(&path).cloned().expect("indexed");
            assert!(entry.def.upgrade().is_none(), "definition not kept");
        }
    }

    #[test]
    fn an_edited_feed_is_reindexed() {
        let dir = Dir::new();
        let path = dir.feed("a.yaml", "before", "services: [ssh]\n");
        let cache = FeedCache::default();
        let held = get(&cache, &path);
        // A different size, so the test holds with coarse file timestamps.
        dir.feed("a.yaml", "afterwards", "services: [ftp]\n");
        let new = cache.load_if(&path, |m| m.services == ["ftp"]);
        assert_eq!(new.unwrap().unwrap().name, "afterwards");
        assert_eq!(held.name, "before", "a running scan keeps its definition");
    }

    /// `noctis feeds update` swaps a whole directory in: same path, same size.
    #[cfg(unix)]
    #[test]
    fn a_replaced_file_with_the_same_size_and_mtime_is_reloaded() {
        let dir = Dir::new();
        let path = dir.feed("a.yaml", "one", "");
        let cache = FeedCache::default();
        let _held = get(&cache, &path);
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        let next = dir.feed("next.yaml", "two", "");
        std::fs::File::options()
            .write(true)
            .open(&next)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        std::fs::rename(&next, &path).unwrap();
        assert_eq!(get(&cache, &path).name, "two");
    }

    /// The entry is fresh but its definition was freed, and the file changes
    /// before it is read again: the new content must be judged too.
    #[test]
    fn a_feed_changed_during_the_lookup_is_judged_again() {
        let dir = Dir::new();
        let path = dir.feed("a.yaml", "safe", "");
        let cache = FeedCache::default();
        get(&cache, &path);
        let got = cache.load_if(&path, |m| {
            let allowed = m.tags.is_empty();
            dir.feed("a.yaml", "writes", "tags: [destructive]\n");
            allowed
        });
        assert!(got.unwrap().is_none());
    }

    #[test]
    fn an_edited_or_removed_include_is_noticed() {
        let dir = Dir::new();
        dir.feed("common.yaml", "common", "vars:\n  v: one\n");
        let path = dir.feed("a.yaml", "a", "includes: [common.yaml]\n");
        let cache = FeedCache::default();
        let held = get(&cache, &path);
        dir.feed("common.yaml", "common", "vars:\n  v: three\n");
        assert_eq!(get(&cache, &path).vars["v"], "three");
        assert_eq!(held.vars["v"], "one");

        std::fs::remove_file(dir.0.join("common.yaml")).unwrap();
        // The feed now fails whether the scan wants it or not, and keeps
        // being reported.
        for _ in 0..2 {
            assert!(cache.load_if(&path, |_| false).is_err());
        }
    }

    #[test]
    fn a_broken_feed_errors_until_fixed() {
        let dir = Dir::new();
        let path = dir.0.join("a.yaml");
        std::fs::write(&path, "uid: [").unwrap();
        let cache = FeedCache::default();
        for _ in 0..2 {
            assert!(cache.load_if(&path, |_| true).is_err());
        }
        dir.feed("a.yaml", "fixed", "");
        assert_eq!(get(&cache, &path).name, "fixed");
    }
}
