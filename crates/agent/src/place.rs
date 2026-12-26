// SPDX-License-Identifier: Apache-2.0
//! Where a path really is: the same for each name that symlinks and bind
//! mounts give to one directory.
use crate::Res;
use serde::{Deserialize, Serialize};
use std::io::ErrorKind::NotFound;
use std::path::{Component, Path, PathBuf};
use velarx_sys::statmount;

/// A file system, and a path in it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Place {
    device: (u32, u32),
    path: PathBuf,
}

impl Place {
    /// Of a full path. What does not exist yet is in the directory it would be
    /// made in.
    pub fn of(path: &Path) -> Res<Self> {
        let err = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        for dir in path.ancestors() {
            let real = match dir.canonicalize() {
                Ok(real) => real,
                Err(e) if e.kind() == NotFound => match dir.symlink_metadata() {
                    Err(e) if e.kind() == NotFound => continue,
                    _ => return Err(err(&"a link to nothing")),
                },
                Err(e) => return Err(err(&e)),
            };
            let missing = path.strip_prefix(dir).map_err(|e| err(&e))?;
            if missing.components().any(|c| c == Component::ParentDir) {
                return Err(err(&"a .. in what does not exist"));
            }
            let mount = statmount::id_of_path(&real)
                .and_then(statmount::of_id)
                .map_err(|e| err(&e))?;
            let below = (mount.point.as_deref())
                .and_then(|point| real.strip_prefix(point).ok())
                .ok_or_else(|| err(&"it is in no mount"))?;
            return Ok(Self {
                device: mount.device,
                path: mount.root.join(below).join(missing),
            });
        }
        Err(err(&"not a full path"))
    }

    /// Whether it is `other`, or is in it.
    pub fn is_in(&self, other: &Self) -> bool {
        self.device == other.device && self.path.starts_with(&other.path)
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.is_in(other) || other.is_in(self)
    }
}

/// A mount point below `dir` (a real path).
pub fn mount_below(dir: &Path) -> Res<Option<PathBuf>> {
    let table = statmount::table().map_err(|e| format!("the mounts: {e}"))?;
    Ok((table.into_iter())
        .filter_map(|m| m.point)
        .find(|p| p != dir && p.starts_with(dir)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_path_is_where_it_would_be_made() {
        let dir = tempfile::tempdir().unwrap();
        let (work, alias) = (dir.path().join("work"), dir.path().join("alias"));
        std::fs::create_dir(&work).unwrap();
        std::os::unix::fs::symlink(&work, &alias).unwrap();
        let of = |p: PathBuf| Place::of(&p);
        let new = of(alias.join("new/store")).unwrap();
        assert_eq!(new, of(work.join("new/store")).unwrap());
        assert!(new.overlaps(&of(work.clone()).unwrap()));
        assert!(!new.overlaps(&of(dir.path().join("other")).unwrap()));
        assert!(of(work.join("new/../../x")).is_err());
        std::os::unix::fs::symlink("nothing", work.join("dangling")).unwrap();
        assert!(of(work.join("dangling")).is_err());
        assert!(of(work.join("dangling/x")).is_err());
    }

    #[test]
    fn one_directory_has_one_place_in_each_of_its_mounts() {
        let mount = |device, root: &str| Place {
            device,
            path: root.into(),
        };
        assert!(mount((0, 1), "/home/me/work").overlaps(&mount((0, 1), "/home/me")));
        assert!(!mount((0, 1), "/home/me").overlaps(&mount((0, 2), "/home/me")));
        assert!(!mount((0, 1), "/home/me").overlaps(&mount((0, 1), "/home/me2")));
    }

    #[test]
    fn mounts_are_seen_below_a_directory() {
        assert!(mount_below(Path::new("/")).unwrap().is_some());
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(mount_below(dir.path()).unwrap(), None);
    }
}
