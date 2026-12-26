// SPDX-License-Identifier: Apache-2.0
//! What is in a directory an agent wrote to. The agent made each name in it, so
//! no path is ever put together: each directory is opened from the one above,
//! through no link, and what cannot be looked at is said, never left out.
use crate::Res;
use rustix::fs::OFlags;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{File, Metadata, OpenOptions, Permissions, ReadDir};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use velarx_sys::fd::proc_path;

/// Each name, with what it is.
pub type Tree = BTreeMap<String, String>;

/// The largest record of one tree (bytes of names and what they are), and how
/// much of its files is hashed.
const RECORD: usize = 32 << 20;
const HASHED: u64 = 4 << 30;
/// Directories in directories. (Each open one takes two descriptors.)
const DEPTH: usize = 400;
/// The start of each line that says something is missing.
const MISSING: &str = "NOT RECORDED";
/// The name of the line for all that came after the record was full.
const REST: &str = "...";

fn flags(flags: OFlags) -> i32 {
    flags.bits() as i32
}

/// A name in an open directory, as a path of the kernel's that no rename and no
/// length changes.
fn at(dir: &File, name: &OsStr) -> PathBuf {
    proc_path(dir).join(name)
}

/// Change the mode of what is at `path` itself, if that is still a `dir`ectory
/// or a file: never of what a link leads to.
fn chmod(path: &Path, dir: bool, mode: u32) {
    let handle = OpenOptions::new()
        .read(true)
        .custom_flags(flags(OFlags::PATH | OFlags::NOFOLLOW))
        .open(path);
    let Ok(handle) = handle else { return };
    let same = |m: Metadata| if dir { m.is_dir() } else { m.is_file() };
    if handle.metadata().is_ok_and(same) {
        let _ = std::fs::set_permissions(proc_path(&handle), Permissions::from_mode(mode));
    }
}

struct Level {
    dir: File,
    entries: ReadDir,
    name: String,
}

fn open(path: &Path, name: &str, fix: bool) -> std::io::Result<Level> {
    if fix && path.symlink_metadata()?.mode() & 0o500 != 0o500 {
        chmod(path, true, 0o700);
    }
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(flags(OFlags::DIRECTORY | OFlags::NOFOLLOW))
        .open(path)?;
    // (readable but not searchable: its names could be seen, and nothing else)
    at(&dir, OsStr::new(".")).symlink_metadata()?;
    let entries = std::fs::read_dir(proc_path(&dir))?;
    Ok(Level {
        dir,
        entries,
        name: name.into(),
    })
}

/// Where something is, or why it cannot be looked at.
type Found<'a> = Result<(&'a Path, &'a Metadata), String>;

/// Show `each` all that is below `root`: its name, and where it is or why it
/// cannot be looked at. With `fix`, for what a run left: a directory closed to
/// its owner is opened, and no file keeps a setuid or setgid bit, which would
/// make it the user's for everyone on this machine.
fn walk(root: &Path, fix: bool, each: &mut dyn FnMut(&str, Found)) {
    let missing = |why: &dyn std::fmt::Display| Err(format!("{MISSING}: {why}"));
    match root.symlink_metadata() {
        Ok(meta) => each("/", Ok((root, &meta))),
        Err(e) => return each("/", missing(&e)),
    }
    let mut levels = match open(root, "", fix) {
        Ok(level) => vec![level],
        Err(e) => return each("/", missing(&e)),
    };
    while let Some(level) = levels.last_mut() {
        let entry = match level.entries.next() {
            None => {
                levels.pop();
                continue;
            }
            Some(Err(e)) => {
                let name = format!("{}/", level.name);
                levels.pop();
                each(&name, missing(&e));
                continue;
            }
            Some(Ok(entry)) => entry.file_name(),
        };
        let path = at(&level.dir, &entry);
        let name = format!("{}/{}", level.name, shown(&entry));
        let meta = match path.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) => {
                each(&name, missing(&e));
                continue;
            }
        };
        each(&name, Ok((&path, &meta)));
        if fix && meta.is_file() && meta.mode() & 0o6000 != 0 {
            chmod(&path, false, meta.mode() & 0o1777);
        }
        if meta.is_dir() {
            if levels.len() >= DEPTH {
                if fix {
                    // (closed to everyone else: nothing in it is of use to them)
                    chmod(&path, true, 0o700);
                }
                each(&name, missing(&"too many directories in each other"));
                continue;
            }
            match open(&path, &name, fix) {
                Ok(level) => levels.push(level),
                Err(e) => each(&name, missing(&e)),
            }
        }
    }
}

/// Clean up after a run that was killed: no receipt, but no traps either.
pub fn tidy(root: &Path) {
    walk(root, true, &mut |_, _| {});
}

/// A file below `root` that has another name outside: what is written to it is
/// written there too.
pub fn linked(root: &Path) -> Option<String> {
    let mut files = BTreeMap::new();
    walk(root, false, &mut |name, found| {
        if let Ok((_, m)) = found {
            if m.is_file() && m.nlink() > 1 {
                let file = (files.entry((m.dev(), m.ino())))
                    .or_insert_with(|| (m.nlink(), name.to_string()));
                file.0 = file.0.saturating_sub(1);
            }
        }
    });
    let outside = files.into_values().find(|(names, _)| *names > 0);
    outside.map(|(_, name)| name)
}

/// A tree, and which file each name was, last changed when.
pub struct Look {
    pub tree: Tree,
    files: BTreeMap<String, (u64, i64, i64)>,
}

/// The record of what a container wrote: of the upper layer of its overlay,
/// where some files are marks of overlayfs.
pub fn layer(root: &Path) -> Tree {
    record(root, true, None, true).tree
}

/// The record of all that is below `root`. For `fix` see `walk`: the record
/// has the modes as they were before. After an earlier look, a file that did
/// not change since is taken from it, so that the changed ones have all of what
/// is hashed.
pub fn look(root: &Path, fix: bool, earlier: Option<&Look>) -> Look {
    record(root, fix, earlier, false)
}

fn record(root: &Path, fix: bool, earlier: Option<&Look>, layer: bool) -> Look {
    let (mut out, mut files) = (Tree::new(), BTreeMap::new());
    let (mut size, mut left) = (0, HASHED);
    // (a file system may count in seconds: a change right after this look
    // could have the time of one right before it)
    let settled = crate::now() as i64 - 2;
    walk(root, fix, &mut |name, found| {
        if size > RECORD {
            // (the walk goes on, for `fix`)
            return;
        }
        let what = found.map_or_else(
            |why| why,
            |(path, meta)| {
                // (the time of the last change is the kernel's: no program sets it)
                let file = (meta.ino(), meta.ctime(), meta.ctime_nsec());
                if meta.is_file() && meta.ctime() < settled {
                    files.insert(name.to_string(), file);
                }
                earlier
                    .filter(|e| e.files.get(name) == Some(&file))
                    .and_then(|e| e.tree.get(name).cloned())
                    .unwrap_or_else(|| {
                        let mark = layer.then(|| mark(path, meta)).flatten();
                        mark.unwrap_or_else(|| describe(path, meta, &mut left))
                    })
            },
        );
        // (a \\ takes four bytes in the receipt)
        size += name.len() + what.len() + 3 * name.matches('\\').count();
        if size > RECORD {
            out.insert(REST.into(), format!("{MISSING}: too much for one record"));
        } else {
            out.insert(name.into(), what);
        }
    });
    Look { tree: out, files }
}

/// What a mark of overlayfs says. (In a workspace there is none: there an agent
/// could make one.)
fn mark(path: &Path, meta: &Metadata) -> Option<String> {
    let kind = meta.file_type();
    let has = |mark: &str| {
        ["user", "trusted"].iter().any(|space| {
            rustix::fs::lgetxattr(path, format!("{space}.overlay.{mark}"), &mut [0u8; 0]).is_ok()
        })
    };
    if kind.is_char_device() && meta.rdev() == 0
        || kind.is_file() && meta.len() == 0 && has("whiteout")
    {
        Some("deleted".into())
    } else if kind.is_dir() && replaced(path) {
        let mode = meta.mode() & 0o7777;
        Some(format!("directory, replaced mode {mode:04o}"))
    } else {
        None
    }
}

fn describe(path: &Path, meta: &Metadata, left: &mut u64) -> String {
    let kind = meta.file_type();
    let mode = meta.mode() & 0o7777;
    if kind.is_dir() {
        format!("directory mode {mode:04o}")
    } else if kind.is_file() {
        match hash(path, left) {
            Ok(Some(hash)) => format!("{hash} mode {mode:04o}"),
            other => format!(
                "{}, {} bytes, changed {}.{:09} mode {mode:04o}",
                if other.is_ok() {
                    "too large to hash"
                } else {
                    "unreadable file"
                },
                meta.len(),
                meta.ctime(),
                meta.ctime_nsec()
            ),
        }
    } else if kind.is_symlink() {
        match std::fs::read_link(path) {
            Ok(to) => format!("link to {}", shown(to.as_os_str())),
            Err(e) => format!("{MISSING}: {e}"),
        }
    } else if kind.is_socket() {
        "socket".into()
    } else {
        "special file".into()
    }
}

/// The hash of a file, taking its bytes from `left`; none if they are too many.
fn hash(path: &Path, left: &mut u64) -> std::io::Result<Option<String>> {
    // (never through a link, and no wait on a FIFO put in place of a file)
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(flags(OFlags::NOFOLLOW | OFlags::NONBLOCK))
        .open(path)?;
    if f.metadata()?.len() > *left {
        return Ok(None);
    }
    let mut sum = Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        match f.read(&mut buf)? {
            0 => return Ok(Some(format!("sha256:{}", hex::encode(sum.finalize())))),
            n => {
                sum.update(&buf[..n]);
                *left = left.saturating_sub(n as u64);
            }
        }
    }
}

/// A name as text, with no two names alike: a \ is \\, and what is no text, or
/// would do something to a terminal, is \xNN for each byte.
fn shown(name: &OsStr) -> String {
    let mut out = String::new();
    let bytes = |out: &mut String, bytes: &[u8]| {
        for b in bytes {
            *out += &format!("\\x{b:02x}");
        }
    };
    for part in name.as_bytes().utf8_chunks() {
        for c in part.valid().chars() {
            match c {
                '\\' => out += "\\\\",
                c if c.is_control() || c == '"' => {
                    bytes(&mut out, c.encode_utf8(&mut [0; 4]).as_bytes())
                }
                c => out.push(c),
            }
        }
        bytes(&mut out, part.invalid());
    }
    out
}

/// Whether overlayfs shows nothing of the image's directory below this one.
fn replaced(dir: &Path) -> bool {
    ["user.overlay.opaque", "trusted.overlay.opaque"]
        .iter()
        .any(|name| {
            let mut value = [0u8; 1];
            rustix::fs::lgetxattr(dir, *name, &mut value[..]).is_ok_and(|n| n == 1)
                && value[0] == b'y'
        })
}

/// Whether a run may start in a workspace: only one that can be recorded in
/// full, so that each change shows; with no socket and no FIFO, a way out to a
/// program of the host; and with no setuid file, which would lose that bit at the end.
pub fn may_start(before: &Tree) -> Res<()> {
    for (name, what) in before {
        let mode = what.rsplit(' ').next().unwrap_or_default();
        let setuid = u32::from_str_radix(mode, 8).is_ok_and(|m| m & 0o6000 != 0);
        let why = if what.starts_with(MISSING) {
            what
        } else if what == "socket" {
            "a socket"
        } else if what == "special file" {
            "a FIFO or a device"
        } else if setuid && !what.starts_with("directory") && !what.starts_with("link") {
            "a setuid file"
        } else {
            continue;
        };
        return Err(format!("the workspace cannot be used: {name}: {why}"));
    }
    Ok(())
}

/// What a run changed. What is missing in the record stays in it.
pub fn changes(before: &Tree, after: &Tree) -> Tree {
    let mut out: Tree = after
        .iter()
        .filter(|(k, v)| v.starts_with(MISSING) || before.get(*k) != Some(v))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    // (what could not be looked at is not known to be deleted)
    let unknown = |name: &str| {
        after.contains_key(REST)
            || name.match_indices('/').any(|(i, _)| {
                let missing = |dir: &str| after.get(dir).is_some_and(|w| w.starts_with(MISSING));
                missing(&name[..i.max(1)]) || missing(&name[..=i])
            })
    };
    out.extend(
        before
            .keys()
            .filter(|k| !after.contains_key(*k) && !unknown(k))
            .map(|k| (k.clone(), "deleted".into())),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(root: &Path, fix: bool) -> Tree {
        look(root, fix, None).tree
    }

    #[test]
    fn a_mark_of_overlayfs_is_one_in_a_layer_only() {
        let dir = tempfile::tempdir().unwrap();
        let gone = dir.path().join("gone");
        std::fs::write(&gone, "").unwrap();
        let flags = rustix::fs::XattrFlags::empty();
        if rustix::fs::setxattr(&gone, "user.overlay.whiteout", b"y", flags).is_err() {
            eprintln!("skipped: no user xattrs here");
            return;
        }
        assert_eq!(layer(dir.path())["/gone"], "deleted");
        assert!(tree(dir.path(), false)["/gone"].starts_with("sha256:"));
    }

    fn t(l: &[(&str, &str)]) -> Tree {
        l.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    fn put(dir: &tempfile::TempDir, name: &str, mode: u32) -> PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, "x").unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        path
    }

    fn mode(path: &Path) -> u32 {
        path.symlink_metadata().unwrap().mode() & 0o7777
    }

    #[test]
    fn changes_are_the_new_the_changed_and_the_deleted() {
        let got = changes(
            &t(&[("/a", "1"), ("/b", "1"), ("/c", "1")]),
            &t(&[("/a", "1"), ("/b", "2"), ("/d", "1")]),
        );
        assert_eq!(got, t(&[("/b", "2"), ("/c", "deleted"), ("/d", "1")]));
    }

    #[test]
    fn what_is_missing_stays_and_hides_only_what_is_in_it() {
        let gone = "NOT RECORDED: why";
        let before = t(&[("/d", gone), ("/d/a", "1"), ("/da", "1")]);
        let got = changes(&before, &t(&[("/d", gone)]));
        assert_eq!(got, t(&[("/d", gone), ("/da", "deleted")]));
        let rest = t(&[(REST, gone)]);
        assert_eq!(changes(&before, &rest), rest);
        assert!(may_start(&before).is_err());
    }

    #[test]
    fn a_file_is_taken_from_the_earlier_look_until_it_changes() {
        let dir = tempfile::tempdir().unwrap();
        let file = put(&dir, "f", 0o644);
        let meta = file.metadata().unwrap();
        let earlier = Look {
            tree: t(&[("/f", "as it was")]),
            files: [("/f".into(), (meta.ino(), meta.ctime(), meta.ctime_nsec()))].into(),
        };
        let now = || look(dir.path(), false, Some(&earlier)).tree["/f"].clone();
        assert_eq!(now(), "as it was");
        // (another file with that name, which may have the same time)
        std::fs::rename(&file, dir.path().join("g")).unwrap();
        put(&dir, "f", 0o644);
        assert!(now().starts_with("sha256:"));
        let just_made = look(dir.path(), false, None);
        assert!(just_made.files.is_empty(), "it could still change unseen");
    }

    #[test]
    fn a_file_with_a_name_outside_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        std::fs::create_dir(&work).unwrap();
        std::fs::write(work.join("a"), "x").unwrap();
        std::fs::hard_link(work.join("a"), work.join("b")).unwrap();
        assert_eq!(linked(&work), None);
        std::fs::hard_link(work.join("a"), dir.path().join("c")).unwrap();
        assert!(linked(&work).is_some());
    }

    #[test]
    fn no_two_names_are_shown_alike() {
        let show = |b: &[u8]| shown(OsStr::from_bytes(b));
        assert_eq!(show(b"n\x80"), "n\\x80");
        assert_eq!(show(b"n\\x80"), "n\\\\x80");
        assert_eq!(show("é".as_bytes()), "é");
        assert_eq!(show(b"a\x1b[2J\n\""), "a\\x1b[2J\\x0a\\x22");
    }

    #[test]
    fn a_closed_directory_and_a_setuid_file_are_recorded_then_fixed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        let su = put(&dir, "d/su", 0o6755);
        std::fs::set_permissions(dir.path().join("d"), Permissions::from_mode(0o000)).unwrap();
        let got = tree(dir.path(), true);
        assert_eq!(got["/d"], "directory mode 0000");
        assert!(got["/d/su"].ends_with("mode 6755"), "{got:?}");
        assert_eq!((mode(&dir.path().join("d")), mode(&su)), (0o700, 0o755));
        assert!(may_start(&got).is_err());
        assert!(may_start(&tree(dir.path(), false)).is_ok());
    }

    #[test]
    fn a_link_leads_nowhere() {
        let (dir, other) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let su = put(&other, "su", 0o4755);
        std::fs::set_permissions(other.path(), Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(other.path(), dir.path().join("dir")).unwrap();
        std::os::unix::fs::symlink(&su, dir.path().join("file")).unwrap();
        assert_eq!(tree(dir.path(), true).len(), 3);
        chmod(&dir.path().join("file"), false, 0o600);
        chmod(&dir.path().join("dir"), true, 0o755);
        assert_eq!((mode(&su), mode(other.path())), (0o4755, 0o700));
    }

    /// `levels` directories in each other with a setuid file in the last: a
    /// path longer than any call takes.
    fn deep(root: &Path, levels: usize) {
        use rustix::fs::{mkdirat, openat, Mode, OFlags};
        let name = "d".repeat(200);
        let open = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let mut dir = rustix::fs::open(root, open, Mode::empty()).unwrap();
        for _ in 0..levels {
            mkdirat(&dir, &name, Mode::RWXU).unwrap();
            dir = openat(&dir, &name, open, Mode::empty()).unwrap();
        }
        let dir = File::from(dir);
        let file = at(&dir, OsStr::new("su"));
        std::fs::write(&file, "x").unwrap();
        std::fs::set_permissions(&file, Permissions::from_mode(0o4755)).unwrap();
    }

    #[test]
    fn a_deep_tree_is_seen_or_said_to_be_missing() {
        let dir = tempfile::tempdir().unwrap();
        deep(dir.path(), 30);
        let setuid = |t: &Tree| t.values().filter(|w| w.ends_with("mode 4755")).count();
        assert_eq!(setuid(&tree(dir.path(), true)), 1);
        assert_eq!(setuid(&tree(dir.path(), true)), 0, "the bit is gone");

        let dir = tempfile::tempdir().unwrap();
        deep(dir.path(), DEPTH + 5);
        let got = tree(dir.path(), true);
        assert!(got.values().any(|w| w.starts_with(MISSING)));
        assert_eq!(changes(&got, &got).len(), 1);
    }
}
