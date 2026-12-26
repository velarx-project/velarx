// SPDX-License-Identifier: Apache-2.0
//! `velarx-agent`: runs an AI agent in a velarx sandbox.  The sandbox has no
//! network and no secret; one process outside of it, the broker, adds the
//! secrets to the calls that the policy allows and records each of them.  The
//! run ends with a signed receipt.
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub mod broker;
pub mod place;
pub mod policy;
pub mod receipt;
pub mod run;
pub mod tree;

pub type Res<T> = Result<T, String>;

pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub(crate) fn private_dir(dir: &Path) -> Res<()> {
    let err = |e: &dyn std::fmt::Display| format!("{}: {e}", dir.display());
    velarx_base::ipc::create_private_dirs(dir).map_err(|e| err(&e))?;
    // (one that was there: what is in it must be this user's work)
    let meta = dir.metadata().map_err(|e| err(&e))?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(err(&"others can write to it (chmod go-w)"));
    }
    Ok(())
}
