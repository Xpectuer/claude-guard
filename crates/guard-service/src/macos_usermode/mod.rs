pub mod assets;
pub mod credential;
mod private_dir;
pub mod profile;
pub mod uninstall;

pub use private_dir::PrivateDir;

use serde::Serialize;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const CHROME: &str = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

#[derive(Serialize)]
pub struct ChromePreflight {
    needs_initial_sign_in: bool,
    profile_path: PathBuf,
}

/// An explanatory read-only check. Credential authorization and live occupancy
/// remain exclusively in the run and in the shared launch gate.
pub fn chrome_preflight() -> io::Result<ChromePreflight> {
    let chrome = Path::new(CHROME);
    let meta = std::fs::symlink_metadata(chrome)?;
    if !meta.is_file() || meta.mode() & 0o111 == 0 || chrome.canonicalize()? != chrome {
        return Err(io::Error::other("expected a local Chrome executable"));
    }
    let root = PrivateDir::product(false)?;
    root.open_private(c"teamkey.bin", false)?;
    Ok(ChromePreflight {
        needs_initial_sign_in: profile::needs_initial_sign_in()?,
        profile_path: root.path().join("managed-chrome"),
    })
}
