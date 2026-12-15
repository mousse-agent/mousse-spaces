use crate::{Result, STORAGE};
use std::path::Path;

// The provisioner owns this directory and its ancestors. No untrusted writers.
pub(crate) fn check(path: &Path, directory: bool, optional: bool, private: bool) -> Result<()> {
    let m = match path.symlink_metadata() {
        Ok(m) => m,
        Err(e) if optional && e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(STORAGE),
    };
    let expected_type = if directory { m.is_dir() } else { m.is_file() };
    if !expected_type {
        return Err(STORAGE);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (private && m.mode() & 0o077 != 0) || (m.is_file() && m.nlink() != 1) {
            return Err(STORAGE);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0
            || (m.is_file()
                && winapi_util::file::information(std::fs::File::open(path).map_err(|_| STORAGE)?)
                    .map_err(|_| STORAGE)?
                    .number_of_links()
                    != 1)
        {
            return Err(STORAGE);
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}
