//! Making sure libpcap is there before anything calls it.
//!
//! On Windows libpcap is Npcap's `wpcap.dll`, which is not part of Windows
//! and which its licence keeps out of the installer, so it may well be
//! missing. A plain import would stop the whole executable from starting on
//! such a machine, so binaries that link the capture driver delay-load it
//! instead (`build.rs` here for the core's tests, the shell's own for the
//! app): nothing resolves until the first libpcap call. That first call
//! would abort the process if the DLL were absent, so every way into
//! libpcap goes through [`ensure_loaded`] first. It loads the DLL itself,
//! from the directory Npcap installs it to, and turns its absence into
//! [`CaptureError::DriverMissing`], which the UI explains.
//!
//! Elsewhere libpcap is an ordinary system library and this is a no-op.

use crate::live::types::CaptureError;

#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn ensure_loaded() -> Result<(), CaptureError> {
    Ok(())
}

#[cfg(windows)]
pub(crate) fn ensure_loaded() -> Result<(), CaptureError> {
    use std::sync::atomic::{AtomicBool, Ordering};

    // Once loaded the DLL is never freed, so success is remembered. Failure
    // is not: Npcap may be installed while purdungeon runs.
    static LOADED: AtomicBool = AtomicBool::new(false);
    if LOADED.load(Ordering::Acquire) {
        return Ok(());
    }
    if loader::load_wpcap() {
        LOADED.store(true, Ordering::Release);
        Ok(())
    } else {
        Err(CaptureError::DriverMissing)
    }
}

#[cfg(windows)]
mod loader {
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::System::LibraryLoader::{
        LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    /// Npcap installs `wpcap.dll` (and the `Packet.dll` it needs) in
    /// `System32\Npcap`, which is not on the DLL search path; only its
    /// WinPcap-compatible mode adds a copy that is. A module loaded here is
    /// the one the delay-load helper finds later: Windows resolves a bare
    /// DLL name to a module of that name already in the process.
    pub(super) fn load_wpcap() -> bool {
        let npcap = system_directory().map(|dir| dir.join("Npcap").join("wpcap.dll"));
        // With an absolute path, LOAD_WITH_ALTERED_SEARCH_PATH resolves the
        // DLL's own dependencies from its directory.
        npcap.is_some_and(|path| load(&path, LOAD_WITH_ALTERED_SEARCH_PATH))
            || load(Path::new("wpcap.dll"), 0)
    }

    fn load(path: &Path, flags: u32) -> bool {
        let wide = wide(path.as_os_str());
        // SAFETY: a NUL-terminated UTF-16 path that outlives the call. The
        // module is deliberately never freed.
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), flags) };
        !module.is_null()
    }

    fn system_directory() -> Option<PathBuf> {
        let mut buffer = [0u16; 260];
        // SAFETY: the buffer and its length in UTF-16 units match.
        let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
        let len = usize::try_from(len).ok()?;
        if len == 0 || len >= buffer.len() {
            return None;
        }
        Some(PathBuf::from(OsString::from_wide(&buffer[..len])))
    }

    fn wide(text: &OsStr) -> Vec<u16> {
        text.encode_wide().chain(std::iter::once(0)).collect()
    }
}
