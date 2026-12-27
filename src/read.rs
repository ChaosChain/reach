//! Bounded reads under an approved root. Every folder on the way is opened
//! without following links, and the opened file itself is what gets checked.
use crate::model::{Entry, Reason};
use std::cell::Cell;
use std::ffi::{CStr, CString};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

pub const MAX_FILE: u64 = 16 * 1024 * 1024;
const MAX_TOTAL: u64 = 64 * 1024 * 1024;
const MAX_NAMES: usize = 4096;

#[cfg(target_os = "macos")]
const FOLDER: i32 = 0x4000_0000 | libc::O_DIRECTORY; // O_SEARCH
#[cfg(not(target_os = "macos"))]
const FOLDER: i32 = libc::O_PATH | libc::O_DIRECTORY;
const SAFE: i32 = libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;

#[derive(Debug, PartialEq, Eq)]
pub enum Miss {
    Absent,
    Refused(Reason),
}

pub struct Candidate {
    pub entry: Entry,
    pub account_can_read: Option<bool>,
    pub others_have_read_bits: Option<bool>,
}

pub struct Reader {
    left: Cell<u64>,
}

impl Default for Reader {
    fn default() -> Self {
        Reader { left: Cell::new(MAX_TOTAL) }
    }
}

fn c_name(part: &std::ffi::OsStr) -> Result<CString, Miss> {
    CString::new(part.as_bytes()).map_err(|_| Miss::Refused(Reason::ConfigUnreadable))
}

fn open_at(dir: RawFd, name: &CStr, flags: i32) -> Result<OwnedFd, i32> {
    // SAFETY: `name` is NUL-terminated and outlives the call; a non-negative
    // result is a descriptor nobody else owns.
    unsafe {
        let fd = libc::openat(dir, name.as_ptr(), flags | SAFE);
        if fd < 0 {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
        } else {
            Ok(OwnedFd::from_raw_fd(fd))
        }
    }
}

fn stat_at(dir: RawFd, name: &CStr, follow: bool) -> Result<libc::stat, i32> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    let flags = if follow { 0 } else { libc::AT_SYMLINK_NOFOLLOW };
    // SAFETY: valid pointers; `st` is read only after success.
    unsafe {
        if libc::fstatat(dir, name.as_ptr(), st.as_mut_ptr(), flags) == 0 {
            Ok(st.assume_init())
        } else {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
        }
    }
}

fn kind(mode: libc::mode_t) -> Entry {
    match mode & libc::S_IFMT {
        libc::S_IFREG => Entry::File,
        libc::S_IFDIR => Entry::Directory,
        libc::S_IFLNK => Entry::Link,
        _ => Entry::Other,
    }
}

fn why(dir: RawFd, name: &CStr, errno: i32) -> Miss {
    match errno {
        libc::ENOENT => Miss::Absent,
        libc::EACCES | libc::EPERM => Miss::Refused(Reason::PermissionDenied),
        libc::ELOOP | libc::ENOTDIR | libc::EMLINK => match stat_at(dir, name, false).map(|s| kind(s.st_mode)) {
            Ok(Entry::Link) => Miss::Refused(Reason::SymlinkSkipped),
            _ => Miss::Absent,
        },
        _ => Miss::Refused(Reason::ConfigUnreadable),
    }
}

/// Opens the folder that holds `rel`, and returns it with the last name.
fn parent(root: &Path, rel: &Path) -> Result<(OwnedFd, CString), Miss> {
    let mut parts = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(p) => parts.push(c_name(p)?),
            _ => return Err(Miss::Refused(Reason::ConfigUnreadable)),
        }
    }
    let last = parts.pop().ok_or(Miss::Refused(Reason::ConfigUnreadable))?;
    let root_name = c_name(root.as_os_str())?;
    let mut dir = open_at(libc::AT_FDCWD, &root_name, FOLDER).map_err(|e| why(libc::AT_FDCWD, &root_name, e))?;
    for p in &parts {
        dir = open_at(dir.as_raw_fd(), p, FOLDER).map_err(|e| why(dir.as_raw_fd(), p, e))?;
    }
    Ok((dir, last))
}

impl Reader {
    /// A regular, single-link file of bounded size, as text.
    pub fn text(&self, root: &Path, rel: &Path) -> Result<String, Miss> {
        let (dir, name) = parent(root, rel)?;
        let fd = open_at(dir.as_raw_fd(), &name, libc::O_RDONLY).map_err(|e| match why(dir.as_raw_fd(), &name, e) {
            // A socket cannot be opened at all.
            Miss::Refused(Reason::ConfigUnreadable) => Miss::Refused(Reason::NotARegularFile),
            m => m,
        })?;
        let file = std::fs::File::from(fd);
        let bad = |r| Miss::Refused(r);
        let before = file.metadata().map_err(|_| bad(Reason::ConfigUnreadable))?;
        if !before.is_file() {
            return Err(bad(Reason::NotARegularFile));
        }
        if before.nlink() != 1 {
            return Err(bad(Reason::HardLinkSkipped));
        }
        if before.len() > MAX_FILE || before.len() > self.left.get() {
            return Err(bad(Reason::ScanLimitReached));
        }
        let mut bytes = Vec::with_capacity(before.len() as usize);
        (&file).take(before.len() + 1).read_to_end(&mut bytes).map_err(|_| bad(Reason::ConfigUnreadable))?;
        let after = file.metadata().map_err(|_| bad(Reason::ConfigUnreadable))?;
        let stamp = |m: &std::fs::Metadata| (m.len(), m.mtime(), m.mtime_nsec());
        if stamp(&before) != stamp(&after) || bytes.len() as u64 != before.len() {
            return Err(bad(Reason::ChangedWhileReading));
        }
        self.left.set(self.left.get() - before.len());
        String::from_utf8(bytes).map_err(|_| bad(Reason::InvalidConfig))
    }

    /// Type and permissions of a candidate. Never opens it.
    pub fn candidate(&self, root: &Path, rel: &Path) -> Result<Candidate, Miss> {
        let (dir, name) = parent(root, rel)?;
        let st = stat_at(dir.as_raw_fd(), &name, false).map_err(|e| why(dir.as_raw_fd(), &name, e))?;
        let entry = kind(st.st_mode);
        let target = if entry == Entry::Link { stat_at(dir.as_raw_fd(), &name, true).ok() } else { Some(st) };
        let is_dir = target.is_some_and(|t| kind(t.st_mode) == Entry::Directory);
        let want = if is_dir { libc::R_OK | libc::X_OK } else { libc::R_OK };
        // SAFETY: valid descriptor and NUL-terminated name. access(2) asks about
        // permission and does not open the file.
        let answer = unsafe { libc::faccessat(dir.as_raw_fd(), name.as_ptr(), want, 0) };
        let account_can_read = if answer == 0 {
            Some(true)
        } else {
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EACCES | libc::ENOENT) => Some(false),
                _ => None,
            }
        };
        Ok(Candidate {
            entry,
            account_can_read,
            others_have_read_bits: target.filter(|t| kind(t.st_mode) == Entry::File).map(|t| t.st_mode & 0o044 != 0),
        })
    }

    /// Names in one folder. `.` as `rel` means the root itself.
    pub fn names(&self, root: &Path, rel: &Path) -> Result<Vec<String>, Miss> {
        let fd = if rel == Path::new(".") {
            let n = c_name(root.as_os_str())?;
            open_at(libc::AT_FDCWD, &n, libc::O_RDONLY | libc::O_DIRECTORY).map_err(|e| why(libc::AT_FDCWD, &n, e))?
        } else {
            let (dir, name) = parent(root, rel)?;
            open_at(dir.as_raw_fd(), &name, libc::O_RDONLY | libc::O_DIRECTORY).map_err(|e| why(dir.as_raw_fd(), &name, e))?
        };
        let mut names = Vec::new();
        // SAFETY: fdopendir takes over the descriptor; closedir releases it. The
        // entry pointer is used before the next readdir call.
        unsafe {
            let raw = std::os::fd::IntoRawFd::into_raw_fd(fd);
            let d = libc::fdopendir(raw);
            if d.is_null() {
                libc::close(raw);
                return Err(Miss::Refused(Reason::ConfigUnreadable));
            }
            let mut seen = 0;
            loop {
                let e = libc::readdir(d);
                if e.is_null() {
                    break;
                }
                seen += 1;
                if seen > MAX_NAMES {
                    libc::closedir(d);
                    return Err(Miss::Refused(Reason::ScanLimitReached));
                }
                names.push(CStr::from_ptr((*e).d_name.as_ptr()).to_string_lossy().into_owned());
            }
            libc::closedir(d);
        }
        names.sort();
        Ok(names)
    }
}
