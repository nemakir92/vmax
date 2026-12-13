//! The Windows sandbox: runs one shell command inside an AppContainer, inside a Job Object.
//!
//! This code runs in the helper process (`vmax __sandbox-exec <spec>`), never in the agent's
//! own process. For each command it:
//!
//! 1. Opens the AppContainer profile for this set of workspace roots, creating it the first
//!    time. Every project gets its own container identity (SID), so access granted to one
//!    project's folder never carries over to another.
//! 2. Refuses to go on if the workspace, a cache or a toolchain folder is (or holds) a
//!    credential folder or V-max's home. Access granted to a folder reaches everything inside
//!    it, and Windows does not let a deny entry take that back from an AppContainer (checked on
//!    a real machine), so such a folder must never be granted at all.
//! 3. Makes sure this project's container may write to the workspace roots, and that every
//!    V-max container (through the shared `vmaxSandboxShared` capability) may write to the
//!    caches and read the configured toolchain folders and the folders on `PATH`. Each grant is
//!    an entry in the folder's ACL, added once and kept, since rewriting the ACL of a large
//!    tree on every command would be slow.
//! 4. Starts the shell suspended in the AppContainer. The network capabilities are granted
//!    only when `sandbox.network` is on, so by default the command has no network.
//! 5. Puts it in a Job Object that kills the whole process tree when the helper exits (or is
//!    killed on a timeout or interrupt), and denies clipboard, desktop and other UI access.
//! 6. Waits, and returns the command's exit code.
//!
//! An AppContainer can read only what is granted to it or to "ALL APPLICATION PACKAGES"
//! (Windows and Program Files, by default). The user profile and every other user's files are
//! out of reach, and it cannot write anywhere it was not granted.

use anyhow::{bail, Context, Result};
use std::ffi::OsStr;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::core::{PCWSTR, PWSTR};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, SetHandleInformation, ERROR_SUCCESS, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, WAIT_FAILED,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
    ACCESS_MODE, EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT,
    TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName, GetAppContainerFolderPath,
};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, DeriveCapabilitySidsFromName, EqualSid, FreeSid, GetAce,
    WinBuiltinAnyPackageSid, WinCapabilityInternetClientServerSid, WinCapabilityInternetClientSid,
    WinCapabilityPrivateNetworkClientServerSid, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION,
    NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SECURITY_CAPABILITIES, SECURITY_MAX_SID_SIZE,
    SID_AND_ATTRIBUTES, SUB_CONTAINERS_AND_OBJECTS_INHERIT, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ALL_ACCESS, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, ResumeThread, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
    STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use super::sandbox::WinSpec;

/// SE_GROUP_ENABLED: a capability SID that is in effect.
const SE_GROUP_ENABLED: u32 = 4;

/// ACE types and flags we read (winnt.h).
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const INHERIT_ONLY_ACE: u8 = 0x08;

/// The capability every V-max container holds. Toolchain folders (read) and caches (write) are
/// granted to it, so that happens once per machine rather than once per project.
const SHARED_CAPABILITY: &str = "vmaxSandboxShared";

/// HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS).
const HR_ALREADY_EXISTS: i32 = 0x800700B7_u32 as i32;

/// What the container may do in a writable folder. Not WRITE_DAC or WRITE_OWNER: the command
/// must not be able to change who else can reach the files.
const WRITE_MASK: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE | FILE_DELETE_CHILD;
const READ_MASK: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

/// Run the spec's command in the sandbox and return its exit code.
pub fn run(spec: &WinSpec) -> Result<i32> {
    // Windows does not let a deny entry take access back from an AppContainer, so nothing that
    // holds a credential folder may ever be granted (the spec builder refuses this too).
    for p in spec
        .workspace
        .iter()
        .chain(&spec.writable)
        .chain(&spec.readable)
    {
        if let Some(h) = spec
            .hidden
            .iter()
            .find(|h| h.starts_with(p) || p.starts_with(h))
        {
            bail!(
                "refusing to give the sandbox {}: it holds {}",
                p.display(),
                h.display()
            );
        }
    }
    let sid = ContainerSid::open(&spec.profile)?;
    let shared = CapabilitySid::derive(SHARED_CAPABILITY)?;
    let any_package = WellKnownSid::new(WinBuiltinAnyPackageSid)?;
    let reach = [sid.0, shared.0, any_package.ptr()];

    for w in &spec.workspace {
        grant(w, sid.0, &reach, WRITE_MASK).with_context(|| {
            format!("could not give the sandbox write access to {}", w.display())
        })?;
    }
    // Caches and toolchains: best effort. A cache may belong to another user, and folders such
    // as Program Files are usually readable already and need administrator rights to change.
    for w in &spec.writable {
        let _ = grant(w, shared.0, &reach, WRITE_MASK);
    }
    for r in &spec.readable {
        let _ = grant(r, shared.0, &reach, READ_MASK);
    }
    // The command's environment: ours (already scrubbed by the parent), with a private temp
    // folder, the container's own folder under %LOCALAPPDATA%\Packages. Built explicitly rather
    // than with set_var, which would also change this process.
    let mut env: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            let k = k.to_string_lossy().to_ascii_uppercase();
            k != "TEMP" && k != "TMP" && k != "VMAX_SANDBOX"
        })
        .collect();
    if let Some(dir) = sid.folder() {
        let tmp = dir.join("Temp");
        let _ = std::fs::create_dir_all(&tmp);
        env.push(("TEMP".into(), tmp.clone().into()));
        env.push(("TMP".into(), tmp.into()));
    }
    env.push(("VMAX_SANDBOX".into(), "appcontainer".into()));

    let mut net: Vec<WellKnownSid> = vec![];
    if spec.network {
        for t in [
            WinCapabilityInternetClientSid,
            WinCapabilityInternetClientServerSid,
            WinCapabilityPrivateNetworkClientServerSid,
        ] {
            net.push(WellKnownSid::new(t)?);
        }
    }
    let mut caps: Vec<PSID> = vec![shared.0];
    caps.extend(net.iter().map(|n| n.ptr()));
    let job = Job::new()?;
    let code = spawn_and_wait(spec, sid.0, &caps, &env_block(env), &job)?;
    drop(job); // kills anything the command left running
    Ok(code)
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

/// `\\?\C:\x` → `C:\x`. cmd.exe refuses to start in a verbatim path. UNC forms are kept.
fn plain_path(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

fn last_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

/// The AppContainer's SID, freed with `FreeSid`.
struct ContainerSid(PSID);

impl ContainerSid {
    fn open(name: &str) -> Result<Self> {
        let n = wide(OsStr::new(name));
        let display = wide(OsStr::new("V-max sandbox"));
        let mut sid: PSID = null_mut();
        // SAFETY: all strings are NUL-terminated and outlive the call; `sid` receives a SID
        // the API allocates and that we free in `Drop`.
        let hr = unsafe {
            CreateAppContainerProfile(
                n.as_ptr(),
                display.as_ptr(),
                display.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if hr == HR_ALREADY_EXISTS {
            // SAFETY: as above.
            let hr = unsafe { DeriveAppContainerSidFromAppContainerName(n.as_ptr(), &mut sid) };
            if hr < 0 {
                bail!("could not open the AppContainer profile {name} (0x{hr:08x})");
            }
        } else if hr < 0 {
            bail!("could not create the AppContainer profile {name} (0x{hr:08x})");
        }
        Ok(Self(sid))
    }

    /// `%LOCALAPPDATA%\Packages\<profile>\AC`, the only folder the container owns.
    fn folder(&self) -> Option<PathBuf> {
        let mut s: PWSTR = null_mut();
        // SAFETY: `self.0` is a valid SID; the string is freed with LocalFree.
        if unsafe { ConvertSidToStringSidW(self.0, &mut s) } == 0 {
            return None;
        }
        let mut path: PWSTR = null_mut();
        // SAFETY: `s` is a NUL-terminated SID string; `path` is freed with CoTaskMemFree.
        let hr = unsafe { GetAppContainerFolderPath(s, &mut path) };
        unsafe { LocalFree(s as _) };
        if hr < 0 || path.is_null() {
            return None;
        }
        // SAFETY: `path` is a NUL-terminated wide string owned by us until freed.
        let out = unsafe {
            let len = (0..).take_while(|&i| *path.add(i) != 0).count();
            let os = std::ffi::OsString::from_wide(std::slice::from_raw_parts(path, len));
            CoTaskMemFree(path as _);
            PathBuf::from(os)
        };
        Some(out)
    }
}

impl Drop for ContainerSid {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by CreateAppContainerProfile / DeriveAppContainerSid…
            unsafe { FreeSid(self.0) };
        }
    }
}

/// A well-known SID in a buffer we own.
struct WellKnownSid(Vec<u8>);

impl WellKnownSid {
    fn new(kind: WELL_KNOWN_SID_TYPE) -> Result<Self> {
        let mut buf = vec![0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut n = buf.len() as u32;
        // SAFETY: `buf` is SECURITY_MAX_SID_SIZE bytes, the most any SID needs.
        if unsafe { CreateWellKnownSid(kind, null_mut(), buf.as_mut_ptr() as PSID, &mut n) } == 0 {
            bail!("CreateWellKnownSid({kind}) failed: {}", last_error());
        }
        Ok(Self(buf))
    }
    fn ptr(&self) -> PSID {
        self.0.as_ptr() as PSID
    }
}

/// A custom capability's SID (from `DeriveCapabilitySidsFromName`), freed with LocalFree.
struct CapabilitySid(PSID);

impl CapabilitySid {
    fn derive(name: &str) -> Result<Self> {
        let n = wide(OsStr::new(name));
        let (mut groups, mut ngroups) = (null_mut::<PSID>(), 0u32);
        let (mut sids, mut nsids) = (null_mut::<PSID>(), 0u32);
        // SAFETY: `n` is NUL-terminated; the API allocates both arrays and every SID in them
        // with LocalAlloc. We free all of them except the one SID we keep.
        unsafe {
            if DeriveCapabilitySidsFromName(
                n.as_ptr(),
                &mut groups,
                &mut ngroups,
                &mut sids,
                &mut nsids,
            ) == 0
            {
                bail!("could not derive the {name} capability: {}", last_error());
            }
            for i in 0..ngroups as usize {
                LocalFree(*groups.add(i) as _);
            }
            LocalFree(groups as _);
            let keep = if nsids > 0 { *sids } else { null_mut() };
            for i in 1..nsids as usize {
                LocalFree(*sids.add(i) as _);
            }
            LocalFree(sids as _);
            if keep.is_null() {
                bail!("no SID for the {name} capability");
            }
            Ok(Self(keep))
        }
    }
}

impl Drop for CapabilitySid {
    fn drop(&mut self) {
        // SAFETY: allocated by DeriveCapabilitySidsFromName with LocalAlloc.
        unsafe { LocalFree(self.0 as _) };
    }
}

fn trustee(sid: PSID) -> TRUSTEE_W {
    TRUSTEE_W {
        pMultipleTrustee: null_mut(),
        MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_UNKNOWN,
        ptstrName: sid as PWSTR,
    }
}

/// A file or folder's DACL, freed with LocalFree.
struct Dacl {
    acl: *mut ACL,
    sd: PSECURITY_DESCRIPTOR,
}

impl Dacl {
    fn read(path: &[u16]) -> Result<Self> {
        let mut acl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `path` is NUL-terminated; outputs are owned by `sd`, freed in Drop.
        let err = unsafe {
            GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut acl,
                null_mut(),
                &mut sd,
            )
        };
        if err != ERROR_SUCCESS {
            bail!("{}", std::io::Error::from_raw_os_error(err as i32));
        }
        Ok(Self { acl, sd })
    }

    /// What this object's own entries (explicit or inherited) say about `sid`: the rights they
    /// allow it, and whether one denies it anything. Read directly from the entries:
    /// `GetEffectiveRightsFromAcl` tries to expand group memberships and fails for AppContainer
    /// and capability SIDs. A NULL DACL allows everything.
    fn entries_for(&self, sid: PSID) -> (u32, bool) {
        if self.acl.is_null() {
            return (u32::MAX, false);
        }
        let (mut allowed, mut denied) = (0u32, false);
        // SAFETY: `acl` belongs to `sd`, alive for `self`. GetAce returns pointers into it, and
        // allowed/denied ACEs are a 4-byte header, a 32-bit mask, then the SID.
        unsafe {
            for i in 0..(*self.acl).AceCount as u32 {
                let mut ace: *mut core::ffi::c_void = null_mut();
                if GetAce(self.acl, i, &mut ace) == 0 {
                    continue;
                }
                let h = &*(ace as *const ACE_HEADER);
                if h.AceFlags & INHERIT_ONLY_ACE != 0
                    || (h.AceType != ACCESS_ALLOWED_ACE_TYPE && h.AceType != ACCESS_DENIED_ACE_TYPE)
                {
                    continue;
                }
                let mask = std::ptr::read_unaligned((ace as *const u8).add(4).cast::<u32>());
                let ace_sid = (ace as *mut u8).add(8) as PSID;
                if EqualSid(ace_sid, sid) == 0 {
                    continue;
                }
                if h.AceType == ACCESS_DENIED_ACE_TYPE {
                    denied = true;
                } else {
                    allowed |= map_generic(mask);
                }
            }
        }
        (allowed, denied)
    }

    /// The rights any of `sids` is allowed by this object's entries.
    fn allowed_any(&self, sids: &[PSID]) -> u32 {
        sids.iter().fold(0, |a, s| a | self.entries_for(*s).0)
    }

    fn add(&self, path: &[u16], sid: PSID, mask: u32, mode: ACCESS_MODE, dir: bool) -> Result<()> {
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
            grfAccessMode: mode,
            grfInheritance: if dir {
                SUB_CONTAINERS_AND_OBJECTS_INHERIT
            } else {
                NO_INHERITANCE
            },
            Trustee: trustee(sid),
        };
        let mut new: *mut ACL = null_mut();
        // SAFETY: `ea` is valid for the call; `new` is allocated by the API, freed below.
        let err = unsafe { SetEntriesInAclW(1, &ea, self.acl, &mut new) };
        if err != ERROR_SUCCESS {
            bail!("{}", std::io::Error::from_raw_os_error(err as i32));
        }
        // SAFETY: `path` is NUL-terminated and `new` a valid ACL from SetEntriesInAclW.
        let err = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr() as PCWSTR,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                new,
                null(),
            )
        };
        unsafe { LocalFree(new as _) };
        if err != ERROR_SUCCESS {
            bail!("{}", std::io::Error::from_raw_os_error(err as i32));
        }
        Ok(())
    }
}

/// Turn GENERIC_* bits into the file rights they stand for.
fn map_generic(mask: u32) -> u32 {
    const GENERIC_ALL: u32 = 0x1000_0000;
    const GENERIC_EXECUTE: u32 = 0x2000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    let mut m = mask & 0x0FFF_FFFF;
    if mask & GENERIC_ALL != 0 {
        m |= FILE_ALL_ACCESS;
    }
    if mask & GENERIC_READ != 0 {
        m |= FILE_GENERIC_READ;
    }
    if mask & GENERIC_WRITE != 0 {
        m |= FILE_GENERIC_WRITE;
    }
    if mask & GENERIC_EXECUTE != 0 {
        m |= FILE_GENERIC_EXECUTE;
    }
    m
}

impl Drop for Dacl {
    fn drop(&mut self) {
        if !self.sd.is_null() {
            // SAFETY: allocated by GetNamedSecurityInfoW.
            unsafe { LocalFree(self.sd as _) };
        }
    }
}

/// Give `who` `mask` on `path` (and, for a folder, everything below it), unless one of the
/// SIDs in `reach` (the container, the shared capability, ALL APPLICATION PACKAGES) already has
/// it there.
fn grant(path: &Path, who: PSID, reach: &[PSID], mask: u32) -> Result<()> {
    let w = wide(path.as_os_str());
    let dacl = Dacl::read(&w)?;
    if dacl.allowed_any(reach) & mask == mask {
        return Ok(());
    }
    dacl.add(&w, who, mask, GRANT_ACCESS, path.is_dir())
}

/// A Job Object that kills its processes when closed and blocks UI access.
struct Job(HANDLE);

impl Job {
    fn new() -> Result<Self> {
        // SAFETY: plain object creation; the handle is closed in Drop.
        let h = unsafe { CreateJobObjectW(null(), null()) };
        if h.is_null() {
            bail!("CreateJobObject failed: {}", last_error());
        }
        let job = Self(h);
        // SAFETY: zeroed is a valid initial value for these plain C structs.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        limits.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        // SAFETY: the struct and its size match the information class.
        if unsafe {
            SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &limits as *const _ as _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        } == 0
        {
            bail!("could not set job limits: {}", last_error());
        }
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            // No clipboard, no other processes' windows, no desktop switching, no logoff or
            // system-wide settings.
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
        };
        // SAFETY: as above.
        if unsafe {
            SetInformationJobObject(
                h,
                JobObjectBasicUIRestrictions,
                &ui as *const _ as _,
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        } == 0
        {
            bail!("could not set job UI limits: {}", last_error());
        }
        Ok(job)
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        // SAFETY: we own the handle. Closing the last handle kills the job's processes.
        unsafe { CloseHandle(self.0) };
    }
}

/// A PROC_THREAD_ATTRIBUTE_LIST in a pointer-aligned buffer.
struct AttrList(Vec<usize>);

impl AttrList {
    fn new(count: u32) -> Result<Self> {
        let mut size = 0usize;
        // SAFETY: the first call only reports the size needed (and fails by design).
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: `buf` is at least `size` bytes and pointer-aligned.
        if unsafe { InitializeProcThreadAttributeList(buf.as_mut_ptr() as _, count, 0, &mut size) }
            == 0
        {
            bail!("InitializeProcThreadAttributeList failed: {}", last_error());
        }
        Ok(Self(buf))
    }
    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr() as _
    }
    /// # Safety
    /// `value` must stay valid until the process is created.
    unsafe fn set(
        &mut self,
        attr: u32,
        value: *const core::ffi::c_void,
        size: usize,
    ) -> Result<()> {
        if UpdateProcThreadAttribute(
            self.ptr(),
            0,
            attr as usize,
            value,
            size,
            null_mut(),
            null(),
        ) == 0
        {
            bail!("UpdateProcThreadAttribute failed: {}", last_error());
        }
        Ok(())
    }
}

impl Drop for AttrList {
    fn drop(&mut self) {
        // SAFETY: initialised in `new`.
        unsafe { DeleteProcThreadAttributeList(self.ptr()) };
    }
}

/// A CreateProcess environment block: `NAME=value` strings sorted by name (case-insensitively,
/// as Windows expects), each NUL-terminated, then one more NUL.
fn env_block(mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)>) -> Vec<u16> {
    vars.sort_by_key(|(k, _)| k.to_string_lossy().to_uppercase());
    let mut b: Vec<u16> = vec![];
    for (k, v) in vars {
        if k.is_empty() {
            continue;
        }
        b.extend(k.encode_wide());
        b.push(b'=' as u16);
        b.extend(v.encode_wide());
        b.push(0);
    }
    b.push(0);
    b
}

fn spawn_and_wait(spec: &WinSpec, sid: PSID, caps: &[PSID], env: &[u16], job: &Job) -> Result<i32> {
    let mut cap_attrs: Vec<SID_AND_ATTRIBUTES> = caps
        .iter()
        .map(|c| SID_AND_ATTRIBUTES {
            Sid: *c,
            Attributes: SE_GROUP_ENABLED,
        })
        .collect();
    let sec = SECURITY_CAPABILITIES {
        AppContainerSid: sid,
        Capabilities: if cap_attrs.is_empty() {
            null_mut()
        } else {
            cap_attrs.as_mut_ptr()
        },
        CapabilityCount: cap_attrs.len() as u32,
        Reserved: 0,
    };

    // Pass our own stdin/stdout/stderr (pipes from the parent) through, and nothing else.
    let mut handles: Vec<HANDLE> = vec![];
    let mut std_h = [null_mut(); 3];
    for (i, which) in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
        .into_iter()
        .enumerate()
    {
        // SAFETY: GetStdHandle has no preconditions.
        let h = unsafe { GetStdHandle(which) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            continue;
        }
        std_h[i] = h;
        // SAFETY: `h` is one of our valid standard handles.
        if !handles.contains(&h)
            && unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } != 0
        {
            handles.push(h);
        }
    }

    let mut attrs = AttrList::new(2)?;
    // SAFETY: `sec`, the capability SIDs it points to and `handles` all live until after
    // CreateProcessW below.
    unsafe {
        attrs.set(
            PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            &sec as *const _ as _,
            size_of::<SECURITY_CAPABILITIES>(),
        )?;
        if !handles.is_empty() {
            attrs.set(
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                handles.as_ptr() as _,
                handles.len() * size_of::<HANDLE>(),
            )?;
        }
    }

    // SAFETY: zeroed is a valid initial value for STARTUPINFOEXW.
    let mut si: STARTUPINFOEXW = unsafe { zeroed() };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = std_h[0];
    si.StartupInfo.hStdOutput = std_h[1];
    si.StartupInfo.hStdError = std_h[2];
    si.lpAttributeList = attrs.ptr();

    let app = wide(spec.program.as_os_str());
    let mut cmdline = wide(OsStr::new(&spec.command_line));
    let cwd = wide(plain_path(&spec.cwd).as_os_str());
    // SAFETY: zeroed is a valid PROCESS_INFORMATION to be filled in.
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
    // SAFETY: every pointer is valid and NUL-terminated where required; `cmdline` is mutable
    // as CreateProcessW requires; the attribute list was initialised above.
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmdline.as_mut_ptr(),
            null(),
            null(),
            if handles.is_empty() { 0 } else { 1 },
            EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr() as _,
            cwd.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        bail!(
            "could not start {} in the sandbox: {}",
            spec.program.display(),
            last_error()
        );
    }
    // SAFETY: `pi` holds handles we now own; the process is suspended until ResumeThread, so
    // it cannot run (or start children) before it is in the job.
    unsafe {
        if AssignProcessToJobObject(job.0, pi.hProcess) == 0 {
            let e = last_error();
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            bail!("could not put the command in a job object: {e}");
        }
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);
        let w = WaitForSingleObject(pi.hProcess, INFINITE);
        let mut code = 1u32;
        let got = GetExitCodeProcess(pi.hProcess, &mut code);
        CloseHandle(pi.hProcess);
        if w == WAIT_FAILED || got == 0 {
            bail!("lost track of the sandboxed command: {}", last_error());
        }
        Ok(code as i32)
    }
}

#[cfg(test)]
mod tests {
    //! These run on a real Windows machine (the `windows` CI job). They start real commands in
    //! the AppContainer and check what it can and cannot reach.
    use super::*;
    use crate::config::SandboxSettings;
    use crate::security::sandbox::{Shell, WinSpec};

    fn cmd() -> Shell {
        let sys = std::env::var_os("SystemRoot").unwrap();
        Shell::Cmd(PathBuf::from(sys).join("System32").join("cmd.exe"))
    }

    fn spec_in(ws: &Path, command: &str, network: bool, home: Option<&Path>) -> WinSpec {
        let cfg = SandboxSettings {
            network,
            ..Default::default()
        };
        WinSpec::build(
            command,
            &cmd(),
            ws,
            &[ws.to_path_buf()],
            &[ws.to_path_buf()],
            &cfg,
            home,
        )
        .unwrap()
    }

    #[test]
    fn exit_codes_come_back() {
        let ws = tempfile::tempdir().unwrap();
        assert_eq!(run(&spec_in(ws.path(), "exit 0", false, None)).unwrap(), 0);
        assert_eq!(run(&spec_in(ws.path(), "exit 7", false, None)).unwrap(), 7);
    }

    #[test]
    fn grants_are_written_once() {
        let ws = tempfile::tempdir().unwrap();
        let spec = spec_in(ws.path(), "exit 0", false, None);
        assert_eq!(run(&spec).unwrap(), 0);
        let count = || {
            let sid = ContainerSid::open(&spec.profile).unwrap();
            let w = wide(spec.workspace[0].as_os_str());
            let dacl = Dacl::read(&w).unwrap();
            let n = unsafe { (*dacl.acl).AceCount };
            (n, dacl.entries_for(sid.0).0 & WRITE_MASK == WRITE_MASK)
        };
        let (before, granted) = count();
        assert!(granted, "the workspace was not granted to the container");
        assert_eq!(run(&spec).unwrap(), 0);
        assert_eq!(count().0, before, "a second command added entries again");
    }

    /// PowerShell in a project under the user profile (the test's temp folder is there).
    #[test]
    fn powershell_works_in_a_folder_under_the_profile() {
        let ws = tempfile::tempdir().unwrap();
        let ps = [
            which_ps("pwsh.exe"),
            std::env::var_os("SystemRoot")
                .map(|r| PathBuf::from(r).join(r"System32\WindowsPowerShell\v1.0\powershell.exe")),
        ];
        for exe in ps.into_iter().flatten().filter(|p| p.is_file()) {
            let sh = Shell::PowerShell(exe.clone());
            let cfg = SandboxSettings::default();
            let ws_p = ws.path().to_path_buf();
            let spec = |c: &str| {
                WinSpec::build(c, &sh, &ws_p, &[ws_p.clone()], &[ws_p.clone()], &cfg, None).unwrap()
            };
            let _ = std::fs::remove_file(ws.path().join("ps.txt"));
            let code = run(&spec("Set-Content ps.txt hello; Get-Location")).unwrap();
            assert_eq!(code, 0, "{}", exe.display());
            assert_eq!(
                std::fs::read_to_string(ws.path().join("ps.txt"))
                    .unwrap()
                    .trim(),
                "hello",
                "{}",
                exe.display()
            );
            // A failing command gives a non-zero exit code.
            assert_ne!(run(&spec("Get-Content missing.txt")).unwrap(), 0);
            assert_eq!(run(&spec("cmd /c exit 5")).unwrap(), 5);
        }
    }

    fn which_ps(name: &str) -> Option<PathBuf> {
        std::env::split_paths(&std::env::var_os("PATH")?)
            .map(|d| d.join(name))
            .find(|p| p.is_file())
    }

    /// Git opens the NUL device (`/dev/null`) every time it starts.
    #[test]
    fn nul_device_and_git_work() {
        let ws = tempfile::tempdir().unwrap();
        for (what, c) in [
            ("cmd: echo > nul", "echo x> nul"),
            ("cmd: type nul", "type nul"),
            ("ps: open \\\\.\\NUL rw", "powershell -NoProfile -Command \"[IO.File]::Open('\\\\.\\NUL','Open','ReadWrite').Close()\""),
            ("ps: open NUL rw", "powershell -NoProfile -Command \"[IO.File]::Open('NUL','Open','ReadWrite').Close()\""),
            ("git --version", "git --version"),
        ] {
            let code = run(&spec_in(ws.path(), c, false, None)).unwrap();
            println!("NULPROBE {what}: exit {code}");
        }
        // Who may open NUL at all: print the device's security descriptor.
        unsafe {
            use windows_sys::Win32::Security::Authorization::{
                ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo,
                SE_KERNEL_OBJECT,
            };
            use windows_sys::Win32::Storage::FileSystem::{
                CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
            };
            let name = wide(OsStr::new(r"\\.\NUL"));
            let h = CreateFileW(
                name.as_ptr(),
                READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            );
            let mut sd: PSECURITY_DESCRIPTOR = null_mut();
            let err = GetSecurityInfo(
                h,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | 16,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd,
            );
            let mut sddl: PWSTR = null_mut();
            if err == ERROR_SUCCESS
                && ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd,
                    1,
                    DACL_SECURITY_INFORMATION | 16,
                    &mut sddl,
                    null_mut(),
                ) != 0
            {
                let len = (0..).take_while(|&i| *sddl.add(i) != 0).count();
                println!(
                    "NULPROBE sddl: {}",
                    String::from_utf16_lossy(std::slice::from_raw_parts(sddl, len))
                );
            } else {
                println!("NULPROBE sddl: error {err} {}", last_error());
            }
        }
        assert_eq!(
            run(&spec_in(ws.path(), "git --version", false, None)).unwrap(),
            0
        );
    }

    #[test]
    fn workspace_is_writable() {
        let ws = tempfile::tempdir().unwrap();
        let code = run(&spec_in(ws.path(), "echo hi> made.txt", false, None)).unwrap();
        assert_eq!(code, 0);
        assert!(ws.path().join("made.txt").exists());
    }

    #[test]
    fn outside_the_workspace_is_not_writable() {
        let ws = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let target = other.path().join("escaped.txt");
        let c = format!("echo hi> \"{}\"", plain_path(&target).display());
        let code = run(&spec_in(ws.path(), &c, false, None)).unwrap();
        assert_ne!(code, 0);
        assert!(!target.exists());
    }

    #[test]
    fn another_projects_container_cannot_write_here() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        // Project A's container gets its grant…
        assert_eq!(run(&spec_in(a.path(), "exit 0", false, None)).unwrap(), 0);
        // …which does not let project B's container write into A.
        let target = a.path().join("from_b.txt");
        let c = format!("echo hi> \"{}\"", plain_path(&target).display());
        assert_ne!(run(&spec_in(b.path(), &c, false, None)).unwrap(), 0);
        assert!(!target.exists());
    }

    #[test]
    fn a_workspace_holding_credentials_is_never_granted() {
        // The builder refuses such a workspace; the helper must refuse it too, before it
        // touches any ACL, even if handed one.
        let home = tempfile::tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::write(ssh.join("id_rsa"), "SECRET").unwrap();
        let ws = tempfile::tempdir().unwrap();
        let c = format!("type \"{}\"", plain_path(&ssh.join("id_rsa")).display());
        let mut spec = spec_in(ws.path(), &c, false, Some(home.path()));
        spec.workspace = vec![std::fs::canonicalize(home.path()).unwrap()];
        let e = run(&spec).unwrap_err();
        assert!(e.to_string().contains("refusing"), "{e}");
        // And nothing was granted on the would-be workspace.
        let sid = ContainerSid::open(&spec.profile).unwrap();
        let dacl = Dacl::read(&wide(spec.workspace[0].as_os_str())).unwrap();
        assert_eq!(dacl.entries_for(sid.0).0, 0);
    }

    #[test]
    fn credential_folders_stay_unreadable_next_to_the_workspace() {
        // Home holds both the project and .ssh: the project is granted, .ssh is not reached.
        let home = tempfile::tempdir().unwrap();
        let ssh = home.path().join(".ssh");
        let ws = home.path().join("project");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ssh.join("id_rsa"), "SECRET").unwrap();
        let c = format!("type \"{}\"", plain_path(&ssh.join("id_rsa")).display());
        assert_ne!(run(&spec_in(&ws, &c, false, Some(home.path()))).unwrap(), 0);
        let c = format!("echo x> \"{}\"", plain_path(&ssh.join("new")).display());
        assert_ne!(run(&spec_in(&ws, &c, false, Some(home.path()))).unwrap(), 0);
        assert!(!ssh.join("new").exists());
    }

    #[test]
    fn temp_is_private_and_our_environment_is_unchanged() {
        let ws = tempfile::tempdir().unwrap();
        let before = std::env::var_os("TEMP");
        let c = "echo %TEMP%> temp.txt";
        assert_eq!(run(&spec_in(ws.path(), c, false, None)).unwrap(), 0);
        assert_eq!(std::env::var_os("TEMP"), before);
        let t = std::fs::read_to_string(ws.path().join("temp.txt")).unwrap();
        assert!(
            t.contains("Packages") && t.trim_end().ends_with("Temp"),
            "{t}"
        );
    }

    #[test]
    fn user_profile_is_not_readable() {
        let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) else {
            return;
        };
        let probe = profile.join("vmax-sandbox-probe.txt");
        if std::fs::write(&probe, "SECRET").is_err() {
            return;
        }
        let ws = tempfile::tempdir().unwrap();
        let c = format!("type \"{}\"", probe.display());
        let code = run(&spec_in(ws.path(), &c, false, None)).unwrap();
        let _ = std::fs::remove_file(&probe);
        assert_ne!(code, 0, "the container read a file in the user profile");
    }

    #[test]
    fn network_is_off_unless_enabled() {
        let ws = tempfile::tempdir().unwrap();
        // PowerShell ships with Windows and can make a TCP connection without extra tools. It
        // tries a few times and prints why a connection failed.
        let ps = "powershell -NoProfile -Command \"$e = ''; foreach ($i in 1..5) { try { (New-Object Net.Sockets.TcpClient).Connect('github.com', 443); exit 0 } catch { $e = $_.Exception.Message; Start-Sleep -Seconds 2 } }; Write-Output ('network: ' + $e); exit 3\"";
        assert_eq!(run(&spec_in(ws.path(), ps, false, None)).unwrap(), 3);
        // With network on, the same connection works (CI runners have internet access).
        assert_eq!(run(&spec_in(ws.path(), ps, true, None)).unwrap(), 0);
    }
}
