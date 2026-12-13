//! The Windows sandbox: runs one shell command with a restricted, low-integrity token, inside a
//! Job Object.
//!
//! This code runs in the helper process (`vmax __sandbox-exec <spec>`), never in the agent's
//! own process. For each command it:
//!
//! 1. Refuses to go on if the workspace, a cache or a toolchain folder is (or holds) a
//!    credential folder or V-max's home: access granted to a folder reaches everything in it.
//! 2. Makes sure the project's own SID (`vmax.sandbox.<hash>`, one per set of workspace roots)
//!    may write to the workspace, and that the SID every V-max sandbox shares
//!    (`vmaxSandboxShared`) may write to the caches and read the toolchain folders and the
//!    folders on `PATH`. Each grant is an entry in the folder's ACL, added once and kept.
//!    Writable folders are also given a *low* integrity label, once.
//! 3. Makes a restricted copy of the user's token:
//!    * **Restricting SIDs** Everyone, Users, Authenticated Users, Restricted, the logon
//!      session, the project SID and the shared SID. Every access must be allowed both to the
//!      user *and* to one of these, so the user profile (granted to the user alone) and other
//!      projects are out of reach, while Windows, Program Files and devices such as NUL (which
//!      allow Everyone or Users) still work. AppContainers were tried first and cannot open NUL
//!      at all, so git and most build tools could not run in them.
//!    * **Low integrity**: it cannot write anything that is not labelled low (the workspace,
//!      the caches and its own temp folder), whatever the ACLs say, nor touch the user's other
//!      processes.
//!    * No privileges (bar change-notify) and the Administrators group made deny-only.
//! 4. Starts the shell suspended with that token, in a Job Object that kills the whole process
//!    tree when the helper exits (or is killed on a timeout or interrupt) and denies clipboard,
//!    desktop and other UI access.
//! 5. Waits, and returns the command's exit code.
//!
//! What it does **not** do: block the network. Windows only offers that to AppContainers or
//! through firewall rules, which need administrator rights.

use anyhow::{bail, Context, Result};
use std::ffi::OsStr;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::core::{PCWSTR, PWSTR};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, SetHandleInformation, ERROR_SUCCESS, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, WAIT_FAILED,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW, ACCESS_MODE, EXPLICIT_ACCESS_W,
    GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, CreateWellKnownSid, EqualSid, GetAce, GetLengthSid,
    GetSecurityDescriptorDacl, GetSecurityDescriptorSacl, GetTokenInformation, SetTokenInformation,
    TokenDefaultDacl, TokenGroups, TokenIntegrityLevel, TokenUser, WinAuthenticatedUserSid,
    WinBuiltinAdministratorsSid, WinBuiltinUsersSid, WinLowLabelSid, WinRestrictedCodeSid,
    WinWorldSid, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE,
    LABEL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
    SID_AND_ATTRIBUTES, SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_ADJUST_DEFAULT,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TOKEN_USER, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ALL_ACCESS, FILE_DELETE_CHILD, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE,
};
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
    CreateProcessAsUserW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    InitializeProcThreadAttributeList, OpenProcessToken, ResumeThread, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use super::sandbox::WinSpec;

/// Group attributes (winnt.h): the logon-session SID, and an integrity label.
const SE_GROUP_LOGON_ID: u32 = 0xC000_0000;
const SE_GROUP_INTEGRITY: u32 = 0x20;

/// ACE types and flags we read (winnt.h).
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const INHERIT_ONLY_ACE: u8 = 0x08;

/// The SID every V-max sandbox holds. Toolchain folders (read) and caches (write) are granted
/// to it, so that happens once per machine rather than once per project.
const SHARED_CAPABILITY: &str = "vmaxSandboxShared";

/// What the sandbox may do in a writable folder. Not WRITE_DAC or WRITE_OWNER: the command
/// must not be able to change who else can reach the files.
const WRITE_MASK: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE | FILE_DELETE_CHILD;
const READ_MASK: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

/// Run the spec's command in the sandbox and return its exit code.
pub fn run(spec: &WinSpec) -> Result<i32> {
    // Nothing that holds a credential folder may ever be granted (the spec builder refuses this
    // too): a grant on a folder reaches everything inside it.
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
    let project = NamedSid::derive(&spec.profile)?;
    let shared = NamedSid::derive(SHARED_CAPABILITY)?;
    let everyone = WellKnownSid::new(WinWorldSid)?;
    let users = WellKnownSid::new(WinBuiltinUsersSid)?;
    let authenticated = WellKnownSid::new(WinAuthenticatedUserSid)?;
    let restricted = WellKnownSid::new(WinRestrictedCodeSid)?;
    let broad = [
        everyone.ptr(),
        users.ptr(),
        authenticated.ptr(),
        restricted.ptr(),
    ];

    let user_buf = current_user()?;
    let user = user_sid(&user_buf);
    for w in &spec.workspace {
        grant_both(w, user, project.0, WRITE_MASK)
            .and_then(|_| ensure_low_label(w))
            .with_context(|| {
                format!("could not give the sandbox write access to {}", w.display())
            })?;
    }
    // Caches and toolchains: best effort. A cache may belong to another user, and folders such
    // as Program Files are readable already and need administrator rights to change.
    for w in &spec.writable {
        let _ = grant_both(w, user, shared.0, WRITE_MASK).and_then(|_| ensure_low_label(w));
    }
    let mut read_reach = vec![project.0, shared.0];
    read_reach.extend(broad);
    for r in &spec.readable {
        let _ = grant(r, shared.0, &read_reach, READ_MASK);
    }
    for p in spec
        .workspace
        .iter()
        .chain(&spec.writable)
        .chain(&spec.readable)
    {
        grant_traverse(p, user, shared.0, &read_reach);
    }

    // The command's environment: ours (already scrubbed by the parent), with a private temp
    // folder per project under LocalLow. Built explicitly rather than with set_var, which would
    // also change this process.
    let mut env: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os()
        .filter(|(k, _)| {
            let k = k.to_string_lossy().to_ascii_uppercase();
            k != "TEMP" && k != "TMP" && k != "VMAX_SANDBOX"
        })
        .collect();
    if let Some(tmp) = temp_dir(&spec.profile) {
        if std::fs::create_dir_all(&tmp).is_ok()
            && grant_both(&tmp, user, project.0, WRITE_MASK)
                .and_then(|_| ensure_low_label(&tmp))
                .is_ok()
        {
            env.push(("TEMP".into(), tmp.clone().into()));
            env.push(("TMP".into(), tmp.into()));
        }
    }
    env.push(("VMAX_SANDBOX".into(), "restricted-token".into()));

    let mut restricting = vec![project.0, shared.0];
    restricting.extend(broad);
    let token = sandbox_token(&restricting, project.0)?;
    let job = Job::new()?;
    let code = spawn_and_wait(spec, token.0, &env_block(env), &job)?;
    drop(job); // kills anything the command left running
    Ok(code)
}

/// `%USERPROFILE%\AppData\LocalLow\vmax-sandbox\<profile>\Temp`. LocalLow is the per-user folder
/// meant for low-integrity processes.
fn temp_dir(profile: &str) -> Option<PathBuf> {
    let base = std::env::var_os("USERPROFILE")
        .map(|h| PathBuf::from(h).join("AppData").join("LocalLow"))
        .filter(|p| p.is_dir())?;
    Some(base.join("vmax-sandbox").join(profile).join("Temp"))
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

/// A wide string the system allocated with LocalAlloc, as a Rust string.
///
/// # Safety
/// `p` must be NUL-terminated; it is freed.
unsafe fn take_local_wstr(p: PWSTR) -> String {
    let len = (0..).take_while(|&i| *p.add(i) != 0).count();
    let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
    LocalFree(p as _);
    s
}

fn sid_string(sid: PSID) -> Result<String> {
    let mut s: PWSTR = null_mut();
    // SAFETY: `sid` is valid; the string is freed by take_local_wstr.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut s) == 0 {
            bail!("ConvertSidToStringSid failed: {}", last_error());
        }
        Ok(take_local_wstr(s))
    }
}

/// An owned kernel handle.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: we own it.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Token information in a buffer we own (pointer-aligned).
fn token_info(token: HANDLE, class: i32) -> Result<Vec<usize>> {
    let mut len = 0u32;
    // SAFETY: the first call only reports the size.
    unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut len) };
    let mut buf = vec![0usize; (len as usize).div_ceil(size_of::<usize>()).max(1)];
    // SAFETY: `buf` holds at least `len` bytes.
    if unsafe { GetTokenInformation(token, class, buf.as_mut_ptr() as _, len, &mut len) } == 0 {
        bail!("GetTokenInformation({class}) failed: {}", last_error());
    }
    Ok(buf)
}

/// The user this helper runs as: a TOKEN_USER buffer (see `user_sid`).
fn current_user() -> Result<Vec<usize>> {
    let mut own: HANDLE = null_mut();
    // SAFETY: our own process token, closed by Handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut own) } == 0 {
        bail!("OpenProcessToken failed: {}", last_error());
    }
    let own = Handle(own);
    token_info(own.0, TokenUser)
}

fn user_sid(buf: &[usize]) -> PSID {
    // SAFETY: `buf` came from GetTokenInformation(TokenUser), a TOKEN_USER at its start.
    unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid }
}

/// Gives the user, and then `who`, `mask` on `path`. Commands pass the access check twice: as
/// the user and through a restricting SID. The user usually holds the folder through an
/// inherited entry already; a folder made private to its owner (Python's `mkdtemp` on Windows)
/// may grant only "OWNER RIGHTS" and Administrators, which an elevated user reaches only
/// through the Administrators group the sandbox drops. It is the user's own folder, so naming
/// them widens nothing for anyone else.
fn grant_both(path: &Path, user: PSID, who: PSID, mask: u32) -> Result<()> {
    grant(path, user, &[user], mask)?;
    grant(path, who, &[who], mask)
}

/// The restricted, low-integrity primary token commands run with.
fn sandbox_token(restricting: &[PSID], project: PSID) -> Result<Handle> {
    let mut own: HANDLE = null_mut();
    // SAFETY: our own process token, closed by Handle.
    if unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
            &mut own,
        )
    } == 0
    {
        bail!("OpenProcessToken failed: {}", last_error());
    }
    let own = Handle(own);

    let user_buf = token_info(own.0, TokenUser)?;
    // SAFETY: GetTokenInformation(TokenUser) fills a TOKEN_USER at the start of the buffer.
    let user = unsafe { (*(user_buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let groups_buf = token_info(own.0, TokenGroups)?;
    // SAFETY: as above, a TOKEN_GROUPS followed by its array.
    let logon: Option<PSID> = unsafe {
        let g = &*(groups_buf.as_ptr() as *const TOKEN_GROUPS);
        std::slice::from_raw_parts(g.Groups.as_ptr(), g.GroupCount as usize)
            .iter()
            .find(|a| a.Attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID)
            .map(|a| a.Sid)
    };

    let mut restrict: Vec<SID_AND_ATTRIBUTES> = restricting
        .iter()
        .chain(logon.iter())
        .map(|s| SID_AND_ATTRIBUTES {
            Sid: *s,
            Attributes: 0,
        })
        .collect();
    let admins = WellKnownSid::new(WinBuiltinAdministratorsSid)?;
    let mut disable = [SID_AND_ATTRIBUTES {
        Sid: admins.ptr(),
        Attributes: 0,
    }];
    let mut rt: HANDLE = null_mut();
    // SAFETY: all arrays live for the call; `rt` receives a new token we own.
    if unsafe {
        CreateRestrictedToken(
            own.0,
            DISABLE_MAX_PRIVILEGE,
            disable.len() as u32,
            disable.as_mut_ptr(),
            0,
            null(),
            restrict.len() as u32,
            restrict.as_mut_ptr(),
            &mut rt,
        )
    } == 0
    {
        let err = last_error();
        let names: Vec<String> = restrict
            .iter()
            .map(|a| sid_string(a.Sid).unwrap_or_default())
            .collect();
        bail!(
            "CreateRestrictedToken failed: {err} (restricting SIDs: {})",
            names.join(", ")
        );
    }
    let rt = Handle(rt);

    // Low integrity.
    let low = WellKnownSid::new(WinLowLabelSid)?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: low.ptr(),
            Attributes: SE_GROUP_INTEGRITY,
        },
    };
    // SAFETY: the struct points at `low`, alive for the call.
    if unsafe {
        SetTokenInformation(
            rt.0,
            TokenIntegrityLevel,
            &label as *const _ as _,
            size_of::<TOKEN_MANDATORY_LABEL>() as u32 + GetLengthSid(low.ptr()),
        )
    } == 0
    {
        bail!("could not lower the token's integrity: {}", last_error());
    }

    // The default DACL for objects the command creates without one (its own process, threads,
    // pipes): it must be able to reach them through its restricting SIDs too.
    let sddl = format!(
        "D:(A;;GA;;;SY)(A;;GA;;;RC)(A;;GA;;;{})(A;;GA;;;{})",
        sid_string(user)?,
        sid_string(project)?
    );
    let sd = SecurityDescriptor::from_sddl(&sddl)?;
    let mut present = 0i32;
    let mut defaulted = 0i32;
    let mut dacl: *mut ACL = null_mut();
    // SAFETY: `sd` is a valid descriptor; `dacl` points into it.
    unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) };
    let dd = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
    // SAFETY: `dd` points into `sd`, alive for the call.
    if unsafe {
        SetTokenInformation(
            rt.0,
            TokenDefaultDacl,
            &dd as *const _ as _,
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        )
    } == 0
    {
        bail!("could not set the token's default DACL: {}", last_error());
    }
    Ok(rt)
}

/// A security descriptor made from SDDL, freed with LocalFree.
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self> {
        let w = wide(OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `w` is NUL-terminated; `sd` is allocated by the API.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), 1, &mut sd, null_mut())
        } == 0
        {
            bail!("bad security descriptor {sddl}: {}", last_error());
        }
        Ok(Self(sd))
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(self.0 as _) };
    }
}

/// Give `path` (and, for a folder, everything below it) a low integrity label, so a
/// low-integrity command may write there, unless it already has one.
fn ensure_low_label(path: &Path) -> Result<()> {
    let w = wide(path.as_os_str());
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `w` is NUL-terminated; `sd` is freed below.
    let err = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if err == ERROR_SUCCESS {
        let mut s: PWSTR = null_mut();
        // SAFETY: `sd` is valid; `s` is freed by take_local_wstr.
        let current = unsafe {
            let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                1,
                LABEL_SECURITY_INFORMATION,
                &mut s,
                null_mut(),
            );
            LocalFree(sd as _);
            if ok != 0 {
                take_local_wstr(s)
            } else {
                String::new()
            }
        };
        if current.contains(";NW;;;LW)") {
            return Ok(());
        }
    }
    let dir = path.is_dir();
    let label = SecurityDescriptor::from_sddl(if dir {
        "S:(ML;OICI;NW;;;LW)"
    } else {
        "S:(ML;;NW;;;LW)"
    })?;
    let mut present = 0i32;
    let mut defaulted = 0i32;
    let mut sacl: *mut ACL = null_mut();
    // SAFETY: `label.0` is valid; `sacl` points into it.
    unsafe { GetSecurityDescriptorSacl(label.0, &mut present, &mut sacl, &mut defaulted) };
    // SAFETY: `w` is NUL-terminated; `sacl` is valid for the call.
    let err = unsafe {
        SetNamedSecurityInfoW(
            w.as_ptr() as PCWSTR,
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null(),
            sacl,
        )
    };
    if err != ERROR_SUCCESS {
        bail!(
            "could not label {} for the sandbox: {}",
            path.display(),
            std::io::Error::from_raw_os_error(err as i32)
        );
    }
    Ok(())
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

/// A SID derived from a name, freed with LocalFree. Used for the per-project and shared
/// sandbox identities. It is `S-1-9-a-b-c-d` (the resource-manager authority, which Windows
/// leaves to applications) with the sub-authorities taken from a SHA-256 of the name.
/// Capability SIDs (`S-1-15-3-…`) cannot be used: `CreateRestrictedToken` rejects them as
/// restricting SIDs.
struct NamedSid(PSID);

impl NamedSid {
    fn derive(name: &str) -> Result<Self> {
        use sha2::{Digest, Sha256};
        let h = Sha256::digest(format!("vmax-sandbox:{name}").as_bytes());
        let sub: Vec<String> = h[..16]
            .chunks(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]).to_string())
            .collect();
        let text = wide(OsStr::new(&format!("S-1-9-{}", sub.join("-"))));
        let mut sid: PSID = null_mut();
        // SAFETY: `text` is NUL-terminated; the API allocates the SID with LocalAlloc.
        if unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut sid) } == 0 {
            bail!("could not make the {name} SID: {}", last_error());
        }
        Ok(Self(sid))
    }
}

impl Drop for NamedSid {
    fn drop(&mut self) {
        // SAFETY: allocated by ConvertStringSidToSidW with LocalAlloc.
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
    /// `GetEffectiveRightsFromAcl` tries to expand group memberships and fails for capability
    /// SIDs. A NULL DACL allows everything.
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

    fn add(
        &self,
        path: &[u16],
        sid: PSID,
        mask: u32,
        mode: ACCESS_MODE,
        inherit: bool,
    ) -> Result<()> {
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
            grfAccessMode: mode,
            grfInheritance: if inherit {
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
/// SIDs in `reach` already has it there.
fn grant(path: &Path, who: PSID, reach: &[PSID], mask: u32) -> Result<()> {
    let w = wide(path.as_os_str());
    let dacl = Dacl::read(&w)?;
    if dacl.allowed_any(reach) & mask == mask {
        return Ok(());
    }
    dacl.add(&w, who, mask, GRANT_ACCESS, path.is_dir())
}

/// Lets `who` read the attributes of every folder above `path` (not inherited, and not the
/// right to list or read them), so tools that check each folder on the way to the workspace
/// (git does, and fails without it) work when it is under the user profile.
fn grant_traverse(path: &Path, user: PSID, who: PSID, reach: &[PSID]) {
    const MASK: u32 = 0x80 /* FILE_READ_ATTRIBUTES */ | 0x0010_0000 /* SYNCHRONIZE */;
    for dir in path.ancestors().skip(1) {
        if dir.parent().is_none() {
            break; // the drive root is readable already
        }
        let w = wide(dir.as_os_str());
        for (sid, reach) in [(user, std::slice::from_ref(&user)), (who, reach)] {
            let Ok(dacl) = Dacl::read(&w) else { break };
            if dacl.allowed_any(reach) & MASK != MASK {
                let _ = dacl.add(&w, sid, MASK, GRANT_ACCESS, false);
            }
        }
    }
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

fn spawn_and_wait(spec: &WinSpec, token: HANDLE, env: &[u16], job: &Job) -> Result<i32> {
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

    let mut attrs = AttrList::new(1)?;
    // SAFETY: `handles` lives until after CreateProcessAsUserW below.
    unsafe {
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
    // as CreateProcessAsUserW requires; the attribute list was initialised above. The token is
    // a restricted copy of our own, which needs no special privilege to use.
    let ok = unsafe {
        CreateProcessAsUserW(
            token,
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
    //! the sandbox and check what they can and cannot reach.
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
            let sid = NamedSid::derive(&spec.profile).unwrap();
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
                WinSpec::build(
                    c,
                    &sh,
                    &ws_p,
                    std::slice::from_ref(&ws_p),
                    std::slice::from_ref(&ws_p),
                    &cfg,
                    None,
                )
                .unwrap()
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

    /// Git opens the NUL device (`/dev/null`) every time it starts; AppContainers could not.
    #[test]
    fn nul_device_and_git_work() {
        let ws = tempfile::tempdir().unwrap();
        assert_eq!(
            run(&spec_in(ws.path(), "echo x> nul", false, None)).unwrap(),
            0
        );
        assert_eq!(
            run(&spec_in(ws.path(), "type nul", false, None)).unwrap(),
            0
        );
        assert_eq!(
            run(&spec_in(ws.path(), "git --version", false, None)).unwrap(),
            0
        );
        assert_eq!(
            run(&spec_in(
                ws.path(),
                "git init -q && git status",
                false,
                None
            ))
            .unwrap(),
            0
        );
    }

    #[test]
    fn runs_at_low_integrity() {
        let ws = tempfile::tempdir().unwrap();
        let code = run(&spec_in(
            ws.path(),
            "whoami /groups > groups.txt",
            false,
            None,
        ))
        .unwrap();
        assert_eq!(code, 0);
        let g = std::fs::read_to_string(ws.path().join("groups.txt")).unwrap();
        assert!(g.contains("Low Mandatory Level"), "{g}");
    }

    /// Users may create folders in C:\ProgramData; the low integrity level still stops it.
    #[test]
    fn places_users_may_write_are_still_read_only() {
        let ws = tempfile::tempdir().unwrap();
        let name = format!("vmax-probe-{}", std::process::id());
        let target = PathBuf::from(r"C:\ProgramData").join(&name);
        let c = format!("mkdir \"{}\"", target.display());
        assert_ne!(run(&spec_in(ws.path(), &c, false, None)).unwrap(), 0);
        assert!(!target.exists());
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
        let sid = NamedSid::derive(&spec.profile).unwrap();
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
            t.contains("vmax-sandbox") && t.trim_end().ends_with("Temp"),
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
        // The workspace is under the profile, so its folders may be traversed, never listed.
        let c = format!("dir /b \"{}\" > list.txt", profile.display());
        assert_ne!(run(&spec_in(ws.path(), &c, false, None)).unwrap(), 0);
        let listed = std::fs::read_to_string(ws.path().join("list.txt")).unwrap_or_default();
        assert!(
            !listed.contains("AppData"),
            "the profile was listed: {listed}"
        );
    }
}
