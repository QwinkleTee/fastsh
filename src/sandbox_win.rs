//! Opt-in Windows OS-level process sandboxing for external binaries.
//!
//! Supports two kernel-enforced modes (zero extra crates, pure `windows-sys`):
//! - `appcontainer`: runs inside a per-root Windows AppContainer with zero network capabilities
//!   (unless `allow_network` is true) and explicit ACL grant only on the sandbox root directory.
//! - `low-il`: runs with a duplicated Low Mandatory Integrity Level token (`S-1-16-4096`) via
//!   `CreateProcessAsUserW` so writes are restricted to low-integrity locations.
//!
//! Both modes fail closed: if the sandbox cannot be configured, the command is never started
//! unsandboxed.

use std::ffi::{c_void, OsStr};
use std::hash::{Hash, Hasher};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{GetLastError, LocalFree, GENERIC_ALL, HANDLE, HLOCAL};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetNamedSecurityInfoW, SetEntriesInAclW, SetNamedSecurityInfoW,
    EXPLICIT_ACCESS_W, GRANT_ACCESS, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID,
    TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, DuplicateTokenEx, FreeSid, SetTokenInformation,
    SecurityImpersonation, TokenIntegrityLevel, TokenPrimary, ACL, DACL_SECURITY_INFORMATION,
    PSID, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, SID_IDENTIFIER_AUTHORITY,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows_sys::Win32::System::SystemServices::{
    SECURITY_MANDATORY_LOW_RID, SE_GROUP_INTEGRITY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::runner_win::OwnedHandle;

/// InternetClient capability SID (`S-1-15-3-1`) granted only when `allow_network` is true.
const INTERNET_CLIENT_CAPABILITY_SID: &str = "S-1-15-3-1";
const S_OK: i32 = 0;
const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;
const SE_GROUP_ENABLED: u32 = 0x0000_0004;

/// Kernel-enforced sandbox mode for spawned external processes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SandboxMode {
    #[default]
    None,
    AppContainer { allow_network: bool },
    LowIl,
}

impl SandboxMode {
    pub fn parse(raw: &str, allow_network: bool) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "off" => Ok(Self::None),
            "appcontainer" | "ac" => Ok(Self::AppContainer { allow_network }),
            "low-il" | "low_il" | "low" => Ok(Self::LowIl),
            other => Err(format!(
                "invalid sandbox mode '{other}' (expected none, appcontainer, or low-il)"
            )),
        }
    }

    pub fn from_env() -> Result<Self, String> {
        let Ok(raw) = std::env::var("FASTSH_SANDBOX") else {
            return Ok(Self::None);
        };
        let allow_net = std::env::var("FASTSH_SANDBOX_ALLOW_NETWORK")
            .ok()
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
        Self::parse(&raw, allow_net)
    }

    #[allow(dead_code)]
    pub fn is_active(self) -> bool {
        self != Self::None
    }

    #[allow(dead_code)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AppContainer {
                allow_network: false,
            } => "appcontainer",
            Self::AppContainer {
                allow_network: true,
            } => "appcontainer+net",
            Self::LowIl => "low-il",
        }
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Deterministic AppContainer profile name scoped to `root`.
pub(crate) fn app_container_name_for_root(root: &Path) -> String {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    root.to_string_lossy().to_ascii_lowercase().hash(&mut hasher);
    format!("fastsh.sandbox.{:016x}", hasher.finish())
}

/// RAII wrapper for a Win32 SID allocated via `CreateAppContainerProfile` / `FreeSid`.
pub(crate) struct OwnedSid {
    ptr: PSID,
    use_free_sid: bool,
}

unsafe impl Send for OwnedSid {}
unsafe impl Sync for OwnedSid {}

impl OwnedSid {
    pub(crate) fn raw(&self) -> PSID {
        self.ptr
    }
}

impl Drop for OwnedSid {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                if self.use_free_sid {
                    FreeSid(self.ptr);
                } else {
                    LocalFree(self.ptr as HLOCAL);
                }
            }
            self.ptr = null_mut();
        }
    }
}

/// Holds the AppContainer SID and optional capability list alive across `CreateProcessW`.
pub(crate) struct PreparedAppContainer {
    _sid: OwnedSid,
    _cap_sid: Option<OwnedSid>,
    _caps: Vec<SID_AND_ATTRIBUTES>,
    pub(crate) capabilities: SECURITY_CAPABILITIES,
}

fn ensure_app_container_sid(name: &str) -> Result<OwnedSid, String> {
    let name_w = to_wide_null(OsStr::new(name));
    let display_w = to_wide_null(OsStr::new("fastsh sandbox"));
    let desc_w = to_wide_null(OsStr::new("Isolated AppContainer profile for fastsh"));
    let mut sid: PSID = null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            name_w.as_ptr(),
            display_w.as_ptr(),
            desc_w.as_ptr(),
            null(),
            0,
            &mut sid,
        )
    };
    if hr == S_OK && !sid.is_null() {
        return Ok(OwnedSid {
            ptr: sid,
            use_free_sid: true,
        });
    }
    if hr == HRESULT_ALREADY_EXISTS {
        let mut derived: PSID = null_mut();
        let hr2 = unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut derived) };
        if hr2 == S_OK && !derived.is_null() {
            return Ok(OwnedSid {
                ptr: derived,
                use_free_sid: true,
            });
        }
        return Err(format!(
            "DeriveAppContainerSidFromAppContainerName failed: HRESULT 0x{:08x}",
            hr2 as u32
        ));
    }
    Err(format!(
        "CreateAppContainerProfile failed: HRESULT 0x{:08x}",
        hr as u32
    ))
}

fn string_sid_to_owned(sid_str: &str) -> Result<OwnedSid, String> {
    let wide = to_wide_null(OsStr::new(sid_str));
    let mut sid: PSID = null_mut();
    let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) };
    if ok == 0 || sid.is_null() {
        return Err(format!(
            "ConvertStringSidToSidW('{sid_str}') failed: OS error {}",
            unsafe { GetLastError() }
        ));
    }
    Ok(OwnedSid {
        ptr: sid,
        use_free_sid: false,
    })
}

/// Grants inherited `GENERIC_ALL` access on `dir` to `sid`.
fn grant_dir_access(dir: &Path, sid: PSID) -> Result<(), String> {
    let path_w = to_wide_null(dir.as_os_str());
    let mut old_dacl: *mut ACL = null_mut();
    let mut sd: *mut c_void = null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old_dacl,
            null_mut(),
            &mut sd,
        )
    };
    if err != 0 {
        return Err(format!(
            "GetNamedSecurityInfoW('{}') failed: OS error {err}",
            dir.display()
        ));
    }
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: GENERIC_ALL,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid as *mut u16,
        },
    };
    let mut new_dacl: *mut ACL = null_mut();
    let acl_err = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
    if acl_err != 0 {
        unsafe { LocalFree(sd as HLOCAL) };
        return Err(format!("SetEntriesInAclW failed: OS error {acl_err}"));
    }
    let set_err = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    unsafe {
        LocalFree(new_dacl as HLOCAL);
        LocalFree(sd as HLOCAL);
    }
    if set_err != 0 {
        return Err(format!(
            "SetNamedSecurityInfoW('{}') failed: OS error {set_err}",
            dir.display()
        ));
    }
    Ok(())
}

/// Prepares an AppContainer profile scoped to `root` (granting access only to `root`).
pub(crate) fn prepare_app_container(
    root: &Path,
    allow_network: bool,
) -> Result<PreparedAppContainer, String> {
    if !root.is_dir() {
        return Err(format!(
            "sandbox root is not an existing directory: {}",
            root.display()
        ));
    }
    let name = app_container_name_for_root(root);
    let sid = ensure_app_container_sid(&name)?;
    grant_dir_access(root, sid.raw())?;

    let (cap_sid, mut caps) = if allow_network {
        let net_sid = string_sid_to_owned(INTERNET_CLIENT_CAPABILITY_SID)?;
        let entry = SID_AND_ATTRIBUTES {
            Sid: net_sid.raw(),
            Attributes: SE_GROUP_ENABLED,
        };
        (Some(net_sid), vec![entry])
    } else {
        (None, Vec::new())
    };
    let capabilities = SECURITY_CAPABILITIES {
        AppContainerSid: sid.raw(),
        Capabilities: if caps.is_empty() {
            null_mut()
        } else {
            caps.as_mut_ptr()
        },
        CapabilityCount: caps.len() as u32,
        Reserved: 0,
    };
    Ok(PreparedAppContainer {
        _sid: sid,
        _cap_sid: cap_sid,
        _caps: caps,
        capabilities,
    })
}

/// Creates a primary token lowered to Low Mandatory Integrity Level (`S-1-16-4096`).
pub(crate) fn create_low_integrity_token() -> Result<OwnedHandle, String> {
    let mut cur_token: HANDLE = null_mut();
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            &mut cur_token,
        )
    };
    if ok == 0 || cur_token.is_null() {
        return Err(format!("OpenProcessToken failed: OS error {}", unsafe {
            GetLastError()
        }));
    }
    let cur = OwnedHandle(cur_token);
    let mut low_token: HANDLE = null_mut();
    let dup_ok = unsafe {
        DuplicateTokenEx(
            cur.raw(),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut low_token,
        )
    };
    if dup_ok == 0 || low_token.is_null() {
        return Err(format!("DuplicateTokenEx failed: OS error {}", unsafe {
            GetLastError()
        }));
    }
    let low = OwnedHandle(low_token);

    let authority = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 16], // SECURITY_MANDATORY_LABEL_AUTHORITY
    };
    let mut low_sid: PSID = null_mut();
    let sid_ok = unsafe {
        AllocateAndInitializeSid(
            &authority,
            1,
            SECURITY_MANDATORY_LOW_RID as u32,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut low_sid,
        )
    };
    if sid_ok == 0 || low_sid.is_null() {
        return Err(format!(
            "AllocateAndInitializeSid(Low IL) failed: OS error {}",
            unsafe { GetLastError() }
        ));
    }
    let tml = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: low_sid,
            Attributes: SE_GROUP_INTEGRITY as u32,
        },
    };
    let set_ok = unsafe {
        SetTokenInformation(
            low.raw(),
            TokenIntegrityLevel,
            (&raw const tml) as *const c_void,
            std::mem::size_of::<TOKEN_MANDATORY_LABEL>() as u32,
        )
    };
    let set_err = if set_ok == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };
    unsafe {
        FreeSid(low_sid);
    }
    if set_ok == 0 {
        return Err(format!(
            "SetTokenInformation(TokenIntegrityLevel) failed: OS error {set_err}"
        ));
    }
    Ok(low)
}

/// Non-mutating readiness check for `fastsh doctor`.
pub fn doctor_status() -> String {
    let probe = app_container_name_for_root(Path::new(r"C:\fastsh-doctor-probe"));
    let wide = to_wide_null(OsStr::new(&probe));
    let mut sid: PSID = null_mut();
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(wide.as_ptr(), &mut sid) };
    if hr == S_OK && !sid.is_null() {
        unsafe {
            FreeSid(sid);
        }
        "available (appcontainer, low-il)".to_string()
    } else {
        format!("low-il available; appcontainer unavailable (0x{:08x})", hr as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_mode_parsing_and_deterministic_names() {
        assert_eq!(SandboxMode::parse("none", false).unwrap(), SandboxMode::None);
        assert_eq!(
            SandboxMode::parse("appcontainer", false).unwrap(),
            SandboxMode::AppContainer {
                allow_network: false
            }
        );
        assert_eq!(
            SandboxMode::parse("appcontainer", true).unwrap(),
            SandboxMode::AppContainer {
                allow_network: true
            }
        );
        assert_eq!(SandboxMode::parse("low-il", false).unwrap(), SandboxMode::LowIl);
        assert!(SandboxMode::parse("invalid", false).is_err());

        let a = app_container_name_for_root(Path::new(r"C:\Work\Project"));
        let b = app_container_name_for_root(Path::new(r"c:\work\project"));
        let c = app_container_name_for_root(Path::new(r"C:\Work\Other"));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("fastsh.sandbox."));
    }

    #[test]
    fn low_integrity_token_creation_succeeds() {
        let tok = create_low_integrity_token().expect("create_low_integrity_token");
        assert!(tok.is_valid());
    }
}
