//! Requester identification for the approval sheet (design §5.3, slice S3).
//!
//! The sheet's second line states who asked. Only one answer earns the verified
//! wording: the caller's parent process carries a **Developer ID** code signature
//! of team `M4744F3TAA` with identifier `com.symaira` (see
//! [`DESKTOP_REQUIREMENT`]). Everything else — an agent's shell, a script, a
//! self-built copy, an Apple Development build of the same team, a release with
//! a different Team ID — is named but explicitly marked unauthenticated.
//!
//! Developer ID only (decision 2026-11-26, HK0 step 9): Apple Development
//! certificates of the team satisfied the earlier `anchor apple generic` + OU
//! requirement, so any team member's local build would have earned the verified
//! wording. The two marker OIDs pin the Developer ID intermediate
//! (`1.2.840.113635.100.6.2.6`) and the Developer ID Application leaf
//! (`1.2.840.113635.100.6.1.13`).
//!
//! The lookup is racy by nature: a process can exec between `getppid()` and the
//! code check, and the pid can be reused. The design accepts that (design §5.3,
//! "PID lookup is racy") and it is why the verified wording names a product and
//! a Team ID rather than a specific invocation, and why the unverified wording
//! says "not authenticated" instead of anything weaker.

use std::path::Path;

pub use symvault_core::gate::{Requester, VERIFIED_TEAM_ID};

/// The Desktop bundle identifier the gate accepts as a verified caller (D5).
pub const DESKTOP_IDENTIFIER: &str = "com.symaira";

/// The full `SecRequirement` string, kept in one place so the property test and
/// the runtime check cannot drift apart. The Developer ID marker OIDs and the
/// team OU clause are unchanged; only the bundle identifier was renamed.
pub const DESKTOP_REQUIREMENT: &str = "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"M4744F3TAA\" and identifier \"com.symaira\"";

/// What the platform could establish about the caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequesterIdentity {
    /// The parent satisfies [`DESKTOP_REQUIREMENT`].
    VerifiedDesktop { team_id: String },
    /// Anything else: shown by process name, marked unauthenticated.
    Unverified { name: String, pid: u32 },
}

impl RequesterIdentity {
    /// The value the prompt composer renders.
    #[must_use]
    pub fn requester(&self) -> Requester {
        match self {
            Self::VerifiedDesktop { team_id } => Requester::desktop(team_id.clone()),
            Self::Unverified { name, pid } => Requester::UnverifiedProcess {
                name: name.clone(),
                pid: *pid,
            },
        }
    }

    /// Whether the identity may use the verified wording. A Team ID that is not
    /// the product's own never does, whatever a backend claimed.
    #[must_use]
    pub fn is_verified(&self) -> bool {
        match self {
            Self::VerifiedDesktop { team_id } => team_id == VERIFIED_TEAM_ID,
            Self::Unverified { .. } => false,
        }
    }
}

/// The lowest layer: what the OS can say about another process. Fakes implement
/// this so no test needs a signed Desktop bundle.
pub trait CodeIdentityBackend: Send + Sync {
    /// The process image path (`proc_pidpath`), used only for the display name.
    fn executable_path(&self, pid: i32) -> Option<String>;
    /// Whether the guest code satisfies `requirement` (`SecCodeCheckValidity`).
    fn satisfies_requirement(&self, pid: i32, requirement: &str) -> bool;
}

/// Applies the requirement and builds the prompt-side identity.
pub struct SystemRequesterVerifier<B: CodeIdentityBackend> {
    backend: B,
}

impl<B: CodeIdentityBackend> SystemRequesterVerifier<B> {
    /// Wraps a backend.
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }

    /// The backend, for tests and for `doctor`.
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }
}

/// The caller identity used by a CLI invocation.
pub trait RequesterVerifier: Send + Sync {
    /// Identifies `pid`; never fails, an unknown caller is unverified.
    fn identify(&self, pid: i32) -> RequesterIdentity;
}

impl<B: CodeIdentityBackend> RequesterVerifier for SystemRequesterVerifier<B> {
    fn identify(&self, pid: i32) -> RequesterIdentity {
        if self.backend.satisfies_requirement(pid, DESKTOP_REQUIREMENT) {
            return RequesterIdentity::VerifiedDesktop {
                team_id: VERIFIED_TEAM_ID.to_owned(),
            };
        }
        let name = self
            .backend
            .executable_path(pid)
            .as_deref()
            .map(process_name)
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        RequesterIdentity::Unverified {
            name,
            pid: u32::try_from(pid).unwrap_or(0),
        }
    }
}

/// The last path component, which is what a person recognises.
fn process_name(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_owned())
}

/// Identifies the parent of this process — the caller the sheet is about.
#[must_use]
pub fn parent_requester() -> RequesterIdentity {
    native_requester_verifier().identify(parent_pid())
}

/// This process's parent id.
#[must_use]
pub fn parent_pid() -> i32 {
    #[cfg(unix)]
    {
        i32::try_from(std::os::unix::process::parent_id()).unwrap_or(-1)
    }
    #[cfg(not(unix))]
    {
        -1
    }
}

/// The production verifier for this host. Only macOS can verify a code
/// signature; elsewhere every caller is unverified by name.
#[must_use]
pub fn native_requester_verifier() -> std::sync::Arc<dyn RequesterVerifier> {
    #[cfg(target_os = "macos")]
    {
        std::sync::Arc::new(SystemRequesterVerifier::new(MacOsCodeIdentity))
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::sync::Arc::new(SystemRequesterVerifier::new(UnavailableCodeIdentity))
    }
}

/// A backend with no code-signing support: names the process, verifies nothing.
#[derive(Debug, Default)]
pub struct UnavailableCodeIdentity;

impl CodeIdentityBackend for UnavailableCodeIdentity {
    fn executable_path(&self, _: i32) -> Option<String> {
        None
    }
    fn satisfies_requirement(&self, _: i32, _: &str) -> bool {
        false
    }
}

/// The real backend: `proc_pidpath` for the name plus `SecCode` for the check.
#[cfg(target_os = "macos")]
#[derive(Debug, Default)]
pub struct MacOsCodeIdentity;

#[cfg(target_os = "macos")]
impl CodeIdentityBackend for MacOsCodeIdentity {
    fn executable_path(&self, pid: i32) -> Option<String> {
        proc_pidpath(pid)
    }

    fn satisfies_requirement(&self, pid: i32, requirement: &str) -> bool {
        sec_code::guest_satisfies(pid, requirement)
    }
}

/// `proc_pidpath` from libproc: the only documented way to ask the kernel for
/// another process's image path.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn proc_pidpath(pid: i32) -> Option<String> {
    /// `PROC_PIDPATHINFO_MAXSIZE` (sys/proc_info.h).
    const PIDPATHINFO_MAXSIZE: u32 = 4096;

    #[link(name = "proc")]
    unsafe extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut u8, buffersize: u32) -> i32;
    }

    let mut buffer = vec![0u8; PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: the buffer is owned for the call and its length is passed exactly.
    let written = unsafe { proc_pidpath(pid, buffer.as_mut_ptr(), PIDPATHINFO_MAXSIZE) };
    if written <= 0 {
        return None;
    }
    let written = usize::try_from(written).ok()?;
    if written > buffer.len() {
        return None;
    }
    buffer.truncate(written);
    Some(String::from_utf8_lossy(&buffer).into_owned())
}

/// The code-signing half of the check, through the Security framework.
#[cfg(target_os = "macos")]
mod sec_code {
    use std::str::FromStr;

    use security_framework::os::macos::code_signing::{
        Flags, GuestAttributes, SecCode, SecRequirement,
    };

    /// Whether the guest code of `pid` satisfies `requirement`.
    ///
    /// A pid that no longer exists, an unsigned process or an unparsable
    /// requirement all answer `false` — the caller is then unverified, never
    /// "verified with unknown identity".
    pub(super) fn guest_satisfies(pid: i32, requirement: &str) -> bool {
        if pid <= 0 {
            return false;
        }
        let Ok(requirement) = SecRequirement::from_str(requirement) else {
            return false;
        };
        let mut attributes = GuestAttributes::new();
        attributes.set_pid(pid);
        let Ok(code) = SecCode::copy_guest_with_attribues(None, &attributes, Flags::NONE) else {
            return false;
        };
        code.check_validity(Flags::NONE, &requirement).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CodeIdentityBackend, DESKTOP_IDENTIFIER, DESKTOP_REQUIREMENT, RequesterIdentity,
        RequesterVerifier, SystemRequesterVerifier, VERIFIED_TEAM_ID, parent_pid,
    };
    use std::sync::Mutex;

    #[derive(Default)]
    struct Fake {
        path: Option<String>,
        satisfied: bool,
        seen: Mutex<Vec<(i32, String)>>,
    }

    impl CodeIdentityBackend for Fake {
        fn executable_path(&self, _: i32) -> Option<String> {
            self.path.clone()
        }
        fn satisfies_requirement(&self, pid: i32, requirement: &str) -> bool {
            self.seen
                .lock()
                .unwrap()
                .push((pid, requirement.to_owned()));
            self.satisfied
        }
    }

    #[test]
    fn only_a_signed_desktop_parent_is_verified() {
        let verifier = SystemRequesterVerifier::new(Fake {
            path: Some("/Applications/Symaira Desktop.app/Contents/MacOS/Symaira Desktop".into()),
            satisfied: true,
            ..Fake::default()
        });
        let identity = verifier.identify(4242);
        assert!(identity.is_verified());
        assert_eq!(
            identity.requester().line(),
            format!("Caller: Symaira (verified, Team ID {VERIFIED_TEAM_ID})")
        );
        let seen = verifier.backend.seen.lock().unwrap().clone();
        assert_eq!(seen, vec![(4242, DESKTOP_REQUIREMENT.to_owned())]);
        assert!(DESKTOP_REQUIREMENT.contains(DESKTOP_IDENTIFIER));
    }

    #[test]
    fn any_other_caller_is_named_and_not_authenticated() {
        let verifier = SystemRequesterVerifier::new(Fake {
            path: Some("/bin/zsh".into()),
            satisfied: false,
            ..Fake::default()
        });
        let identity = verifier.identify(7);
        assert_eq!(
            identity,
            RequesterIdentity::Unverified {
                name: "zsh".to_owned(),
                pid: 7
            }
        );
        assert!(!identity.is_verified());
        let line = identity.requester().line();
        assert!(line.contains("unverified process \"zsh\" (pid 7)"));
        assert!(line.contains("not authenticated"));
        assert!(!line.contains("verified, Team ID"));
    }

    #[test]
    fn a_caller_without_a_readable_path_is_still_reported() {
        let verifier = SystemRequesterVerifier::new(Fake::default());
        let identity = verifier.identify(-1);
        assert_eq!(
            identity,
            RequesterIdentity::Unverified {
                name: "unknown".to_owned(),
                pid: 0
            }
        );
    }

    #[test]
    fn a_foreign_team_id_in_a_claim_is_never_rendered_as_verified() {
        // The constructor is public, so the renderer must not trust the claim.
        let claim = RequesterIdentity::VerifiedDesktop {
            team_id: "OTHERTEAM1".to_owned(),
        };
        assert!(!claim.is_verified());
        assert!(
            claim
                .requester()
                .line()
                .contains("unverified process \"Symaira Desktop\"")
        );
    }

    #[test]
    fn the_parent_pid_is_read_from_the_platform() {
        // In a test process the parent is the test harness: a real pid, and an
        // identity that is either verified Desktop or unverified — never panics,
        // and never reaches the OS with a bogus requirement.
        let pid = parent_pid();
        assert!(pid > 0, "a test process has a parent");
        let identity = super::parent_requester();
        let line = identity.requester().line();
        assert!(line.starts_with("Caller: "), "{line}");
    }
}
