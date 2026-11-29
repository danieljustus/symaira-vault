//! Decision D: CLI-side XPC protocol v1 client (design §4.2.3).
//!
//! The transport is a trait: tests use an in-process recording transport, and
//! a release macOS build uses the Mach service with a reply message and a
//! bounded wait. No operation carries a passphrase, wrap key or presence slot.

use std::ffi::c_int;
use std::path::Path;
#[cfg(debug_assertions)]
use std::sync::Mutex;
#[cfg(all(target_os = "macos", not(debug_assertions)))]
use std::sync::mpsc;
use std::time::Duration;

// N-I1: `SMAppService` is resolved at run time. Without this framework in the
// binary's load commands the class is absent and `objc2::class!` would panic
// (abort under the release profile). The lookup below is non-panicking too.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
#[link(name = "ServiceManagement", kind = "framework")]
unsafe extern "C" {}

use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::{Code, HkError, HkResult},
    protocol::{PROTOCOL_VERSION, Request, RequestEnvelope, Response, ResponseEnvelope},
};

/// Helper launchd plist from `packaging/macos/` (ADR 0057).
pub const HELPER_PLIST_NAME: &str = "com.symaira.symvault.helper.plist";
/// The one Mach service name, matching the helper's launchd plist.
pub const HELPER_MACH_SERVICE: &str = "com.symaira.symvault.helper.xpc";
/// The helper's code-signing requirement, pinned to ADR 0057's identifier and
/// Developer ID markers (§4.2.4).
pub const HELPER_PEER_REQUIREMENT: &str = concat!(
    "anchor apple generic and ",
    "certificate 1[field.1.2.840.113635.100.6.2.6] exists and ",
    "certificate leaf[field.1.2.840.113635.100.6.1.13] exists and ",
    "certificate leaf[subject.OU] = \"M4744F3TAA\" and ",
    "identifier \"com.symaira.symvault.helper\""
);
/// Default wait for a helper reply.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The XPC transport seam. `call` sends only the versioned request JSON and
/// returns the reply JSON from the reply message, never a secret in argv.
pub trait XpcTransport: Send + Sync {
    /// The reply is zeroized on drop; it carries protocol JSON, never a
    /// passphrase, but the transport still avoids a second plain heap copy.
    fn call(
        &self,
        service: &str,
        request_json: &str,
        timeout: Duration,
    ) -> HkResult<Zeroizing<String>>;
}

/// Default-wait client over any transport.
pub struct XpcClient<T: XpcTransport> {
    transport: T,
    timeout: Duration,
}

impl<T: XpcTransport> XpcClient<T> {
    #[must_use]
    pub const fn new(transport: T) -> Self {
        Self {
            transport,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    #[must_use]
    pub const fn with_timeout(transport: T, timeout: Duration) -> Self {
        Self { transport, timeout }
    }

    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    fn call(&self, request: Request) -> HkResult<Response> {
        let envelope = RequestEnvelope {
            version: PROTOCOL_VERSION,
            request,
        };
        let encoded =
            Zeroizing::new(serde_json::to_string(&envelope).map_err(|_| HkError::new(Code::Io))?);
        let reply = self
            .transport
            .call(HELPER_MACH_SERVICE, &encoded, self.timeout)?;
        let envelope: ResponseEnvelope =
            serde_json::from_str(&reply).map_err(|_| HkError::new(Code::UnknownOperation))?;
        if envelope.version != PROTOCOL_VERSION {
            return Err(HkError::new(Code::UnknownOperation));
        }
        match envelope.response {
            Response::Error { code, .. } => {
                let reason =
                    Code::from_reason(&code).ok_or_else(|| HkError::new(Code::UnknownOperation))?;
                Err(HkError::new(reason))
            }
            response => Ok(response),
        }
    }

    fn vault_text(vault: &Path) -> HkResult<String> {
        vault
            .to_str()
            .map(str::to_owned)
            .ok_or_else(|| HkError::new(Code::UnknownOperation))
    }

    pub fn status(&self, vault: &Path) -> HkResult<Response> {
        self.call(Request::Status {
            vault: Self::vault_text(vault)?,
        })
    }

    pub fn begin_unlock(&self, vault: &Path) -> HkResult<Response> {
        self.call(Request::BeginUnlock {
            vault: Self::vault_text(vault)?,
        })
    }

    /// Only the hex of a canonical age key crosses XPC, in the reply message.
    pub fn store_identity(&self, vault: &Path, identity: &[u8]) -> HkResult<Response> {
        self.call(Request::StoreIdentity {
            vault: Self::vault_text(vault)?,
            identity: hex(identity),
        })
    }

    pub fn identity(&self, vault: &Path) -> HkResult<Zeroizing<Vec<u8>>> {
        match self.call(Request::Identity {
            vault: Self::vault_text(vault)?,
        }) {
            Ok(Response::Identity { mut identity }) => {
                let bytes = unhex(&identity);
                identity.zeroize();
                bytes
            }
            Ok(other) => Err(HkError::new(
                Code::from_reason(other.error_code().unwrap_or("unknown_operation"))
                    .unwrap_or(Code::UnknownOperation),
            )),
            Err(error) => Err(error),
        }
    }

    pub fn gate_check(&self, vault: &Path, state: &str, mac: &str) -> HkResult<Response> {
        self.call(Request::GateCheck {
            vault: Self::vault_text(vault)?,
            state: state.to_owned(),
            mac: mac.to_owned(),
        })
    }

    pub fn gate_seal(&self, vault: &Path, state: &str) -> HkResult<Response> {
        self.call(Request::GateSeal {
            vault: Self::vault_text(vault)?,
            state: state.to_owned(),
        })
    }

    pub fn lock(&self, vault: &Path) -> HkResult<Response> {
        self.call(Request::Lock {
            vault: Self::vault_text(vault)?,
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn unhex(text: &str) -> HkResult<Zeroizing<Vec<u8>>> {
    if text.len() > 16_384 || !text.len().is_multiple_of(2) {
        return Err(HkError::new(Code::InvalidIdentity));
    }
    let mut result = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let high = (pair[0] as char)
            .to_digit(16)
            .ok_or_else(|| HkError::new(Code::InvalidIdentity))?;
        let low = (pair[1] as char)
            .to_digit(16)
            .ok_or_else(|| HkError::new(Code::InvalidIdentity))?;
        result.push(
            u8::try_from((high << 4) | low).map_err(|_| HkError::new(Code::InvalidIdentity))?,
        );
    }
    Ok(Zeroizing::new(result))
}

/// Debug-only in-process transport. The type exists only when debug assertions
/// are on, so no release binary contains it.
#[cfg(debug_assertions)]
#[derive(Clone)]
pub struct RecordingTransport {
    replies: std::sync::Arc<Mutex<Vec<String>>>,
    calls: std::sync::Arc<Mutex<Vec<(String, String, Duration)>>>,
}

#[cfg(debug_assertions)]
impl RecordingTransport {
    #[must_use]
    pub fn new(replies: Vec<String>) -> Self {
        Self {
            replies: std::sync::Arc::new(Mutex::new(replies)),
            calls: std::sync::Arc::new(Mutex::new(Vec::new())),
        }
    }

    #[must_use]
    pub fn calls(&self) -> Vec<(String, String, Duration)> {
        self.calls
            .lock()
            .expect("recording transport calls")
            .clone()
    }

    #[must_use]
    pub fn requests(&self) -> Vec<String> {
        self.calls()
            .into_iter()
            .map(|(_, request, _)| request)
            .collect()
    }
}

#[cfg(debug_assertions)]
impl XpcTransport for RecordingTransport {
    fn call(
        &self,
        service: &str,
        request_json: &str,
        timeout: Duration,
    ) -> HkResult<Zeroizing<String>> {
        // Validate the request with the production decoder before answering.
        crate::protocol::decode_request(request_json)?;
        self.calls.lock().expect("recording transport calls").push((
            service.to_owned(),
            request_json.to_owned(),
            timeout,
        ));
        let mut replies = self.replies.lock().expect("recording transport replies");
        if replies.is_empty() {
            return Err(HkError::new(Code::Io));
        }
        Ok(Zeroizing::new(replies.remove(0)))
    }
}

/// Helper registration status from `SMAppService.Status` (probe-verified raw
/// values: 0 notRegistered, 1 enabled, 2 requiresApproval, 3 notFound).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HelperStatus {
    NotRegistered,
    Enabled,
    RequiresApproval,
    NotFound,
}

impl HelperStatus {
    #[must_use]
    pub const fn is_registered(self) -> bool {
        matches!(self, Self::Enabled)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRegistered => "not_registered",
            Self::Enabled => "enabled",
            Self::RequiresApproval => "requires_approval",
            Self::NotFound => "not_found",
        }
    }

    /// Probe-verified `SMAppService.Status.rawValue`.
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::NotRegistered => 0,
            Self::Enabled => 1,
            Self::RequiresApproval => 2,
            Self::NotFound => 3,
        }
    }
}

/// Where a person approves a helper that is waiting for consent.
pub const SYSTEM_SETTINGS_HELPER_PATH: &str =
    "System Settings > General > Login Items & Extensions";

/// N-I1: a missing Objective-C class is an error, never a panic. The lookup is
/// a closure so the same function runs in tests (no frameworks, no launchd) and
/// in the release binary (real class table).
pub fn helper_status_from_lookup(
    lookup: impl FnOnce() -> Option<HelperStatus>,
) -> HkResult<HelperStatus> {
    lookup().ok_or_else(|| HkError::new(Code::KeychainHardeningUnavailable))
}

/// N-I5: the SDK returns `int` (0 = success) from the peer-requirement setter.
/// A non-zero result must stop the connection before it is resumed. The same
/// function is exercised in debug tests and in the release XPC path.
pub fn check_peer_pin(result: c_int) -> HkResult<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(HkError::new(Code::KeychainHardeningUnavailable))
    }
}

/// Helper registration status through a seam: the CLI asks SMAppService, tests
/// supply a fixed answer. No test registers a real launchd job. Mutating verbs
/// are explicit: the default refuses, so a read-only fake cannot silently
/// register anything.
pub trait HelperRegistration: Send + Sync {
    fn status(&self) -> HelperStatus;

    /// Typed status. Implementors that resolve classes at run time override
    /// this so a missing class fails closed instead of panicking.
    fn try_status(&self) -> HkResult<HelperStatus> {
        Ok(self.status())
    }

    fn is_registered(&self) -> bool {
        self.status().is_registered()
    }

    /// Explicit registration through `SMAppService.registerAndReturnError:`.
    /// The default refuses; only the release macOS adapter performs a real
    /// registration, and only when the CLI command says so.
    fn register(&self) -> HkResult<HelperStatus> {
        Err(HkError::new(Code::KeychainHardeningUnavailable))
    }

    /// Explicit removal through `SMAppService.unregisterAndReturnError:`.
    fn unregister(&self) -> HkResult<HelperStatus> {
        Err(HkError::new(Code::KeychainHardeningUnavailable))
    }
}

#[cfg(debug_assertions)]
pub struct FixedHelperRegistration(pub bool);

#[cfg(debug_assertions)]
impl FixedHelperRegistration {
    pub const NOT_REGISTERED: Self = Self(false);
    pub const ENABLED: Self = Self(true);
}

#[cfg(debug_assertions)]
impl HelperRegistration for FixedHelperRegistration {
    fn status(&self) -> HelperStatus {
        if self.0 {
            HelperStatus::Enabled
        } else {
            HelperStatus::NotRegistered
        }
    }
}

/// A test seam that can express the distinct `requiresApproval` state (I-7).
#[cfg(debug_assertions)]
pub struct FixedHelperStatus(pub HelperStatus);

#[cfg(debug_assertions)]
impl HelperRegistration for FixedHelperStatus {
    fn status(&self) -> HelperStatus {
        self.0
    }
}

/// A mutable fake for the explicit register/unregister verbs. It records every
/// call and never reaches launchd, SMAppService or the real keychain.
#[cfg(debug_assertions)]
#[derive(Debug)]
pub struct FakeHelperRegistration {
    state: Mutex<HelperStatus>,
    registered_status: HelperStatus,
    unregistered_status: HelperStatus,
    calls: Mutex<Vec<&'static str>>,
}

#[cfg(debug_assertions)]
impl FakeHelperRegistration {
    #[must_use]
    pub fn new(initial: HelperStatus) -> Self {
        Self {
            state: Mutex::new(initial),
            registered_status: HelperStatus::Enabled,
            unregistered_status: HelperStatus::NotRegistered,
            calls: Mutex::new(Vec::new()),
        }
    }

    #[must_use]
    pub fn with_results(
        initial: HelperStatus,
        registered: HelperStatus,
        unregistered: HelperStatus,
    ) -> Self {
        Self {
            state: Mutex::new(initial),
            registered_status: registered,
            unregistered_status: unregistered,
            calls: Mutex::new(Vec::new()),
        }
    }

    #[must_use]
    pub fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().expect("helper fake calls").clone()
    }
}

#[cfg(debug_assertions)]
impl HelperRegistration for FakeHelperRegistration {
    fn status(&self) -> HelperStatus {
        *self.state.lock().expect("helper fake state")
    }

    fn register(&self) -> HkResult<HelperStatus> {
        self.calls
            .lock()
            .expect("helper fake calls")
            .push("register");
        let status = self.registered_status;
        *self.state.lock().expect("helper fake state") = status;
        Ok(status)
    }

    fn unregister(&self) -> HkResult<HelperStatus> {
        self.calls
            .lock()
            .expect("helper fake calls")
            .push("unregister");
        let status = self.unregistered_status;
        *self.state.lock().expect("helper fake state") = status;
        Ok(status)
    }
}

pub fn registered(probe: &dyn HelperRegistration) -> bool {
    probe.is_registered()
}

/// The distinct status, so a helper awaiting approval is never reported as
/// registered (I-7).
pub fn helper_status(probe: &dyn HelperRegistration) -> HelperStatus {
    probe.status()
}

/// Bootstrap and repair call this, so a missing helper class or an
/// unresolvable launchd service is a typed `KeychainHardeningUnavailable`,
/// never a panic and never a silent "registered" answer.
pub fn require_registered(probe: &dyn HelperRegistration) -> HkResult<bool> {
    Ok(probe.try_status()?.is_registered())
}

/// Release macOS helper status: `SMAppService.agent(plistName:)` (the helper
/// is a LaunchAgent, not the main app's login item). Raw values are probe
/// verified against MacOSX27.2.sdk (I-7).
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub struct SystemHelperRegistration;

#[cfg(all(target_os = "macos", not(debug_assertions)))]
fn system_agent_service() -> HkResult<objc2::rc::Retained<objc2::runtime::AnyObject>> {
    use objc2::msg_send;
    use objc2::rc::Retained;
    use objc2::runtime::{AnyClass, AnyObject};

    // A helper plist lives in the calling process's main bundle. A bare CLI or
    // a process reached through a cask symlink has no usable main bundle; fail
    // closed before touching SMAppService instead of reporting notFound (3).
    if !matches!(
        symvault_platform::bundle_path::current_wrapper_bundle(),
        Ok(Some(_))
    ) {
        return Err(HkError::new(Code::KeychainHardeningUnavailable));
    }
    let service = (|| {
        let service_class = AnyClass::get(c"SMAppService")?;
        let string_class = AnyClass::get(c"NSString")?;
        let name = std::ffi::CString::new(HELPER_PLIST_NAME).ok()?;
        let plist: Retained<AnyObject> =
            unsafe { msg_send![string_class, stringWithUTF8String: name.as_ptr()] };
        let service: Option<Retained<AnyObject>> =
            unsafe { msg_send![service_class, agentServiceWithPlistName: &*plist] };
        service
    })();
    service.ok_or_else(|| HkError::new(Code::KeychainHardeningUnavailable))
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
impl HelperRegistration for SystemHelperRegistration {
    fn status(&self) -> HelperStatus {
        // No class table, no launchd: fail closed with a value the diagnostics
        // can report. Typed callers use `try_status` and see the real cause.
        self.try_status().unwrap_or(HelperStatus::NotFound)
    }

    fn try_status(&self) -> HkResult<HelperStatus> {
        use objc2::msg_send;

        let service = system_agent_service()?;
        let raw: isize = unsafe { msg_send![&*service, status] };
        Ok(match raw {
            0 => HelperStatus::NotRegistered,
            1 => HelperStatus::Enabled,
            2 => HelperStatus::RequiresApproval,
            _ => HelperStatus::NotFound,
        })
    }

    fn register(&self) -> HkResult<HelperStatus> {
        use objc2::msg_send;
        use objc2::runtime::{AnyObject, Bool};

        let service = system_agent_service()?;
        let mut error: *mut AnyObject = std::ptr::null_mut();
        let error_out: *mut *mut AnyObject = &mut error;
        // SAFETY: the service is a retained Objective-C object and the error
        // out-parameter is valid for the duration of the synchronous call.
        // The returned status is read only after the call succeeds.
        let ok: Bool = unsafe { msg_send![&*service, registerAndReturnError: error_out] };
        if !ok.as_bool() {
            return Err(HkError::new(Code::KeychainHardeningUnavailable));
        }
        self.try_status()
    }

    fn unregister(&self) -> HkResult<HelperStatus> {
        use objc2::msg_send;
        use objc2::runtime::{AnyObject, Bool};

        let service = system_agent_service()?;
        let mut error: *mut AnyObject = std::ptr::null_mut();
        let error_out: *mut *mut AnyObject = &mut error;
        // SAFETY: same synchronous out-parameter contract as `register`.
        let ok: Bool = unsafe { msg_send![&*service, unregisterAndReturnError: error_out] };
        if !ok.as_bool() {
            return Err(HkError::new(Code::KeychainHardeningUnavailable));
        }
        self.try_status()
    }
}

/// Release macOS: only `enabled` means the helper is registered; a helper that
/// awaits approval is reported distinctly (I-7).
#[cfg(all(target_os = "macos", not(debug_assertions)))]
#[must_use]
pub fn system_helper_registered() -> bool {
    registered(&SystemHelperRegistration)
}

/// The distinct status for diagnostics/doctor output.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
#[must_use]
pub fn system_helper_status() -> HelperStatus {
    helper_status(&SystemHelperRegistration)
}

/// Debug and non-macOS builds never query launchd.
#[cfg(not(all(target_os = "macos", not(debug_assertions))))]
#[must_use]
pub fn system_helper_registered() -> bool {
    false
}

/// Release macOS transport. Request JSON goes under the helper's `request`
/// key; the reply is read from the reply message's `reply` key. The blocking
/// XPC call runs on a worker so the caller keeps a bounded wait.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub struct MachTransport;

#[cfg(all(target_os = "macos", not(debug_assertions)))]
impl XpcTransport for MachTransport {
    fn call(
        &self,
        service: &str,
        request_json: &str,
        timeout: Duration,
    ) -> HkResult<Zeroizing<String>> {
        use std::ffi::{CString, c_char, c_void};

        // XPC symbols are part of libSystem on macOS; no separate -lxpc exists.
        unsafe extern "C" {
            fn xpc_connection_create_mach_service(
                name: *const c_char,
                target_queue: *mut c_void,
                flags: u64,
            ) -> *mut c_void;
            fn xpc_connection_send_message_with_reply_sync(
                connection: *mut c_void,
                message: *mut c_void,
            ) -> *mut c_void;
            fn xpc_connection_set_event_handler(connection: *mut c_void, handler: *const c_void);
            fn xpc_connection_set_peer_code_signing_requirement(
                connection: *mut c_void,
                requirement: *const c_char,
            ) -> c_int;
            fn xpc_connection_resume(connection: *mut c_void);
            fn xpc_dictionary_create(
                keys: *const *const c_void,
                values: *const *const c_void,
                count: usize,
            ) -> *mut c_void;
            fn xpc_dictionary_set_string(
                dictionary: *mut c_void,
                key: *const c_char,
                value: *const c_char,
            );
            fn xpc_dictionary_get_string(
                dictionary: *const c_void,
                key: *const c_char,
            ) -> *const c_char;
            fn xpc_release(object: *mut c_void);
        }

        let (sender, receiver) = mpsc::channel::<HkResult<Zeroizing<String>>>();
        let service_text = service.to_owned();
        let request_copy = Zeroizing::new(request_json.to_owned());
        std::thread::spawn(move || {
            use block2::RcBlock;
            // SAFETY: the C strings are created and kept alive inside this
            // worker until the synchronous reply returns.
            let result = unsafe {
                let service_name = CString::new(service_text).expect("valid service");
                let request_text = CString::new(request_copy.as_str()).expect("valid request");
                let requirement =
                    CString::new(HELPER_PEER_REQUIREMENT).expect("literal requirement");
                let key = CString::new("request").expect("literal key");
                let reply_key = CString::new("reply").expect("literal key");
                let connection = xpc_connection_create_mach_service(
                    service_name.as_ptr(),
                    std::ptr::null_mut(),
                    0,
                );
                if connection.is_null() {
                    Err(HkError::new(Code::KeychainHardeningUnavailable))
                } else {
                    // I-8/N-I5: a mach-service connection starts suspended.
                    // Install the event handler and the helper's peer
                    // requirement before resuming; a non-zero pin result
                    // fails closed with no message sent.
                    let pin = xpc_connection_set_peer_code_signing_requirement(
                        connection,
                        requirement.as_ptr(),
                    );
                    if let Err(error) = check_peer_pin(pin) {
                        xpc_release(connection);
                        Err(error)
                    } else {
                        let handler = RcBlock::new(|_event: *mut c_void| {});
                        let handler_ptr = (&*handler as *const block2::Block<dyn Fn(*mut c_void)>)
                            .cast::<c_void>();
                        xpc_connection_set_event_handler(connection, handler_ptr);
                        xpc_connection_resume(connection);
                        let message = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
                        xpc_dictionary_set_string(message, key.as_ptr(), request_text.as_ptr());
                        let answer =
                            xpc_connection_send_message_with_reply_sync(connection, message);
                        let reply = if answer.is_null() {
                            Err(HkError::new(Code::Io))
                        } else {
                            let text = xpc_dictionary_get_string(answer, reply_key.as_ptr());
                            if text.is_null() {
                                Err(HkError::new(Code::Io))
                            } else {
                                std::ffi::CStr::from_ptr(text)
                                    .to_str()
                                    .map(|value| Zeroizing::new(value.to_owned()))
                                    .map_err(|_| HkError::new(Code::UnknownOperation))
                            }
                        };
                        if !answer.is_null() {
                            xpc_release(answer);
                        }
                        xpc_release(message);
                        xpc_release(connection);
                        reply
                    }
                }
            };
            let _ = sender.send(result);
        });
        receiver
            .recv_timeout(timeout)
            .map_err(|_| HkError::new(Code::Io))?
    }
}
