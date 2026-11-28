//! Decision D: CLI-side XPC protocol v1 client (design §4.2.3).
//!
//! The transport is a trait: tests use an in-process recording transport, and
//! a release macOS build uses the Mach service with a reply message and a
//! bounded wait. No operation carries a passphrase, wrap key or presence slot.

use std::path::Path;
#[cfg(debug_assertions)]
use std::sync::Mutex;
#[cfg(all(target_os = "macos", not(debug_assertions)))]
use std::sync::mpsc;
use std::time::Duration;

use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::{Code, HkError, HkResult},
    protocol::{PROTOCOL_VERSION, Request, RequestEnvelope, Response, ResponseEnvelope},
};

/// The one Mach service name, matching the helper's launchd plist.
pub const HELPER_MACH_SERVICE: &str = "com.symaira.symvault.helper.xpc";
/// Default wait for a helper reply.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The XPC transport seam. `call` sends only the versioned request JSON and
/// returns the reply JSON from the reply message, never a secret in argv.
pub trait XpcTransport: Send + Sync {
    fn call(&self, service: &str, request_json: &str, timeout: Duration) -> HkResult<String>;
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
        let encoded = serde_json::to_string(&envelope).map_err(|_| HkError::new(Code::Io))?;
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
    fn call(&self, service: &str, request_json: &str, timeout: Duration) -> HkResult<String> {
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
        Ok(replies.remove(0))
    }
}

/// Helper registration status through a seam: the CLI asks SMAppService, tests
/// supply a fixed answer. No test registers a real launchd job.
pub trait HelperRegistration: Send + Sync {
    fn is_registered(&self) -> bool;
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
    fn is_registered(&self) -> bool {
        self.0
    }
}

pub fn registered(probe: &dyn HelperRegistration) -> bool {
    probe.is_registered()
}

/// Release macOS helper status from `SMAppService.mainAppService.status`.
/// Status 2 is `enabled`; other values are unregistered or need approval.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub struct SystemHelperRegistration;

#[cfg(all(target_os = "macos", not(debug_assertions)))]
impl HelperRegistration for SystemHelperRegistration {
    fn is_registered(&self) -> bool {
        use objc2::{class, msg_send, rc::Retained, runtime::AnyObject};
        let service: Retained<AnyObject> =
            unsafe { msg_send![class!(SMAppService), mainAppService] };
        let status: i64 = unsafe { msg_send![&*service, status] };
        status == 2
    }
}

/// Release macOS: status 2 (enabled) means the helper is registered.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
#[must_use]
pub fn system_helper_registered() -> bool {
    registered(&SystemHelperRegistration)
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
    fn call(&self, service: &str, request_json: &str, timeout: Duration) -> HkResult<String> {
        use std::ffi::{CString, c_char, c_void};

        #[link(name = "xpc", kind = "dylib")]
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

        let (sender, receiver) = mpsc::channel();
        let service_text = service.to_owned();
        let request_copy = request_json.to_owned();
        std::thread::spawn(move || {
            // SAFETY: the C strings are created and kept alive inside this
            // worker until the synchronous reply returns.
            let result = unsafe {
                let service_name = CString::new(service_text).expect("valid service");
                let request_text = CString::new(request_copy).expect("valid request");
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
                    let message = xpc_dictionary_create(std::ptr::null(), std::ptr::null(), 0);
                    xpc_dictionary_set_string(message, key.as_ptr(), request_text.as_ptr());
                    let answer = xpc_connection_send_message_with_reply_sync(connection, message);
                    let reply = if answer.is_null() {
                        Err(HkError::new(Code::Io))
                    } else {
                        let text = xpc_dictionary_get_string(answer, reply_key.as_ptr());
                        if text.is_null() {
                            Err(HkError::new(Code::Io))
                        } else {
                            std::ffi::CStr::from_ptr(text)
                                .to_str()
                                .map(str::to_owned)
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
            };
            let _ = sender.send(result);
        });
        receiver
            .recv_timeout(timeout)
            .map_err(|_| HkError::new(Code::Io))?
    }
}
