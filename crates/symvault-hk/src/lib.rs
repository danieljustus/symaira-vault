//! HK2 presence-bound store (design §4.1–§4.2.10e).
//!
//! Platform-independent core. macOS-only Keychain and Mach/XPC adapters live
//! behind `cfg(target_os = "macos")`; Linux keeps its existing behaviour and
//! uses the in-memory fake backend in tests.
#![deny(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

// Issue #1646/#1689: `hk-test-hooks` compiles the crash-injection and
// test-double seams of the migration and rotation engines
// (`RotationEngine::with_fault_hook`, `debug_hold_vault_lock`,
// `MigrationEngine::with_fault`, `MigrationEngine::with_legacy_keychain`,
// `FakeLegacyKeychain`). It is a test feature only; a release build that
// enables it must fail instead of shipping the seams in the CLI or the FFI
// staticlib, and a release build compiles none of them. The release probes in
// `scripts/rust-port/release-hygiene-check.sh` independently assert the
// symbols are absent from the shipped artefact.
#[cfg(all(feature = "hk-test-hooks", not(debug_assertions)))]
compile_error!(
    "feature `hk-test-hooks` compiles test-only crash and test-double seams and must never be enabled in a release build (issues #1646, #1689)"
);

pub mod bootstrap;
#[allow(unsafe_code)]
pub mod cabi;
pub mod creation;
pub mod error;
pub mod gate_mac;
#[allow(unsafe_code)]
pub mod legacy_adapter;
pub mod migration;
pub mod protocol;
pub mod release_gate;
pub mod rotation;
pub mod session;
pub mod state;
pub mod store;
pub mod wiring;
#[allow(unsafe_code)]
pub mod xpc_client;

#[cfg(target_os = "macos")]
pub use macos::MacOsPresencePrompt;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub mod macos;

pub use bootstrap::{BootstrapBackend, bootstrap_after_init_kind_with, bootstrap_after_init_with};
pub use creation::{create_and_bootstrap, delete_gate_material, rollback_fresh_vault_files};
pub use error::{Code, HkError, HkResult, KEYCHAIN_HARDENING_MESSAGE};
#[cfg(debug_assertions)]
pub use gate_mac::dp_authoritative_for_fixture;
pub use gate_mac::{
    HkGateMac, dp_authoritative, dp_authoritative_from_presence, gate_key_for_server_with,
    gate_material_from_dp, install_agent_gate_material, install_gate_material,
    write_dp_gate_counter,
};
#[cfg(any(debug_assertions, test))]
pub use legacy_adapter::MemoryLegacyBackend;
#[cfg(target_os = "macos")]
pub use legacy_adapter::login_keychain_path_from_home;
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub use legacy_adapter::{FileLoginKeychainBackend, login_keychain_path};
pub use legacy_adapter::{LegacyBackend, SecurityLegacyKeychain};
pub use migration::{
    ApprovalValues, CommandDecision, DefaultInventory, DestructiveApproval, GateCutoverSeal,
    Hk2GateSeal, IdentityCanary, LegacyId, LegacyInventory, LegacyItem, LegacyKeychain,
    LegacyReader, MigrationEngine, MigrationInput, MigrationReport, NewVaultCanary, NoApproval,
    NoFault, NoPassphrase, NoSessions, PassphraseSource, REPAIR_OPERATIONS, RecipientsCanary,
    SealedCutover, SessionTerminator, StatePolicy, StepFault, StoreCanary, UnavailableGateSeal,
    ValueGateApproval, agent_targets, command_decision, cutover_state, doctor_failure,
    doctor_failure_with_items, main_targets, set_auth_change_values,
};
// Issue #1689: the in-memory legacy store is a test double, compiled only with
// the non-default `hk-test-hooks` feature in a debug build.
#[cfg(all(debug_assertions, feature = "hk-test-hooks"))]
pub use migration::FakeLegacyKeychain;
pub use protocol::{
    GateMacVerifier, HelperService, NOT_OFFERED, NoPrompt, PROMPT_REASON, PROTOCOL_VERSION,
    PresenceGrant, PresencePrompt, Request, RequestEnvelope, Response, ResponseEnvelope,
    UnavailableGate,
};
#[cfg(target_os = "macos")]
pub use release_gate::assert_production_ready;
pub use release_gate::{
    BundlePathCheck, FixedBundleCheck, SystemBundlePath, assert_ready_with, doctor_findings,
    doctor_findings_with, real_bundle_for,
};
#[cfg(all(debug_assertions, feature = "hk-test-hooks"))]
pub use rotation::debug_hold_vault_lock;
pub use rotation::{
    AgeCrypto, FaultHook, IdentityCrypto, Journal, Phase, RecoveryOutcome, RotationEngine,
    RotationInput, RotationReport, SlotMode, TestCrypto, mark_postcheck_failed, read_journal,
    recover, startup, write_journal,
};
pub use session::{
    Clock, FakeClock, IDLE_LOCK, SESSION_TTL, SessionEndEvent, SessionStatus, SessionTable,
    SystemClock,
};
pub use state::{
    MigrationState, PassphrasePresence, RotationState, STATE_FILE, StateRecord, VaultKind,
    is_fresh_target, read_state, read_state_sealed, write_state, write_state_sealed,
};
pub use store::{
    ACCESS_GROUP,
    // Appended for the I-10 accessibility-class contract test; keep at the end
    // so sibling slices can merge without conflicts.
    Accessibility,
    FakeKeychain,
    Fault,
    ItemClass,
    ItemRef,
    KeychainBackend,
    KeychainContext,
    PresenceStore,
    SERVICE,
    WRAP_KEY_LEN,
    vault_id,
};
#[cfg(debug_assertions)]
pub use wiring::try_state_under_lock;
pub use wiring::{
    PreflightMode, PreflightPolicy, RecoveringStatePolicy, StartupPreflight, preflight,
    product_preflight, product_preflight_with, refusal, state_under_lock,
};
pub use xpc_client::{
    DEFAULT_TIMEOUT, HELPER_MACH_SERVICE, HELPER_PEER_REQUIREMENT, HELPER_PLIST_NAME,
    HelperRegistration, HelperStatus, SYSTEM_SETTINGS_HELPER_PATH, XpcClient, XpcTransport,
    check_peer_pin, helper_status, helper_status_from_lookup, registered, require_registered,
    system_helper_registered,
};
#[cfg(debug_assertions)]
pub use xpc_client::{
    FakeHelperRegistration, FixedHelperRegistration, FixedHelperStatus, RecordingTransport,
};
#[cfg(all(target_os = "macos", not(debug_assertions)))]
pub use xpc_client::{MachTransport, SystemHelperRegistration, system_helper_status};
