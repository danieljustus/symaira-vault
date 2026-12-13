#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

//! Standalone synchronization and import/export contracts for Symaira Vault.
//! The Go implementation remains the production oracle; this crate exposes
//! deterministic, adapter-friendly Rust building blocks for the RUST-008 slice.

pub mod archive;
pub mod autocommit;
pub mod backup_writer;
pub mod cxf_export;
pub mod data_safety;
pub mod device_sessions;
pub mod devices;
pub mod export;
pub mod git;
pub mod gitpolicy;
mod goflate;
mod gotar;
pub mod gotemplate;
mod gozip;
mod gzip_multistream;
pub mod importer;
pub mod intake;
pub mod offline;
pub mod pairing;
pub mod recipients;
pub mod reconcile;
pub mod remote_url;
pub mod safeio;
pub mod template;
pub mod winner;

pub use archive::{
    ArchiveEntry, ArchiveError, RestoreOutcome, ScannedMember, backup, restore, restore_skipping,
    scan,
};
pub use autocommit::auto_commit_entry;
pub use device_sessions::{DeviceSession, DeviceSessionError, DeviceSessionStore};
pub use devices::{Device, DeviceError, DeviceList, DeviceRegistry};
pub use git::{
    Commit, CommitOptions, GitError, GitRepository, GitStatus, HistoryHit, MigrateConfigReport,
    PullResult, PushResult,
};
pub use gitpolicy::{DenyClass, deny_class, is_commit_allowed, is_denied};
pub use offline::{NETWORK_MESSAGE, OFFLINE_ERROR_MARKERS, PushError, is_offline_error};
pub use pairing::{
    GoTime, JoinResponse, PairingError, PairingFile, TokenStore, display_token, generate_token,
    marshal_join_response, marshal_pairing_file, parse_join_response, parse_pairing_file,
    response_filenames, validate_pairing_token,
};
pub use recipients::{RecipientsError, RecipientsFile};
pub use reconcile::{Conflict, ReconcileInput, ReconcileOutput, reconcile};
pub use winner::winner_by_version;
