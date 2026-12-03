//! HK3 contract: state record, target sets, terminal policy (design §4.4–§4.6).
//!
//! Every Keychain side effect uses the fake backend; no test here reaches a
//! login keychain or `~/.symvault`.

use std::time::Duration;

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

use symvault_core::session::Keyring;
use symvault_hk::{
    Code, CommandDecision, DefaultInventory, DestructiveApproval, FakeLegacyKeychain,
    GateCutoverSeal, IdentityCanary, IdentityCrypto, KeychainBackend, LegacyId, LegacyInventory,
    LegacyItem, LegacyKeychain, MigrationEngine, MigrationInput, MigrationState,
    PassphrasePresence, PassphraseSource, PresencePrompt, REPAIR_OPERATIONS, RotationState,
    SessionTerminator, StatePolicy, StateRecord, StepFault, TestCrypto, VaultKind, agent_targets,
    command_decision, doctor_failure, doctor_failure_with_items, main_targets, read_state,
    store::{FakeKeychain, Fault, ItemClass, ItemRef, KeychainContext},
    write_state,
};
use zeroize::Zeroizing;

const IDENTITY: &[u8] = b"AGE-SECRET-identity-for-hk3-fixtures";
const PASSPHRASE: &[u8] = b"correct horse battery staple";
const STALE: &[u8] = b"stale passphrase from another vault";

struct TestGate {
    calls: AtomicUsize,
}

impl GateCutoverSeal for TestGate {
    fn can_seal(&self) -> bool {
        true
    }

    fn seal_cutover(
        &self,
        _: &std::path::Path,
        _: VaultKind,
        state: &symvault_core::gate::GateState,
    ) -> symvault_hk::HkResult<symvault_hk::SealedCutover> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(symvault_hk::SealedCutover {
            canonical: state.canonical_hex(),
            mac: "test-mac".to_owned(),
            counter: state.counter,
        })
    }
}

struct Prompt {
    grants: AtomicUsize,
}

impl PresencePrompt for Prompt {
    fn grant(&self, reason: &str) -> bool {
        assert!(reason.contains("Symaira Vault"));
        self.grants.fetch_add(1, Ordering::Relaxed);
        true
    }
}

struct NoPrompt;

impl PresencePrompt for NoPrompt {
    fn grant(&self, _: &str) -> bool {
        false
    }
}

struct Approval(bool);

impl DestructiveApproval for Approval {
    fn approve(&self, _: &str, _: &str) -> bool {
        self.0
    }
}

struct Sessions(Arc<AtomicUsize>);

impl SessionTerminator for Sessions {
    fn end_open_sessions(&self, _: &std::path::Path) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct Fixed(Zeroizing<Vec<u8>>);

impl Fixed {
    fn new(bytes: &[u8]) -> Self {
        Self(Zeroizing::new(bytes.to_vec()))
    }
}

impl PassphraseSource for Fixed {
    fn next(&self) -> Option<Zeroizing<Vec<u8>>> {
        Some(self.0.clone())
    }
}

struct StopAt {
    step: &'static str,
    fired: AtomicBool,
}

impl StepFault for StopAt {
    fn after(&self, step: &str) -> symvault_hk::HkResult<()> {
        if step == self.step {
            self.fired.store(true, Ordering::Relaxed);
            return Err(symvault_hk::HkError::new(Code::FaultInjected));
        }
        Ok(())
    }
}

/// Which §4.4.3 combination to seed.
#[derive(Clone, Copy, Debug)]
enum Combo {
    L1L2L3,
    L2L3,
    L2L3L4,
    L4,
    L5,
    L5L1,
    StaleL4,
    AllStaleUserValid,
}

fn legacy_items(dir: &std::path::Path) -> Vec<LegacyItem> {
    DefaultInventory.candidates(dir)
}

fn seed(backend: &FakeKeychain, dir: &std::path::Path, combo: Combo) -> Vec<LegacyItem> {
    seed_identity(dir, PASSPHRASE);
    let items = legacy_items(dir);
    let get = |id: LegacyId| items.iter().find(|item| item.id == id).unwrap().clone();
    let mut present = Vec::new();
    let install =
        |backend: &FakeKeychain, item: LegacyItem, value: &[u8], out: &mut Vec<LegacyItem>| {
            backend.seed(&item.item_ref(), value);
            out.push(item);
        };
    match combo {
        Combo::L1L2L3 | Combo::L2L3 | Combo::L2L3L4 | Combo::StaleL4 => {
            // Real shipped records, produced by symvault_core::session and
            // copied verbatim into the legacy keychain addresses (C-2).
            let keyring = Arc::new(symvault_core::session::MemoryKeyring::new());
            let manager = symvault_core::session::SessionManager::new(
                keyring.clone(),
                Arc::new(symvault_core::session::SystemClock),
            );
            let vault = dir.to_string_lossy().to_string();
            manager
                .save_passphrase(
                    &vault,
                    PASSPHRASE,
                    Duration::from_secs(28_800),
                    Duration::from_secs(86_400),
                )
                .unwrap();
            manager
                .save_identity(
                    &vault,
                    IDENTITY,
                    Duration::from_secs(28_800),
                    Duration::from_secs(86_400),
                )
                .unwrap();
            for (id, account) in [
                (LegacyId::L3, "wrap-key"),
                (LegacyId::L2, "identity"),
                (LegacyId::L1, "session"),
            ] {
                let value = keyring.get(&format!("symvault:{vault}|{account}")).unwrap();
                install(backend, get(id), &value, &mut present);
            }
            if matches!(combo, Combo::L2L3L4 | Combo::StaleL4) {
                let value = if matches!(combo, Combo::StaleL4) {
                    STALE
                } else {
                    PASSPHRASE
                };
                install(backend, get(LegacyId::L4), value, &mut present);
            }
        }
        Combo::L4 => {
            install(backend, get(LegacyId::L4), PASSPHRASE, &mut present);
        }
        Combo::L5 | Combo::L5L1 => {
            install(backend, get(LegacyId::L5), PASSPHRASE, &mut present);
            if matches!(combo, Combo::L5L1) {
                install(backend, get(LegacyId::L1), STALE, &mut present);
            }
        }
        Combo::AllStaleUserValid => {
            for id in [LegacyId::L1, LegacyId::L4, LegacyId::L5] {
                install(backend, get(id), STALE, &mut present);
            }
        }
    }
    present
}

/// A legacy store owned separately from the DP fake. The one-time fixture copy
/// happens here, before the engine runs; after that, reads and deletes cannot
/// cross between domains (invariant 4).
struct DistinctLegacy {
    dp: FakeKeychain,
    inner: std::sync::Mutex<Option<FakeLegacyKeychain>>,
    seen: std::sync::Mutex<Vec<String>>,
}

impl DistinctLegacy {
    fn new(dp: FakeKeychain) -> Self {
        Self {
            dp,
            inner: std::sync::Mutex::new(None),
            seen: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl LegacyKeychain for DistinctLegacy {
    fn enumerate(&self, vault: &std::path::Path) -> symvault_hk::HkResult<Vec<LegacyItem>> {
        let mut inner = self.inner.lock().unwrap();
        if inner.is_none() {
            let owned = FakeLegacyKeychain::new();
            for item in DefaultInventory.candidates(vault) {
                if let Ok(value) = self.dp.read(&item.item_ref(), KeychainContext::none()) {
                    owned.seed(&item, &value);
                }
            }
            *inner = Some(owned);
        }
        inner
            .as_ref()
            .expect("seeded legacy store")
            .enumerate(vault)
    }

    fn read(&self, item: &LegacyItem) -> Option<Zeroizing<Vec<u8>>> {
        self.seen
            .lock()
            .unwrap()
            .push(format!("{}|{}", item.service, item.account));
        self.inner
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|inner| inner.read(item))
    }

    fn delete(&self, item: &LegacyItem) -> bool {
        self.seen
            .lock()
            .unwrap()
            .push(format!("{}|{}", item.service, item.account));
        self.inner
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|inner| inner.delete(item))
    }
}

impl DistinctLegacy {
    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

fn engine(
    backend: FakeKeychain,
    prompt: Arc<dyn PresencePrompt>,
    user: Option<&[u8]>,
) -> MigrationEngine<FakeKeychain> {
    let mut built = MigrationEngine::new(backend.clone())
        .with_crypto(Arc::new(TestCrypto))
        .with_canary(Arc::new(symvault_hk::RecipientsCanary))
        .with_legacy_keychain(Arc::new(FakeLegacyKeychain::mirroring(backend)))
        .with_prompt(prompt)
        .with_gate(Arc::new(TestGate {
            calls: AtomicUsize::new(0),
        }))
        .with_approval(Arc::new(Approval(true)));
    if let Some(passphrase) = user {
        built = built.with_passphrase(Arc::new(Fixed::new(passphrase)));
    }
    built
}

fn main_input(dir: &std::path::Path, user: Option<&[u8]>) -> MigrationInput {
    MigrationInput {
        vault: dir.to_path_buf(),
        kind: VaultKind::Main,
        helper_registered: true,
        user_passphrase: user.map(|bytes| Zeroizing::new(bytes.to_vec())),
    }
}

#[test]
fn target_sets_are_exact_for_main_and_agent() {
    assert_eq!(
        main_targets(),
        vec![
            ItemClass::WrapKey,
            ItemClass::IdentityCache,
            ItemClass::PassphraseSlot(1),
            ItemClass::GateKey,
            ItemClass::GateCounter,
        ]
    );
    assert_eq!(
        agent_targets(),
        vec![
            ItemClass::AgentWrapKey,
            ItemClass::AgentIdentityCache,
            ItemClass::AgentSession,
            ItemClass::AgentGateKey,
            ItemClass::AgentGateCounter,
        ]
    );
}

#[test]
fn all_documented_identity_and_presence_combinations_converge() {
    let cases: &[(Combo, &str, PassphrasePresence)] = &[
        (Combo::L1L2L3, "L2", PassphrasePresence::Migrated),
        (Combo::L2L3, "L2", PassphrasePresence::Migrated),
        (Combo::L2L3L4, "L2", PassphrasePresence::Migrated),
        (Combo::L4, "L4", PassphrasePresence::Migrated),
        (Combo::L5, "L5", PassphrasePresence::Migrated),
        (Combo::L5L1, "L5", PassphrasePresence::Migrated),
        (Combo::StaleL4, "L2", PassphrasePresence::Migrated),
        (
            Combo::AllStaleUserValid,
            "user",
            PassphrasePresence::Migrated,
        ),
    ];
    for (combo, identity_source, presence) in cases {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeKeychain::new();
        seed(&backend, dir.path(), *combo);
        let user = if matches!(
            combo,
            Combo::L2L3 | Combo::StaleL4 | Combo::AllStaleUserValid
        ) {
            Some(PASSPHRASE)
        } else {
            None
        };
        let run = engine(
            backend.clone(),
            Arc::new(Prompt {
                grants: AtomicUsize::new(0),
            }),
            user,
        )
        .run(main_input(dir.path(), user))
        .unwrap();
        assert_eq!(run.state, MigrationState::Complete, "{combo:?}");
        assert_eq!(&run.identity_source, identity_source, "{combo:?}");
        assert_eq!(run.passphrase_presence, *presence, "{combo:?}");
        assert!(run.legacy_pending.is_empty(), "{combo:?}");
        let record = read_state(dir.path()).unwrap().unwrap();
        assert_eq!(record.rotation.state, RotationState::None);
        assert_eq!(record.state, MigrationState::Complete);
        assert!(
            backend
                .exists(&ItemRef::new(dir.path(), ItemClass::WrapKey))
                .unwrap()
        );
        assert!(
            backend
                .exists(&ItemRef::new(dir.path(), ItemClass::IdentityCache))
                .unwrap()
        );
        assert!(
            backend
                .exists(&ItemRef::new(dir.path(), ItemClass::GateKey))
                .unwrap()
        );
        assert!(
            backend
                .exists(&ItemRef::new(dir.path(), ItemClass::GateCounter))
                .unwrap()
        );
        assert!(
            legacy_items(dir.path())
                .iter()
                .all(|item| !backend.exists(&item.item_ref()).unwrap())
        );
    }
}

#[test]
fn l2_l3_only_with_declined_user_ends_needs_attention_without_a_slot() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::L2L3);
    let run = engine(backend.clone(), Arc::new(NoPrompt), None)
        .run(main_input(dir.path(), None))
        .unwrap();
    assert_eq!(run.state, MigrationState::NeedsAttention);
    assert_eq!(run.passphrase_presence, PassphrasePresence::Declined);
    assert_eq!(run.identity_source, "L2");
    assert!(
        !backend
            .exists(&ItemRef::new(dir.path(), ItemClass::PassphraseSlot(1)))
            .unwrap()
    );
}

#[test]
fn stale_l4_with_valid_l2_and_declined_user_ends_needs_attention() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::StaleL4);
    let run = engine(backend.clone(), Arc::new(NoPrompt), None)
        .run(main_input(dir.path(), None))
        .unwrap();
    assert_eq!(run.state, MigrationState::NeedsAttention);
    assert_eq!(run.passphrase_presence, PassphrasePresence::Declined);
    assert!(
        run.legacy_pending.iter().any(|name| name.contains("L4:")),
        "an unverified copy leaves every L-item pending: {:?}",
        run.legacy_pending
    );
    assert!(run.legacy_pending.iter().any(|name| name.contains("L1:")));
    // L4/L5 are never deleted before presence is migrated or absent.
    let l4 = legacy_items(dir.path())
        .into_iter()
        .find(|item| item.id == LegacyId::L4)
        .unwrap();
    assert!(backend.exists(&l4.item_ref()).unwrap());
    assert_eq!(
        command_decision(read_state(dir.path()).unwrap().as_ref(), "get"),
        CommandDecision::LegacyItemsPending
    );
}

#[test]
fn deletion_failure_per_legacy_item_is_named_and_repairable() {
    for id in [LegacyId::L1, LegacyId::L2, LegacyId::L3] {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeKeychain::new();
        seed(&backend, dir.path(), Combo::L1L2L3);
        let item = legacy_items(dir.path())
            .into_iter()
            .find(|item| item.id == id)
            .unwrap();
        for _ in 0..3 {
            backend.inject(Fault::Delete(item.item_ref().account));
        }
        let run = engine(
            backend.clone(),
            Arc::new(Prompt {
                grants: AtomicUsize::new(0),
            }),
            None,
        )
        .run(main_input(dir.path(), None))
        .unwrap();
        assert_eq!(run.state, MigrationState::NeedsAttention, "{id:?}");
        assert!(
            run.legacy_pending
                .iter()
                .any(|name| name.contains(&format!("{}:", id.as_str())))
        );
        engine(
            backend.clone(),
            Arc::new(Prompt {
                grants: AtomicUsize::new(0),
            }),
            None,
        )
        .purge_legacy(dir.path(), &item.name())
        .unwrap();
        let after = engine(
            backend.clone(),
            Arc::new(Prompt {
                grants: AtomicUsize::new(0),
            }),
            None,
        )
        .run(main_input(dir.path(), None))
        .unwrap();
        assert_eq!(after.state, MigrationState::Complete, "{id:?}");
    }
}

#[test]
fn fault_after_every_migration_step_resumes_to_complete() {
    for step in ["P0", "P1", "P2", "P3.5", "P4", "P5", "P6", "P7", "P8"] {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeKeychain::new();
        seed(&backend, dir.path(), Combo::L1L2L3);
        let fault = Arc::new(StopAt {
            step,
            fired: AtomicBool::new(false),
        });
        let first = engine(
            backend.clone(),
            Arc::new(Prompt {
                grants: AtomicUsize::new(0),
            }),
            None,
        )
        .with_fault(fault.clone())
        .run(main_input(dir.path(), None));
        assert!(first.is_err(), "step {step} did not fault");
        assert!(
            fault.fired.load(Ordering::Relaxed),
            "step {step} not reached"
        );
        let second = engine(
            backend.clone(),
            Arc::new(Prompt {
                grants: AtomicUsize::new(0),
            }),
            None,
        )
        .run(main_input(dir.path(), None))
        .unwrap();
        assert_eq!(
            second.state,
            MigrationState::Complete,
            "resume after {step}"
        );
        assert!(
            legacy_items(dir.path())
                .iter()
                .all(|item| !backend.exists(&item.item_ref()).unwrap())
        );
        assert!(
            backend
                .exists(&ItemRef::new(dir.path(), ItemClass::WrapKey))
                .unwrap()
        );
    }
}

#[test]
fn fault_during_a_write_rolls_back_named_targets_and_keeps_legacy() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    let seeded = seed(&backend, dir.path(), Combo::L2L3L4);
    let gate_key = ItemRef::new(dir.path(), ItemClass::GateKey);
    backend.inject(Fault::Write(gate_key.account.clone()));
    let result = engine(
        backend.clone(),
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        None,
    )
    .run(main_input(dir.path(), None));
    assert!(result.is_err());
    assert!(
        !backend
            .exists(&ItemRef::new(dir.path(), ItemClass::WrapKey))
            .unwrap()
    );
    assert!(
        !backend
            .exists(&ItemRef::new(dir.path(), ItemClass::IdentityCache))
            .unwrap()
    );
    for item in seeded {
        assert!(backend.exists(&item.item_ref()).unwrap(), "{}", item.name());
    }
}

#[test]
fn gate_seam_is_fail_closed_before_any_write() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    let seeded = seed(&backend, dir.path(), Combo::L2L3L4);
    let result = MigrationEngine::new(backend.clone())
        .with_crypto(Arc::new(TestCrypto))
        .with_prompt(Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }))
        .run(main_input(dir.path(), None));
    assert_eq!(result.unwrap_err().code(), Code::GateSeamUnavailable);
    for item in seeded {
        assert!(backend.exists(&item.item_ref()).unwrap(), "{}", item.name());
    }
    assert!(
        !backend
            .exists(&ItemRef::new(dir.path(), ItemClass::WrapKey))
            .unwrap()
    );
}

#[test]
fn agent_bootstrap_is_presence_free_and_never_touches_main_accounts() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed_identity(dir.path(), PASSPHRASE);
    let ignored = legacy_items(dir.path())
        .into_iter()
        .find(|item| item.id == LegacyId::L4)
        .unwrap();
    backend.seed(&ignored.item_ref(), PASSPHRASE);
    let input = MigrationInput {
        vault: dir.path().to_path_buf(),
        kind: VaultKind::Agent,
        helper_registered: false,
        user_passphrase: Some(Zeroizing::new(PASSPHRASE.to_vec())),
    };
    let run = engine(
        backend.clone(),
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        Some(PASSPHRASE),
    )
    .run(input)
    .unwrap();
    assert_eq!(run.state, MigrationState::Complete);
    assert_eq!(run.legacy_ignored, vec![ignored.name()]);
    assert!(backend.exists(&ignored.item_ref()).unwrap());
    for class in agent_targets() {
        assert!(
            backend.exists(&ItemRef::new(dir.path(), class)).unwrap(),
            "{class:?}"
        );
    }
    for class in [
        ItemClass::WrapKey,
        ItemClass::IdentityCache,
        ItemClass::GateKey,
        ItemClass::GateCounter,
        ItemClass::PassphraseSlot(1),
    ] {
        assert!(
            !backend.exists(&ItemRef::new(dir.path(), class)).unwrap(),
            "{class:?}"
        );
    }
    assert_eq!(
        backend.prompts(),
        0,
        "the agent path never requests presence"
    );
    assert!(
        backend
            .reads()
            .iter()
            .all(|account| !account.contains("|wrap-key"))
    );
}

#[test]
fn forget_passphrase_requires_approval_and_deletes_both_slots() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::L2L3L4);
    let made = engine(
        backend.clone(),
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        None,
    )
    .run(main_input(dir.path(), None))
    .unwrap();
    assert_eq!(made.passphrase_presence, PassphrasePresence::Migrated);
    let without = MigrationEngine::new(backend.clone()).with_crypto(Arc::new(TestCrypto));
    assert_eq!(
        without.forget_passphrase(dir.path()).unwrap_err().code(),
        Code::ApprovalDenied
    );
    engine(
        backend.clone(),
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        None,
    )
    .forget_passphrase(dir.path())
    .unwrap();
    for slot in [1, 2] {
        assert!(
            !backend
                .exists(&ItemRef::new(dir.path(), ItemClass::PassphraseSlot(slot)))
                .unwrap()
        );
    }
    let record = read_state(dir.path()).unwrap().unwrap();
    assert_eq!(record.passphrase_presence, PassphrasePresence::Absent);
    assert_eq!(record.presence_slots, 0);
    assert_eq!(record.active_slot, None);
}

#[test]
fn terminal_state_policy_allows_only_the_repair_surface() {
    let mut state = StateRecord {
        state: MigrationState::NeedsAttention,
        ..Default::default()
    };
    state
        .legacy_pending
        .push("L4:fixture|passphrase".to_owned());
    assert_eq!(
        command_decision(Some(&state), "status"),
        CommandDecision::Allow
    );
    assert_eq!(
        command_decision(Some(&state), "lock"),
        CommandDecision::Allow
    );
    assert_eq!(
        command_decision(Some(&state), "doctor"),
        CommandDecision::Allow
    );
    assert_eq!(
        command_decision(Some(&state), "hardening migrate"),
        CommandDecision::Allow
    );
    assert_eq!(
        command_decision(Some(&state), "get"),
        CommandDecision::LegacyItemsPending
    );
    assert_eq!(
        command_decision(None, "get"),
        CommandDecision::MigrationRequired
    );
    state.rotation.state = RotationState::Incomplete;
    assert_eq!(
        command_decision(Some(&state), "get"),
        CommandDecision::RotationIncomplete
    );
    assert_eq!(
        command_decision(Some(&state), "hardening verify-presence"),
        CommandDecision::Allow
    );
}

#[test]
fn helper_honours_the_hk3_state_policy() {
    use symvault_hk::{Request, RequestEnvelope, Response};
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::StaleL4);
    engine(backend.clone(), Arc::new(NoPrompt), None)
        .run(main_input(dir.path(), None))
        .unwrap();
    use symvault_hk::protocol::UnavailableGate;
    let service = symvault_hk::HelperService::new(
        backend,
        UnavailableGate,
        Arc::new(NoPrompt),
        Arc::new(TestCrypto),
        Arc::new(symvault_hk::SystemClock),
    )
    .with_state_policy(Arc::new(StatePolicy));
    let identity = service.dispatch(RequestEnvelope {
        version: 1,
        request: Request::Identity {
            vault: dir.path().to_string_lossy().to_string(),
        },
    });
    assert_eq!(
        identity.response.error_code(),
        Some("legacy_items_pending"),
        "{:?}",
        identity.response
    );
    let status = service.dispatch(RequestEnvelope {
        version: 1,
        request: Request::Status {
            vault: dir.path().to_string_lossy().to_string(),
        },
    });
    assert!(matches!(status.response, Response::Status { .. }));
}

#[test]
fn passphrase_presence_repair_reaches_complete_and_never_rewrites_dp_targets() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::StaleL4);
    let stuck = engine(backend.clone(), Arc::new(NoPrompt), None)
        .run(main_input(dir.path(), None))
        .unwrap();
    assert_eq!(stuck.state, MigrationState::NeedsAttention);
    let wrap_before = backend
        .writes()
        .iter()
        .filter(|name| name.contains("|wrap-key"))
        .count();
    let repaired = engine(
        backend.clone(),
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        Some(PASSPHRASE),
    )
    .repair_presence(&main_input(dir.path(), Some(PASSPHRASE)))
    .unwrap();
    assert_eq!(repaired.state, MigrationState::Complete);
    assert_eq!(repaired.passphrase_presence, PassphrasePresence::Migrated);
    assert!(repaired.legacy_pending.is_empty());
    assert_eq!(
        backend
            .writes()
            .iter()
            .filter(|name| name.contains("|wrap-key"))
            .count(),
        wrap_before
    );
}

#[test]
fn fault_after_every_bootstrap_step_resumes_to_complete() {
    for step in ["B0", "B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8"] {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeKeychain::new();
        seed_identity(dir.path(), PASSPHRASE);
        let fault = Arc::new(StopAt {
            step,
            fired: AtomicBool::new(false),
        });
        let input = || MigrationInput {
            vault: dir.path().to_path_buf(),
            kind: VaultKind::Agent,
            helper_registered: false,
            user_passphrase: Some(Zeroizing::new(PASSPHRASE.to_vec())),
        };
        let first = engine(
            backend.clone(),
            Arc::new(Prompt {
                grants: AtomicUsize::new(0),
            }),
            Some(PASSPHRASE),
        )
        .with_fault(fault.clone())
        .run(input());
        assert!(first.is_err(), "step {step} did not fault");
        assert!(
            fault.fired.load(Ordering::Relaxed),
            "step {step} not reached"
        );
        let second = engine(
            backend.clone(),
            Arc::new(Prompt {
                grants: AtomicUsize::new(0),
            }),
            Some(PASSPHRASE),
        )
        .run(input())
        .unwrap();
        assert_eq!(
            second.state,
            MigrationState::Complete,
            "resume after {step}"
        );
        assert_eq!(backend.prompts(), 0, "agent bootstrap stays presence-free");
        for class in agent_targets() {
            assert!(
                backend.exists(&ItemRef::new(dir.path(), class)).unwrap(),
                "{class:?}"
            );
        }
    }
}

#[test]
fn verify_presence_is_value_free_and_reports_the_generation() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::L2L3L4);
    let report = engine(
        backend.clone(),
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        None,
    )
    .run(main_input(dir.path(), None))
    .unwrap();
    let output = engine(
        backend,
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        None,
    )
    .verify_presence(dir.path(), VaultKind::Main, false)
    .unwrap();
    assert_eq!(
        output,
        format!("generation={} source=passed", report.generation)
    );
}

#[test]
fn deletion_failure_for_presence_and_stale_items_is_named() {
    for (combo, id) in [
        (Combo::L2L3L4, LegacyId::L4),
        (Combo::L5, LegacyId::L5),
        (Combo::L2L3, LegacyId::L6),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeKeychain::new();
        seed(&backend, dir.path(), combo);
        let item = legacy_items(dir.path())
            .into_iter()
            .find(|item| item.id == id && (id != LegacyId::L6 || item.service == "symvault:/tmp"))
            .unwrap();
        if id == LegacyId::L6 {
            backend.seed(&item.item_ref(), b"stale fixture value");
        }
        // The L6 fixture shares its account with L1; exhaust both delete
        // attempts so the named L6 item is the one that survives.
        for _ in 0..6 {
            backend.inject(Fault::Delete(item.item_ref().account.clone()));
        }
        let run = engine(
            backend.clone(),
            Arc::new(Prompt {
                grants: AtomicUsize::new(0),
            }),
            Some(PASSPHRASE),
        )
        .run(main_input(dir.path(), Some(PASSPHRASE)))
        .unwrap();
        assert_eq!(run.state, MigrationState::NeedsAttention, "{id:?}");
        assert!(
            run.legacy_pending.contains(&item.name()),
            "{id:?}: {} missing from {:?}",
            item.name(),
            run.legacy_pending
        );
        assert!(backend.exists(&item.item_ref()).unwrap(), "{id:?}");
    }
}

#[test]
fn sessions_are_ended_before_legacy_reads_and_repair() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::StaleL4);
    let hits = Arc::new(AtomicUsize::new(0));
    let built = engine(backend.clone(), Arc::new(NoPrompt), None)
        .with_sessions(Arc::new(Sessions(hits.clone())));
    let stuck = built.run(main_input(dir.path(), None)).unwrap();
    assert_eq!(stuck.state, MigrationState::NeedsAttention);
    assert!(hits.load(Ordering::Relaxed) >= 1);
    let before = hits.load(Ordering::Relaxed);
    engine(
        backend,
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        Some(PASSPHRASE),
    )
    .with_sessions(Arc::new(Sessions(hits.clone())))
    .repair_presence(&main_input(dir.path(), Some(PASSPHRASE)))
    .unwrap();
    assert!(hits.load(Ordering::Relaxed) > before);
}

#[test]
fn doctor_fails_while_a_legacy_item_remains() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::StaleL4);
    engine(backend, Arc::new(NoPrompt), None)
        .run(main_input(dir.path(), None))
        .unwrap();
    let record = read_state(dir.path()).unwrap().unwrap();
    assert_eq!(
        command_decision(Some(&record), "doctor"),
        CommandDecision::Allow
    );
    let verdict = doctor_failure(Some(&record)).unwrap();
    assert!(verdict.contains("keychain_hardening: FAIL"));
    assert!(verdict.contains("L4:"));
    assert!(doctor_failure(Some(&StateRecord::default())).is_none());
}

/// Creates the identity the way `symvault init` would, before HK3 is called.
fn seed_identity(dir: &std::path::Path, passphrase: &[u8]) -> Vec<u8> {
    let crypto = TestCrypto;
    let encrypted = crypto.encrypt(IDENTITY, passphrase).unwrap();
    std::fs::write(dir.join("identity.age"), &encrypted).unwrap();
    std::fs::write(
        dir.join("recipients.txt"),
        crypto.recipient(IDENTITY).unwrap(),
    )
    .unwrap();
    encrypted
}

struct CountingPassphrase {
    calls: AtomicUsize,
    value: Zeroizing<Vec<u8>>,
}

impl PassphraseSource for CountingPassphrase {
    fn next(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Some(self.value.clone())
    }
}

#[test]
fn existing_identity_wrong_passphrase_no_legacy_is_unsupported_without_writes() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    let before = seed_identity(dir.path(), PASSPHRASE);
    let wrong = b"a mistyped passphrase of sufficient length";
    let result = engine(
        backend.clone(),
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        Some(wrong),
    )
    .run(main_input(dir.path(), Some(wrong)));
    assert_eq!(result.unwrap_err().code(), Code::MigrationUnsupported);
    assert_eq!(
        std::fs::read(dir.path().join("identity.age")).unwrap(),
        before
    );
    for class in main_targets() {
        assert!(
            !backend.exists(&ItemRef::new(dir.path(), class)).unwrap(),
            "no DP target may be written: {class:?}"
        );
    }
}

#[test]
fn recipient_canary_is_fail_closed_without_recipients() {
    let dir = tempfile::tempdir().unwrap();
    assert!(
        !symvault_hk::RecipientsCanary
            .verify(dir.path(), IDENTITY, &TestCrypto)
            .unwrap()
    );
}

#[test]
fn hidden_passphrase_is_not_requested_when_a_legacy_source_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::L4);
    let source = Arc::new(CountingPassphrase {
        calls: AtomicUsize::new(0),
        value: Zeroizing::new(STALE.to_vec()),
    });
    let run = engine(
        backend.clone(),
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        None,
    )
    .with_passphrase(source.clone())
    .run(main_input(dir.path(), None))
    .unwrap();
    assert_eq!(run.state, MigrationState::Complete);
    assert_eq!(run.identity_source, "L4");
    assert_eq!(source.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn enumeration_overrides_an_empty_pending_list() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::L1L2L3);
    let first = engine(
        backend.clone(),
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        None,
    )
    .run(main_input(dir.path(), None))
    .unwrap();
    assert_eq!(first.state, MigrationState::Complete);
    assert!(first.legacy_pending.is_empty());
    let reappeared = legacy_items(dir.path())
        .into_iter()
        .find(|item| item.id == LegacyId::L1)
        .unwrap();
    backend.seed(&reappeared.item_ref(), b"resurfaced legacy session");
    let second = engine(
        backend,
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        None,
    )
    .run(main_input(dir.path(), None))
    .unwrap();
    assert_eq!(second.state, MigrationState::NeedsAttention);
    assert!(second.legacy_pending.contains(&reappeared.name()));
}

struct SequencePrompt {
    grants: AtomicUsize,
    allowed: usize,
}

impl PresencePrompt for SequencePrompt {
    fn grant(&self, _: &str) -> bool {
        self.grants.fetch_add(1, Ordering::Relaxed) < self.allowed
    }
}

#[test]
fn cancelled_presence_sheet_is_declined_once_and_deletes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    let seeded = seed(&backend, dir.path(), Combo::L1L2L3);
    let prompt = Arc::new(SequencePrompt {
        grants: AtomicUsize::new(0),
        allowed: 0,
    });
    let run = engine(backend.clone(), prompt.clone(), Some(PASSPHRASE))
        .run(main_input(dir.path(), Some(PASSPHRASE)))
        .unwrap();
    assert_eq!(run.passphrase_presence, PassphrasePresence::Declined);
    assert_eq!(run.state, MigrationState::NeedsAttention);
    assert_eq!(
        prompt.grants.load(Ordering::Relaxed),
        1,
        "no re-prompt loop"
    );
    // Check the seeded items, not every inventory candidate: under a symlinked
    // temp dir (macOS /var -> /private/var) the inventory also lists the raw
    // spelling, which this test never installed (M-K).
    assert_eq!(seeded.len(), 3);
    for item in seeded {
        assert!(backend.exists(&item.item_ref()).unwrap(), "{}", item.name());
    }
}

#[test]
fn presence_is_requested_once_at_p35_and_once_at_p5() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::L4);
    let prompt = Arc::new(SequencePrompt {
        grants: AtomicUsize::new(0),
        allowed: 2,
    });
    let run = engine(backend.clone(), prompt.clone(), None)
        .run(main_input(dir.path(), None))
        .unwrap();
    assert_eq!(run.state, MigrationState::Complete);
    assert_eq!(prompt.grants.load(Ordering::Relaxed), 2);
}

#[test]
fn cutover_without_p8_blocks_commands_and_doctor_sees_legacy_items() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::L1L2L3);
    let fault = Arc::new(StopAt {
        step: "P6",
        fired: AtomicBool::new(false),
    });
    let first = engine(
        backend.clone(),
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        None,
    )
    .with_fault(fault)
    .run(main_input(dir.path(), None));
    assert_eq!(first.unwrap_err().code(), Code::FaultInjected);
    let record = read_state(dir.path()).unwrap().unwrap();
    assert_eq!(record.state, MigrationState::Cutover);
    assert_eq!(
        command_decision(Some(&record), "get"),
        CommandDecision::LegacyItemsPending
    );
    let remaining: Vec<String> = legacy_items(dir.path())
        .iter()
        .filter(|item| backend.exists(&item.item_ref()).unwrap())
        .map(|item| item.name())
        .collect();
    assert!(
        doctor_failure_with_items(Some(&record), &remaining)
            .unwrap()
            .contains("FAIL")
    );
    let done = engine(
        backend,
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        None,
    )
    .run(main_input(dir.path(), None))
    .unwrap();
    assert_eq!(done.state, MigrationState::Complete);
    assert_eq!(
        command_decision(read_state(dir.path()).unwrap().as_ref(), "get"),
        CommandDecision::Allow
    );
}

#[test]
fn purge_requires_cutover_approval_and_rechecks_p8() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    let seeded = seed(&backend, dir.path(), Combo::L2L3);
    let l2 = seeded
        .iter()
        .find(|item| item.id == LegacyId::L2)
        .unwrap()
        .clone();
    let built = engine(
        backend.clone(),
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        Some(PASSPHRASE),
    );
    assert_eq!(
        built
            .purge_legacy(dir.path(), &l2.name())
            .unwrap_err()
            .code(),
        Code::HardeningMigrationRequired
    );
    assert!(backend.exists(&l2.item_ref()).unwrap());
    let done = built.run(main_input(dir.path(), Some(PASSPHRASE))).unwrap();
    assert_eq!(done.state, MigrationState::Complete);

    let dir2 = tempfile::tempdir().unwrap();
    let backend2 = FakeKeychain::new();
    seed(&backend2, dir2.path(), Combo::StaleL4);
    let stuck = engine(backend2.clone(), Arc::new(NoPrompt), None)
        .run(main_input(dir2.path(), None))
        .unwrap();
    assert_eq!(stuck.state, MigrationState::NeedsAttention);
    let l4 = legacy_items(dir2.path())
        .into_iter()
        .find(|item| item.id == LegacyId::L4)
        .unwrap();
    let denied = MigrationEngine::new(backend2.clone())
        .with_legacy_keychain(Arc::new(DistinctLegacy::new(backend2.clone())))
        .with_approval(Arc::new(Approval(false)))
        .purge_legacy(dir2.path(), &l4.name());
    assert_eq!(denied.unwrap_err().code(), Code::ApprovalDenied);
    assert!(backend2.exists(&l4.item_ref()).unwrap());
    engine(backend2.clone(), Arc::new(NoPrompt), None)
        .purge_legacy(dir2.path(), &l4.name())
        .unwrap();
    assert!(!backend2.exists(&l4.item_ref()).unwrap());
    assert_eq!(
        read_state(dir2.path()).unwrap().unwrap().state,
        MigrationState::NeedsAttention,
        "L1–L3 are still unverified, so purge must not forge complete"
    );
}

#[test]
fn rotation_in_progress_refuses_with_exit_five() {
    let mut state = StateRecord::default();
    state.rotation.state = RotationState::InProgress;
    assert_eq!(
        command_decision(Some(&state), "get"),
        CommandDecision::RotationInProgress
    );
    assert_eq!(CommandDecision::RotationInProgress.exit_code(), 5);
    assert!(!REPAIR_OPERATIONS.contains(&"hardening forget-passphrase"));
}

#[test]
fn cutover_persists_a_real_hk4_mac_and_counter() {
    use symvault_core::config::{ApprovalFallback, Config, ValueApproval};
    use symvault_core::gate::{GateMacKey, GateState};

    for (kind, approval) in [
        (VaultKind::Main, ValueApproval::Required),
        (VaultKind::Agent, ValueApproval::Off),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeKeychain::new();
        if kind == VaultKind::Main {
            seed(&backend, dir.path(), Combo::L2L3L4);
        } else {
            seed_identity(dir.path(), PASSPHRASE);
        }
        let built = MigrationEngine::new(backend.clone())
            .with_crypto(Arc::new(TestCrypto))
            .with_canary(Arc::new(symvault_hk::RecipientsCanary))
            .with_legacy_keychain(Arc::new(DistinctLegacy::new(backend.clone())))
            .with_prompt(Arc::new(SequencePrompt {
                grants: AtomicUsize::new(0),
                allowed: 4,
            }))
            .with_gate(Arc::new(symvault_hk::Hk2GateSeal::new(backend.clone())));
        let input = MigrationInput {
            vault: dir.path().to_path_buf(),
            kind,
            helper_registered: kind == VaultKind::Main,
            user_passphrase: Some(Zeroizing::new(PASSPHRASE.to_vec())),
        };
        let report = built.run(input).unwrap();
        assert_eq!(report.state, MigrationState::Complete, "{kind:?}");
        let config_text = std::fs::read_to_string(dir.path().join("config.yaml")).unwrap();
        assert!(
            config_text.contains("gate:"),
            "config tail: {}",
            &config_text[config_text.len().saturating_sub(600)..]
        );
        let config = Config::load(dir.path().join("config.yaml"))
            .unwrap_or_else(|error| panic!("config load failed: {error:?}"));
        let gate = config
            .security
            .as_ref()
            .and_then(|security| security.gate.clone())
            .expect("cutover persisted gate config");
        let mac = gate.mac.expect("cutover persisted MAC");
        assert_eq!(mac.len(), 64);
        assert!(gate.counter >= 1, "no preflight seal with counter 0");
        let class = if kind == VaultKind::Agent {
            ItemClass::AgentGateKey
        } else {
            ItemClass::GateKey
        };
        let key_bytes = backend
            .read(
                &ItemRef::new(dir.path(), class),
                symvault_hk::KeychainContext::none(),
            )
            .unwrap();
        let key = GateMacKey::new(key_bytes.to_vec()).unwrap();
        let state = GateState {
            vault_id: symvault_hk::vault_id(dir.path()),
            value_approval: Some(approval),
            approval_fallback: Some(ApprovalFallback::DevicePassword),
            counter: gate.counter,
        };
        assert!(
            state.verify(&key, &mac, gate.counter),
            "the canonical §4.3 MAC must verify: {kind:?}"
        );
        let counter_ref = ItemRef::new(
            dir.path(),
            if kind == VaultKind::Agent {
                ItemClass::AgentGateCounter
            } else {
                ItemClass::GateCounter
            },
        );
        let dp_counter = backend
            .read(&counter_ref, symvault_hk::KeychainContext::none())
            .unwrap();
        assert_eq!(
            gate.counter,
            u64::from_be_bytes(dp_counter.as_slice().try_into().unwrap()),
            "the config counter must be the authoritative DP counter: {kind:?}"
        );
    }
}

fn agent_engine(
    backend: FakeKeychain,
    fault: Option<Arc<dyn StepFault>>,
) -> MigrationEngine<FakeKeychain> {
    let mut built = MigrationEngine::new(backend.clone())
        .with_crypto(Arc::new(TestCrypto))
        .with_canary(Arc::new(symvault_hk::RecipientsCanary))
        .with_legacy_keychain(Arc::new(DistinctLegacy::new(backend.clone())))
        .with_prompt(Arc::new(NoPrompt))
        .with_gate(Arc::new(symvault_hk::Hk2GateSeal::new(backend)));
    if let Some(fault) = fault {
        built = built.with_fault(fault);
    }
    built
}

fn agent_input(dir: &std::path::Path) -> MigrationInput {
    MigrationInput {
        vault: dir.to_path_buf(),
        kind: VaultKind::Agent,
        helper_registered: false,
        user_passphrase: Some(Zeroizing::new(PASSPHRASE.to_vec())),
    }
}

#[test]
fn a_kill_between_the_dp_counter_and_the_config_write_reseals_on_resume() {
    use symvault_core::config::{Config, ValueApproval};
    use symvault_core::gate::{GateMacKey, GateState};

    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed_identity(dir.path(), PASSPHRASE);
    let fault = Arc::new(StopAt {
        step: "cutover-counter",
        fired: AtomicBool::new(false),
    });
    let err = agent_engine(backend.clone(), Some(fault.clone()))
        .run(agent_input(dir.path()))
        .unwrap_err();
    assert_eq!(err.code(), Code::FaultInjected);
    assert!(fault.fired.load(Ordering::Relaxed));

    let counter_ref = ItemRef::new(dir.path(), ItemClass::AgentGateCounter);
    let dp_bytes = backend
        .read(&counter_ref, symvault_hk::KeychainContext::none())
        .expect("the authoritative counter is written first");
    let dp_counter = u64::from_be_bytes(dp_bytes.as_slice().try_into().unwrap());
    let written = std::fs::read_to_string(dir.path().join("config.yaml")).unwrap_or_default();
    assert!(
        !written.contains("mac:"),
        "the config must not carry a MAC ahead of the counter: {written}"
    );
    assert_eq!(
        read_state(dir.path()).unwrap().unwrap().state,
        MigrationState::Cutover
    );

    let report = agent_engine(backend.clone(), None)
        .run(agent_input(dir.path()))
        .unwrap();
    assert_eq!(report.state, MigrationState::Complete);
    let config = Config::load(dir.path().join("config.yaml")).unwrap();
    let gate = config
        .security
        .and_then(|security| security.gate.clone())
        .expect("resume re-sealed");
    let resumed_bytes = backend
        .read(&counter_ref, symvault_hk::KeychainContext::none())
        .unwrap();
    let resumed_counter = u64::from_be_bytes(resumed_bytes.as_slice().try_into().unwrap());
    assert!(
        resumed_counter > dp_counter,
        "resume must advance the authoritative counter: {resumed_counter}"
    );
    assert_eq!(gate.counter, resumed_counter);
    let dp_counter = resumed_counter;
    let key_bytes = backend
        .read(
            &ItemRef::new(dir.path(), ItemClass::AgentGateKey),
            symvault_hk::KeychainContext::none(),
        )
        .unwrap();
    let key = GateMacKey::new(key_bytes.to_vec()).unwrap();
    let state = GateState {
        vault_id: symvault_hk::vault_id(dir.path()),
        value_approval: Some(ValueApproval::Off),
        approval_fallback: Some(symvault_core::config::ApprovalFallback::DevicePassword),
        counter: dp_counter,
    };
    assert!(state.verify(&key, gate.mac.as_deref().unwrap(), dp_counter));
}

#[test]
fn a_counter_mismatch_on_resume_is_repaired() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed_identity(dir.path(), PASSPHRASE);
    let stop = Arc::new(StopAt {
        step: "B6",
        fired: AtomicBool::new(false),
    });
    agent_engine(backend.clone(), Some(stop.clone()))
        .run(agent_input(dir.path()))
        .unwrap_err();
    assert!(stop.fired.load(Ordering::Relaxed));
    // Crash left the record at cutover and a stale writer put the config one
    // counter ahead of the DP item. Resume must notice more than a missing MAC.
    let config_path = dir.path().join("config.yaml");
    std::fs::write(
        &config_path,
        "# stale writer left a counter ahead of the DP item\nsecurity:\n  gate:\n    counter: 2\n",
    )
    .unwrap();

    agent_engine(backend.clone(), None)
        .run(agent_input(dir.path()))
        .unwrap();
    let dp_bytes = backend
        .read(
            &ItemRef::new(dir.path(), ItemClass::AgentGateCounter),
            symvault_hk::KeychainContext::none(),
        )
        .unwrap();
    let resumed_counter = u64::from_be_bytes(dp_bytes.as_slice().try_into().unwrap());
    let restored = std::fs::read_to_string(&config_path).unwrap();
    let config_counter = symvault_core::config::Config::load(&config_path)
        .unwrap()
        .security
        .and_then(|security| security.gate.clone())
        .expect("gate config")
        .counter;
    assert_eq!(
        config_counter, resumed_counter,
        "the mismatched config counter must be repaired on resume: {restored}"
    );
    assert!(resumed_counter > 2);
}

#[test]
fn an_exhausted_dp_counter_is_an_error_not_a_wraparound() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed_identity(dir.path(), PASSPHRASE);
    let stop = Arc::new(StopAt {
        step: "B6",
        fired: AtomicBool::new(false),
    });
    agent_engine(backend.clone(), Some(stop.clone()))
        .run(agent_input(dir.path()))
        .unwrap_err();
    assert!(stop.fired.load(Ordering::Relaxed));
    // B6 is after the target writes; corrupt the authoritative counter only
    // once the cutover state is recorded.
    backend.seed(
        &ItemRef::new(dir.path(), ItemClass::AgentGateCounter),
        &u64::MAX.to_be_bytes(),
    );
    let err = agent_engine(backend.clone(), None)
        .run(agent_input(dir.path()))
        .unwrap_err();
    assert_eq!(err.code(), Code::GateStateInvalid);
    let config = std::fs::read_to_string(dir.path().join("config.yaml")).unwrap_or_default();
    assert!(!config.contains("mac:"), "no seal at a wrapped counter");
}

#[test]
fn an_unreadable_dp_counter_is_not_treated_as_missing() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed_identity(dir.path(), PASSPHRASE);
    backend.inject(Fault::Read(
        ItemRef::new(dir.path(), ItemClass::AgentGateCounter).account,
    ));
    let err = agent_engine(backend.clone(), None)
        .run(agent_input(dir.path()))
        .unwrap_err();
    assert_ne!(err.code(), Code::FaultInjected);
    let config = std::fs::read_to_string(dir.path().join("config.yaml")).unwrap_or_default();
    assert!(
        !config.contains("mac:"),
        "no seal after a counter read failure"
    );
}

#[test]
fn legacy_and_dp_item_domains_never_reach_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    let legacy_items = seed(&backend, dir.path(), Combo::L2L3L4);
    let legacy = Arc::new(DistinctLegacy::new(backend.clone()));
    let engine = MigrationEngine::new(backend.clone())
        .with_crypto(Arc::new(TestCrypto))
        .with_canary(Arc::new(symvault_hk::RecipientsCanary))
        .with_legacy_keychain(legacy.clone())
        .with_prompt(Arc::new(NoPrompt))
        .with_passphrase(Arc::new(Fixed::new(PASSPHRASE)))
        .with_gate(Arc::new(TestGate {
            calls: AtomicUsize::new(0),
        }));
    engine
        .run(main_input(dir.path(), Some(PASSPHRASE)))
        .unwrap();

    let dp_service = symvault_hk::SERVICE;
    let dp_accounts = [backend.reads(), backend.writes(), backend.deletes()].concat();
    for item in &legacy_items {
        for account in &dp_accounts {
            assert_ne!(
                format!("{dp_service}|{account}"),
                format!("{}|{}", item.service, item.account),
                "the DP backend reached a legacy account: {}",
                item.name()
            );
        }
    }
    let seen = legacy.seen();
    assert!(!seen.is_empty(), "the legacy store was never exercised");
    for entry in seen {
        assert!(
            !entry.starts_with(dp_service),
            "the legacy store reached a DP service: {entry}"
        );
        for class in main_targets() {
            assert_ne!(
                entry,
                format!("{dp_service}|{}", ItemRef::new(dir.path(), class).account),
                "the legacy store reached a DP item"
            );
        }
    }
}

struct OnceLegacy {
    inner: FakeLegacyKeychain,
    seen: std::sync::Mutex<std::collections::BTreeSet<String>>,
}

impl LegacyKeychain for OnceLegacy {
    fn enumerate(&self, vault: &std::path::Path) -> symvault_hk::HkResult<Vec<LegacyItem>> {
        self.inner.enumerate(vault)
    }

    fn read(&self, item: &LegacyItem) -> Option<Zeroizing<Vec<u8>>> {
        assert!(
            self.seen.lock().unwrap().insert(item.name()),
            "legacy item read twice: {}",
            item.name()
        );
        self.inner.read(item)
    }

    fn delete(&self, item: &LegacyItem) -> bool {
        self.inner.delete(item)
    }
}

#[test]
fn agent_ignores_l5_and_l6_without_deleting_or_claiming_legacy_origin() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::L5);
    let l6 = legacy_items(dir.path())
        .into_iter()
        .find(|item| item.id == LegacyId::L6)
        .unwrap();
    backend.seed(&l6.item_ref(), b"stale-legacy-presence");
    let legacy = FakeLegacyKeychain::mirroring(backend.clone());
    MigrationEngine::new(backend.clone())
        .with_crypto(Arc::new(TestCrypto))
        .with_canary(Arc::new(symvault_hk::RecipientsCanary))
        .with_legacy_keychain(Arc::new(legacy))
        .with_prompt(Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }))
        .with_gate(Arc::new(TestGate {
            calls: AtomicUsize::new(0),
        }))
        .with_approval(Arc::new(Approval(true)))
        .with_passphrase(Arc::new(Fixed::new(PASSPHRASE)))
        .run(MigrationInput {
            vault: dir.path().to_path_buf(),
            kind: VaultKind::Agent,
            helper_registered: false,
            user_passphrase: Some(Zeroizing::new(PASSPHRASE.to_vec())),
        })
        .unwrap();
    let state = read_state(dir.path()).unwrap().unwrap();
    assert_eq!(state.state, MigrationState::Complete);
    assert_eq!(state.origin, "fresh");
    assert_eq!(state.legacy_pending, Vec::<String>::new());
    for id in [LegacyId::L5, LegacyId::L6] {
        let item = legacy_items(dir.path())
            .into_iter()
            .find(|item| item.id == id)
            .unwrap();
        assert!(state.legacy_ignored.contains(&item.name()));
        assert!(backend.exists(&item.item_ref()).unwrap(), "{id:?}");
    }
}

#[test]
fn each_legacy_item_is_read_at_most_once_per_run() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    let items = seed(&backend, dir.path(), Combo::AllStaleUserValid);
    let legacy = Arc::new(OnceLegacy {
        inner: FakeLegacyKeychain::mirroring(backend.clone()),
        seen: std::sync::Mutex::new(std::collections::BTreeSet::new()),
    });
    MigrationEngine::new(backend)
        .with_crypto(Arc::new(TestCrypto))
        .with_canary(Arc::new(symvault_hk::RecipientsCanary))
        .with_legacy_keychain(legacy.clone())
        .with_prompt(Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }))
        .with_gate(Arc::new(TestGate {
            calls: AtomicUsize::new(0),
        }))
        .with_approval(Arc::new(Approval(true)))
        .with_passphrase(Arc::new(Fixed::new(PASSPHRASE)))
        .run(main_input(dir.path(), Some(PASSPHRASE)))
        .unwrap();
    assert_eq!(legacy.seen.lock().unwrap().len(), items.len());
}

#[test]
fn write_ahead_names_targets_before_the_first_write() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::L1L2L3);
    let gate_key = ItemRef::new(dir.path(), ItemClass::GateKey);
    backend.inject(Fault::Write(gate_key.account.clone()));
    let failed = engine(
        backend.clone(),
        Arc::new(Prompt {
            grants: AtomicUsize::new(0),
        }),
        None,
    )
    .run(main_input(dir.path(), None));
    assert!(failed.is_err());
    for class in main_targets() {
        assert!(
            !backend.exists(&ItemRef::new(dir.path(), class)).unwrap(),
            "rollback must leave no untracked target: {class:?}"
        );
    }
    let record = read_state(dir.path()).unwrap().unwrap();
    assert!(record.written_targets.is_empty());
    assert_eq!(record.active_slot, None);
    assert_eq!(record.presence_slots, 0);
    assert_eq!(record.generation, 0);
}

#[test]
fn cutover_preserves_comments_and_unknown_config_keys() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed_identity(dir.path(), PASSPHRASE);
    let original = concat!(
        "# top-level note: keep this comment\n",
        "agents:\n",
        "  customAgent:\n",
        "    note: do not lose me\n",
        "security:\n",
        "  # policy comment\n",
        "  value_approval: required\n",
        "  approval_fallback: device_password\n",
        "vaultDir: /example/placeholder\n",
    );
    std::fs::write(dir.path().join("config.yaml"), original).unwrap();

    agent_engine(backend.clone(), None)
        .run(agent_input(dir.path()))
        .unwrap();

    let after = std::fs::read_to_string(dir.path().join("config.yaml")).unwrap();
    for fragment in [
        "# top-level note: keep this comment",
        "# policy comment",
        "customAgent:",
        "note: do not lose me",
        "vaultDir: /example/placeholder",
    ] {
        assert!(after.contains(fragment), "lost {fragment:?}: {after}");
    }
    let config = symvault_core::config::Config::load(dir.path().join("config.yaml")).unwrap();
    let gate = config
        .security
        .and_then(|security| security.gate.clone())
        .expect("gate");
    assert!(gate.mac.is_some() && gate.counter >= 1);
}

#[test]
fn an_unparseable_config_is_not_replaced_by_defaults_at_cutover() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed_identity(dir.path(), PASSPHRASE);
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "security: [this is not a mapping\n").unwrap();
    let err = agent_engine(backend.clone(), None)
        .run(agent_input(dir.path()))
        .unwrap_err();
    assert_eq!(err.code(), Code::Io);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "security: [this is not a mapping\n"
    );
}

#[test]
fn repair_presence_reseals_a_cutover_record_without_a_gate_mac() {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    seed(&backend, dir.path(), Combo::L2L3L4);
    let built = MigrationEngine::new(backend.clone())
        .with_crypto(Arc::new(TestCrypto))
        .with_canary(Arc::new(symvault_hk::RecipientsCanary))
        .with_legacy_keychain(Arc::new(DistinctLegacy::new(backend.clone())))
        .with_prompt(Arc::new(SequencePrompt {
            grants: AtomicUsize::new(0),
            allowed: 4,
        }))
        .with_passphrase(Arc::new(Fixed::new(PASSPHRASE)))
        .with_approval(Arc::new(Approval(true)))
        .with_gate(Arc::new(symvault_hk::Hk2GateSeal::new(backend.clone())));
    assert_eq!(
        built
            .run(main_input(dir.path(), Some(PASSPHRASE)))
            .unwrap()
            .state,
        MigrationState::Complete
    );

    // A crash between the P6 state write and the config MAC write: the state
    // says cutover, but the config carries no verifiable seal (M-G).
    let mut record = read_state(dir.path()).unwrap().unwrap();
    record.state = MigrationState::Cutover;
    symvault_hk::write_state(dir.path(), &record).unwrap();
    std::fs::write(
        dir.path().join("config.yaml"),
        "security:\n  value_approval: required\n  approval_fallback: none\n  gate:\n    counter: 1\n",
    )
    .unwrap();
    built
        .repair_presence(&main_input(dir.path(), Some(PASSPHRASE)))
        .unwrap();
    let config = std::fs::read_to_string(dir.path().join("config.yaml")).unwrap();
    assert!(
        config.contains("mac:"),
        "cutover must be re-sealed: {config}"
    );
}

#[test]
fn migrate_refuses_to_relabel_an_agent_record_as_main() {
    let dir = tempfile::tempdir().unwrap();
    write_state(
        dir.path(),
        &StateRecord {
            vault_kind: VaultKind::Agent,
            state: MigrationState::Complete,
            ..StateRecord::default()
        },
    )
    .unwrap();
    let built = engine(FakeKeychain::new(), Arc::new(NoPrompt), Some(PASSPHRASE));
    let error = built
        .run(main_input(dir.path(), Some(PASSPHRASE)))
        .expect_err("the recorded kind is immutable");
    assert_eq!(error.code(), Code::VaultKindMismatch);
    assert_eq!(error.reason(), "vault_kind_mismatch");
    assert_eq!(error.exit_code(), 9);
    assert_eq!(
        read_state(dir.path()).unwrap().unwrap().vault_kind,
        VaultKind::Agent
    );
}

#[test]
fn repair_presence_refuses_to_relabel_a_main_record_as_agent() {
    let dir = tempfile::tempdir().unwrap();
    write_state(
        dir.path(),
        &StateRecord {
            vault_kind: VaultKind::Main,
            state: MigrationState::NeedsAttention,
            ..StateRecord::default()
        },
    )
    .unwrap();
    let built = engine(FakeKeychain::new(), Arc::new(NoPrompt), Some(PASSPHRASE));
    let error = built
        .repair_presence(&agent_input(dir.path()))
        .expect_err("repair may not relabel a vault");
    assert_eq!(error.code(), Code::VaultKindMismatch);
    assert_eq!(
        read_state(dir.path()).unwrap().unwrap().vault_kind,
        VaultKind::Main
    );
}
