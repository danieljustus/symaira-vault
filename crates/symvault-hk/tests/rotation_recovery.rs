//! HK2 mechanism 3: R0–R9 rotation and C0–C11 startup recovery.
//!
//! Fault injection covers every journal phase in all three slot modes with a
//! fake Keychain and a temp vault; no real keychain, prompt or identity file
//! from Daniel's vault is touched.
use std::{
    fs,
    sync::{Arc, Mutex},
};

use zeroize::Zeroizing;

use symvault_hk::{
    Code, FakeClock, FakeKeychain, Fault, FaultHook, HkError, HkResult, IdentityCrypto, Journal,
    KeychainBackend, MigrationState, Phase, RecoveryOutcome, RotationEngine, RotationInput,
    RotationReport, RotationState, SlotMode, StateRecord, TestCrypto, write_journal, write_state,
};

/// R0 requires a completed HK3 migration (§4.2.10c); rotation engine tests
/// start from that authoritative state.
fn complete_state() -> StateRecord {
    StateRecord {
        state: MigrationState::Complete,
        error_codes: vec!["p8_complete".to_owned()],
        ..StateRecord::default()
    }
}

fn digest(bytes: &[u8]) -> String {
    symvault_core::gate::sha256_hex(bytes)
}

fn all_modes() -> [SlotMode; 3] {
    [SlotMode::Migrated, SlotMode::Absent, SlotMode::Declined]
}

fn all_phases() -> [Phase; 8] {
    [
        Phase::Begun,
        Phase::Staged,
        Phase::SlotWritten,
        Phase::SlotSkipped,
        Phase::PrevKept,
        Phase::Published,
        Phase::Flipped,
        Phase::Verified,
    ]
}

fn scenario(mode: SlotMode, phase: Phase) -> (tempfile::TempDir, FakeKeychain) {
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    // Impossible combinations in the C-table are normalised: `migrated` always
    // writes a slot (`slot_written`) and `absent|declined` always skips it.
    let phase = match (mode, phase) {
        (SlotMode::Migrated, Phase::SlotSkipped) => Phase::SlotWritten,
        (SlotMode::Absent | SlotMode::Declined, Phase::SlotWritten) => Phase::SlotSkipped,
        _ => phase,
    };
    let mut state = StateRecord {
        generation: 5,
        passphrase_presence: match mode {
            SlotMode::Migrated => symvault_hk::PassphrasePresence::Migrated,
            SlotMode::Absent => symvault_hk::PassphrasePresence::Absent,
            SlotMode::Declined => symvault_hk::PassphrasePresence::Declined,
        },
        presence_slots: u8::from(mode == SlotMode::Migrated),
        active_slot: (mode == SlotMode::Migrated).then_some(1),
        ..StateRecord::default()
    };
    if matches!(phase, Phase::Flipped | Phase::Verified) {
        // R6 already ran before these phases were journaled.
        state.generation = 6;
        if mode == SlotMode::Migrated {
            state.active_slot = Some(2);
        }
    }
    state.mark_in_progress(phase.as_str(), "clock-1".to_owned());
    write_state(dir.path(), &state).unwrap();
    fs::write(dir.path().join("identity.age"), b"OLD").unwrap();

    let mut journal = Journal::new(
        phase,
        mode,
        (mode == SlotMode::Migrated).then_some(1),
        (mode == SlotMode::Migrated).then_some(2),
        5,
        digest(b"OLD"),
        "clock-1".to_owned(),
    );
    journal.new_digest = Some(digest(b"NEW"));
    if matches!(phase, Phase::Published | Phase::Flipped | Phase::Verified) {
        journal.canary = symvault_hk::rotation::Canary::Passed;
        fs::write(dir.path().join("identity.age"), b"NEW").unwrap();
        fs::write(dir.path().join("identity.age.prev"), b"OLD").unwrap();
    } else if phase != Phase::Begun {
        // R1 journals before R2 writes `.new`; a `begun` scenario has neither.
        fs::write(dir.path().join("identity.age.new"), b"NEW").unwrap();
        if phase == Phase::PrevKept {
            fs::write(dir.path().join("identity.age.prev"), b"OLD").unwrap();
        }
    }
    if mode == SlotMode::Migrated {
        if matches!(
            phase,
            Phase::SlotWritten
                | Phase::PrevKept
                | Phase::Published
                | Phase::Flipped
                | Phase::Verified
        ) {
            let slot =
                symvault_hk::ItemRef::new(dir.path(), symvault_hk::ItemClass::PassphraseSlot(2));
            backend.seed(&slot, b"new-passphrase");
        }
        let old = symvault_hk::ItemRef::new(dir.path(), symvault_hk::ItemClass::PassphraseSlot(1));
        backend.seed(&old, b"old-passphrase");
    }
    write_journal(dir.path(), &journal).unwrap();
    (dir, backend)
}

#[test]
fn roll_forward_from_prev_kept_refuses_a_pending_canary() {
    let (dir, backend) = scenario(SlotMode::Absent, Phase::PrevKept);
    let mut journal = symvault_hk::read_journal(dir.path()).unwrap().unwrap();
    journal.canary = symvault_hk::rotation::Canary::Pending;
    write_journal(dir.path(), &journal).unwrap();
    // The live file carries the NEW digest, as if R8 had run before R9.
    fs::write(dir.path().join("identity.age"), b"NEW").unwrap();
    let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
    assert_eq!(
        outcome,
        RecoveryOutcome::Incomplete {
            phase: "prev_kept".to_owned(),
        },
        "a pending canary must not be rolled forward"
    );
}

#[test]
fn every_crash_prefix_recovers_to_one_decided_outcome_in_all_slot_modes() {
    for mode in all_modes() {
        for phase in all_phases() {
            let (dir, backend) = scenario(mode, phase);
            let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
            let live = fs::read(dir.path().join("identity.age")).unwrap();
            let state = symvault_hk::read_state(dir.path()).unwrap().unwrap();
            assert_eq!(
                state.rotation.state,
                RotationState::None,
                "{mode:?} {phase:?}"
            );
            assert!(
                !dir.path().join(".rotation.json").exists(),
                "{mode:?} {phase:?}"
            );
            assert!(
                dir.path().join(".rotation.lock").exists(),
                "the lock inode must survive recovery: {mode:?} {phase:?}"
            );
            assert!(
                !dir.path().join("identity.age.new").exists(),
                "{mode:?} {phase:?}"
            );
            assert!(
                !dir.path().join("identity.age.prev").exists(),
                "{mode:?} {phase:?}"
            );
            if matches!(phase, Phase::Published | Phase::Flipped | Phase::Verified) {
                assert_eq!(
                    outcome,
                    RecoveryOutcome::Complete {
                        postcheck_required: mode == SlotMode::Migrated
                    },
                    "{mode:?} {phase:?}"
                );
                assert_eq!(live, b"NEW", "{mode:?} {phase:?}");
                assert_eq!(state.generation, 6, "{mode:?} {phase:?}");
            } else {
                assert_eq!(outcome, RecoveryOutcome::RolledBack, "{mode:?} {phase:?}");
                assert_eq!(live, b"OLD", "{mode:?} {phase:?}");
                assert_eq!(state.generation, 5, "{mode:?} {phase:?}");
            }
            if mode == SlotMode::Migrated
                && matches!(phase, Phase::Published | Phase::Flipped | Phase::Verified)
            {
                assert_eq!(state.active_slot, Some(2), "{mode:?} {phase:?}");
                let old_slot = symvault_hk::ItemRef::new(
                    dir.path(),
                    symvault_hk::ItemClass::PassphraseSlot(1),
                );
                assert!(!backend.exists(&old_slot).unwrap(), "old slot retired");
            }
        }
    }
}

#[test]
fn crash_inside_the_publication_rename_is_decided_by_digest() {
    for mode in all_modes() {
        // C5 old branch: journal says published but the file is still old.
        let (dir, backend) = scenario(mode, Phase::Published);
        fs::write(dir.path().join("identity.age"), b"OLD").unwrap();
        let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
        assert_eq!(outcome, RecoveryOutcome::RolledBack, "{mode:?}");
        assert_eq!(fs::read(dir.path().join("identity.age")).unwrap(), b"OLD");
        // C5 new branch: journal says published and the file is new.
        let (dir, backend) = scenario(mode, Phase::Published);
        let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
        assert_eq!(
            outcome,
            RecoveryOutcome::Complete {
                postcheck_required: mode == SlotMode::Migrated
            }
        );
    }
}

#[test]
fn identity_age_absent_uses_the_new_or_prev_digest_c10() {
    for mode in all_modes() {
        let (dir, backend) = scenario(mode, Phase::PrevKept);
        let mut journal = symvault_hk::read_journal(dir.path()).unwrap().unwrap();
        journal.canary = symvault_hk::rotation::Canary::Passed;
        write_journal(dir.path(), &journal).unwrap();
        fs::remove_file(dir.path().join("identity.age")).unwrap();
        let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
        assert_eq!(
            outcome,
            RecoveryOutcome::Complete {
                postcheck_required: mode == SlotMode::Migrated
            },
            "{mode:?}"
        );
        assert_eq!(fs::read(dir.path().join("identity.age")).unwrap(), b"NEW");

        let (dir, backend) = scenario(mode, Phase::PrevKept);
        fs::remove_file(dir.path().join("identity.age")).unwrap();
        fs::write(dir.path().join("identity.age.new"), b"CORRUPT").unwrap();
        let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
        assert_eq!(outcome, RecoveryOutcome::RolledBack, "{mode:?}");
        assert_eq!(fs::read(dir.path().join("identity.age")).unwrap(), b"OLD");
    }
}

#[test]
fn journal_contradictions_are_c11_and_delete_nothing() {
    let (dir, backend) = scenario(SlotMode::Migrated, Phase::Published);
    let mut journal = symvault_hk::read_journal(dir.path()).unwrap().unwrap();
    journal.canary = symvault_hk::rotation::Canary::Pending;
    write_journal(dir.path(), &journal).unwrap();
    let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
    assert!(matches!(outcome, RecoveryOutcome::Incomplete { .. }));
    assert_eq!(
        symvault_hk::read_state(dir.path())
            .unwrap()
            .unwrap()
            .rotation
            .state,
        RotationState::Incomplete
    );
    assert!(fs::read(dir.path().join("identity.age")).unwrap() == b"NEW");
    assert!(dir.path().join(".rotation.json").exists());

    let (dir, backend) = scenario(SlotMode::Migrated, Phase::Published);
    let old = symvault_hk::ItemRef::new(dir.path(), symvault_hk::ItemClass::PassphraseSlot(2));
    // Clear the only spare by deleting it with a separate backend view.
    let empty = FakeKeychain::new();
    let outcome = symvault_hk::recover(dir.path(), &empty).unwrap();
    assert!(matches!(outcome, RecoveryOutcome::Incomplete { .. }));
    let _ = (backend, old);
}

#[test]
fn deletion_fault_during_cleanup_is_retried_by_the_next_recovery() {
    let (dir, backend) = scenario(SlotMode::Migrated, Phase::Verified);
    let old = symvault_hk::ItemRef::new(dir.path(), symvault_hk::ItemClass::PassphraseSlot(1));
    backend.inject(Fault::Delete(old.account.clone()));
    assert!(symvault_hk::recover(dir.path(), &backend).is_err());
    assert!(
        dir.path().join(".rotation.json").exists(),
        "journal remains for retry"
    );
    let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
    assert_eq!(
        outcome,
        RecoveryOutcome::Complete {
            postcheck_required: true
        }
    );
    assert!(!backend.exists(&old).unwrap());
}

#[test]
fn full_rotation_r0_to_r7_completes_in_all_slot_modes() {
    for mode in all_modes() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FakeKeychain::new();
        let old = symvault_hk::ItemRef::new(dir.path(), symvault_hk::ItemClass::PassphraseSlot(1));
        if mode == SlotMode::Migrated {
            backend.seed(&old, b"old-passphrase");
        }
        fs::write(dir.path().join("identity.age"), b"OLD-IDENTITY").unwrap();
        let state = StateRecord {
            active_slot: (mode == SlotMode::Migrated).then_some(1),
            presence_slots: u8::from(mode == SlotMode::Migrated),
            passphrase_presence: match mode {
                SlotMode::Migrated => symvault_hk::PassphrasePresence::Migrated,
                SlotMode::Absent => symvault_hk::PassphrasePresence::Absent,
                SlotMode::Declined => symvault_hk::PassphrasePresence::Declined,
            },
            ..complete_state()
        };
        write_state(dir.path(), &state).unwrap();
        let engine = RotationEngine::new(backend.clone(), TestCrypto, Arc::new(FakeClock::new(7)));
        let report = engine
            .rotate(RotationInput {
                vault: dir.path().to_owned(),
                identity: Zeroizing::new(b"NEW-IDENTITY".to_vec()),
                new_passphrase: Zeroizing::new(b"a-brand-new-passphrase".to_vec()),
                slot_mode: mode,
                old_slot: (mode == SlotMode::Migrated).then_some(1),
                spare_slot: (mode == SlotMode::Migrated).then_some(2),
            })
            .unwrap();
        assert_eq!(
            report,
            RotationReport::Complete {
                generation: 1,
                postcheck_required: mode == SlotMode::Migrated,
            }
        );
        let published = fs::read(dir.path().join("identity.age")).unwrap();
        assert_ne!(
            published, b"NEW-IDENTITY",
            "identity.age holds the scrypt envelope"
        );
        assert_eq!(
            TestCrypto
                .decrypt(&published, b"a-brand-new-passphrase")
                .unwrap(),
            b"NEW-IDENTITY"
        );
        assert!(!dir.path().join(".rotation.json").exists());
        assert!(
            dir.path().join(".rotation.lock").exists(),
            "the lock inode must survive R7 cleanup"
        );
        let final_state = symvault_hk::read_state(dir.path()).unwrap().unwrap();
        assert_eq!(final_state.rotation.state, RotationState::None);
        assert_eq!(final_state.generation, 1);
        let slot_writes = backend
            .writes()
            .iter()
            .filter(|account| account.contains("passphrase-presence"))
            .count();
        assert_eq!(slot_writes, usize::from(mode == SlotMode::Migrated));
    }
}

#[test]
fn age_crypto_seam_can_encrypt_and_decrypt_a_real_identity() {
    let identity = symvault_crypto::generate_identity();
    let text = symvault_crypto::identity_string(&identity);
    let crypto = symvault_hk::AgeCrypto::with_work_factor(10);
    let envelope = crypto
        .encrypt(text.as_bytes(), b"a-real-passphrase")
        .unwrap();
    let recovered = crypto.decrypt(&envelope, b"a-real-passphrase").unwrap();
    assert_eq!(recovered, text.as_bytes());
    assert!(crypto.decrypt(&envelope, b"wrong-passphrase").is_err());
}

// C-1: a kill inside the R5 rename leaves phase `prev_kept` but the live file
// already holds the NEW ciphertext. The digest, not the phase, decides.
#[test]
fn prev_kept_with_a_published_live_file_rolls_forward_in_all_slot_modes() {
    for mode in all_modes() {
        let (dir, backend) = scenario(mode, Phase::PrevKept);
        // After the R5 rename there is no separate `.new` file left.
        fs::remove_file(dir.path().join("identity.age.new")).unwrap();
        fs::write(dir.path().join("identity.age"), b"NEW").unwrap();
        let mut journal = symvault_hk::read_journal(dir.path()).unwrap().unwrap();
        journal.canary = symvault_hk::rotation::Canary::Passed;
        write_journal(dir.path(), &journal).unwrap();

        let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
        assert_eq!(
            outcome,
            RecoveryOutcome::Complete {
                postcheck_required: mode == SlotMode::Migrated
            },
            "{mode:?}"
        );
        assert_eq!(fs::read(dir.path().join("identity.age")).unwrap(), b"NEW");
        assert!(!dir.path().join("identity.age.prev").exists(), "{mode:?}");
        assert!(!dir.path().join("identity.age.new").exists(), "{mode:?}");
        let state = symvault_hk::read_state(dir.path()).unwrap().unwrap();
        assert_eq!(state.generation, 6, "{mode:?}");
        assert_eq!(state.rotation.state, RotationState::None, "{mode:?}");
        assert_eq!(
            state.active_slot,
            (mode == SlotMode::Migrated).then_some(2),
            "{mode:?}"
        );
        if mode == SlotMode::Migrated {
            let spare =
                symvault_hk::ItemRef::new(dir.path(), symvault_hk::ItemClass::PassphraseSlot(2));
            let old =
                symvault_hk::ItemRef::new(dir.path(), symvault_hk::ItemClass::PassphraseSlot(1));
            assert!(
                backend.exists(&spare).unwrap(),
                "spare is the new active slot"
            );
            assert!(!backend.exists(&old).unwrap(), "old slot retired");
        }
    }
}

// I-1: every rollback arm deletes the journal-named spare and keeps the old
// slot, including the window where the slot was written but R4 has not run.
#[test]
fn rollback_removes_the_written_spare_but_keeps_the_old_slot() {
    for (phase, prepare) in [
        (Phase::SlotWritten, true),
        (Phase::PrevKept, true),
        (Phase::Staged, false),
    ] {
        let (dir, backend) = scenario(SlotMode::Migrated, phase);
        let spare =
            symvault_hk::ItemRef::new(dir.path(), symvault_hk::ItemClass::PassphraseSlot(2));
        let old = symvault_hk::ItemRef::new(dir.path(), symvault_hk::ItemClass::PassphraseSlot(1));
        // `prepare` models a slot write whose journal phase was not yet written.
        if prepare {
            assert!(backend.exists(&spare).unwrap(), "{phase:?}");
        }
        let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
        assert_eq!(outcome, RecoveryOutcome::RolledBack, "{phase:?}");
        assert!(
            !backend.exists(&spare).unwrap(),
            "spare removed for {phase:?}"
        );
        assert!(backend.exists(&old).unwrap(), "old slot survives {phase:?}");
        let state = symvault_hk::read_state(dir.path()).unwrap().unwrap();
        assert_eq!(state.active_slot, Some(1), "{phase:?}");
        assert_eq!(state.generation, 5, "{phase:?}");
        assert_eq!(fs::read(dir.path().join("identity.age")).unwrap(), b"OLD");
    }
}

// I-4: C10 must honour phase/canary/state, and roll-forward must not bump the
// generation twice when the crash was between the R6 state and journal writes.
#[test]
fn c10_arms_respect_phase_and_canary() {
    for mode in all_modes() {
        // Neither canary nor phase permits publication from `staged`.
        let (dir, backend) = scenario(mode, Phase::Staged);
        fs::remove_file(dir.path().join("identity.age")).unwrap();
        let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
        assert!(
            matches!(outcome, RecoveryOutcome::Incomplete { .. }),
            "{mode:?}: staged with pending canary"
        );
        assert!(!dir.path().join("identity.age").exists(), "{mode:?}");

        // `.prev` is not authoritative after the pointer was flipped.
        let (dir, backend) = scenario(mode, Phase::Flipped);
        fs::remove_file(dir.path().join("identity.age")).unwrap();
        fs::write(dir.path().join("identity.age.new"), b"CORRUPT").unwrap();
        let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
        assert!(
            matches!(outcome, RecoveryOutcome::Incomplete { .. }),
            "{mode:?}: flipped cannot roll back from .prev"
        );
        assert!(!dir.path().join("identity.age").exists(), "{mode:?}");
    }
}

#[test]
fn crash_between_r6_state_write_and_journal_bumps_generation_once() {
    for mode in all_modes() {
        let (dir, backend) = scenario(mode, Phase::Published);
        let mut state = symvault_hk::read_state(dir.path()).unwrap().unwrap();
        state.generation = 6;
        if mode == SlotMode::Migrated {
            state.active_slot = Some(2);
        }
        write_state(dir.path(), &state).unwrap();
        let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
        assert_eq!(
            outcome,
            RecoveryOutcome::Complete {
                postcheck_required: mode == SlotMode::Migrated
            },
            "{mode:?}"
        );
        let final_state = symvault_hk::read_state(dir.path()).unwrap().unwrap();
        assert_eq!(final_state.generation, 6, "{mode:?}: exactly one bump");
        assert_eq!(
            final_state.active_slot,
            (mode == SlotMode::Migrated).then_some(2),
            "{mode:?}"
        );
    }
}

// I-10: kill the real engine at every R1–R7 boundary (and every cleanup
// boundary) instead of hand-building crash fixtures. The hook fails one
// checkpoint, then startup recovery decides from the journal and digests.
#[test]
fn engine_fault_at_every_phase_recovers_to_one_decided_outcome() {
    const CHECKPOINTS: &[&str] = &[
        "begun",
        "staged",
        "staged-canary",
        "slot",
        "prev",
        "published",
        "flipped-state",
        "flipped",
        "verified",
        "cleanup-old-slot",
        "cleanup-prev",
        "cleanup-marker",
        "cleanup-journal",
    ];
    const NEW_IDENTITY: &[u8] = b"NEW-IDENTITY";
    const NEW_PASSPHRASE: &[u8] = b"a-brand-new-passphrase";

    for mode in all_modes() {
        for checkpoint in CHECKPOINTS {
            // The old-slot deletion only exists in migrated mode; the hook
            // never fires there, so the engine finishes normally.
            let fires = !(*checkpoint == "cleanup-old-slot" && mode != SlotMode::Migrated);
            let dir = tempfile::tempdir().unwrap();
            let backend = FakeKeychain::new();
            let old =
                symvault_hk::ItemRef::new(dir.path(), symvault_hk::ItemClass::PassphraseSlot(1));
            if mode == SlotMode::Migrated {
                backend.seed(&old, b"OLD-PASSPHRASE");
            }
            fs::write(dir.path().join("identity.age"), b"OLD-IDENTITY").unwrap();
            let state = StateRecord {
                active_slot: (mode == SlotMode::Migrated).then_some(1),
                presence_slots: u8::from(mode == SlotMode::Migrated),
                passphrase_presence: match mode {
                    SlotMode::Migrated => symvault_hk::PassphrasePresence::Migrated,
                    SlotMode::Absent => symvault_hk::PassphrasePresence::Absent,
                    SlotMode::Declined => symvault_hk::PassphrasePresence::Declined,
                },
                ..complete_state()
            };
            write_state(dir.path(), &state).unwrap();
            let fired = Arc::new(Mutex::new(false));
            let hook: Arc<FaultHook> = {
                let fired = Arc::clone(&fired);
                Arc::new(move |label: &str| {
                    if label == *checkpoint {
                        *fired.lock().unwrap() = true;
                        Err(HkError::new(Code::FaultInjected))
                    } else {
                        Ok(())
                    }
                })
            };
            let engine =
                RotationEngine::new(backend.clone(), TestCrypto, Arc::new(FakeClock::new(7)))
                    .with_fault_hook(hook);
            let result = engine.rotate(RotationInput {
                vault: dir.path().to_owned(),
                identity: Zeroizing::new(NEW_IDENTITY.to_vec()),
                new_passphrase: Zeroizing::new(NEW_PASSPHRASE.to_vec()),
                slot_mode: mode,
                old_slot: (mode == SlotMode::Migrated).then_some(1),
                spare_slot: (mode == SlotMode::Migrated).then_some(2),
            });
            let label = format!("{mode:?} {checkpoint}");
            assert_eq!(*fired.lock().unwrap(), fires, "{label}: hook fired");
            if fires {
                assert!(
                    matches!(result, Err(ref error) if error.code() == Code::FaultInjected),
                    "{label}: {result:?}"
                );
            } else {
                assert_eq!(
                    result.unwrap(),
                    RotationReport::Complete {
                        generation: 1,
                        postcheck_required: mode == SlotMode::Migrated,
                    },
                    "{label}"
                );
            }
            // `rotate` already recovered on failure; a second startup recovery
            // must be a no-op, proving the decision is idempotent.
            assert_eq!(
                symvault_hk::recover(dir.path(), &backend).unwrap(),
                RecoveryOutcome::None,
                "{label}: recovery settled"
            );
            let residue = [".rotation.json", "identity.age.new", "identity.age.prev"]
                .iter()
                .filter(|name| dir.path().join(name).exists())
                .copied()
                .collect::<Vec<_>>();
            assert!(residue.is_empty(), "{label}: residue {residue:?}");
            let final_state = symvault_hk::read_state(dir.path()).unwrap().unwrap();
            assert_eq!(final_state.rotation.state, RotationState::None, "{label}");
            let rolled_back = matches!(
                checkpoint,
                &"begun" | &"staged" | &"staged-canary" | &"slot" | &"prev"
            );
            let spare =
                symvault_hk::ItemRef::new(dir.path(), symvault_hk::ItemClass::PassphraseSlot(2));
            if rolled_back {
                assert_eq!(
                    fs::read(dir.path().join("identity.age")).unwrap(),
                    b"OLD-IDENTITY",
                    "{label}"
                );
                assert_eq!(final_state.generation, 0, "{label}");
                assert_eq!(
                    final_state.active_slot,
                    (mode == SlotMode::Migrated).then_some(1),
                    "{label}"
                );
                assert!(!backend.exists(&spare).unwrap(), "{label}: spare deleted");
                if mode == SlotMode::Migrated {
                    assert!(backend.exists(&old).unwrap(), "{label}: old slot kept");
                }
            } else {
                let published = fs::read(dir.path().join("identity.age")).unwrap();
                assert_eq!(
                    TestCrypto.decrypt(&published, NEW_PASSPHRASE).unwrap(),
                    NEW_IDENTITY,
                    "{label}: live identity decrypts with the new passphrase"
                );
                assert_eq!(final_state.generation, 1, "{label}: one bump");
                assert_eq!(
                    final_state.active_slot,
                    (mode == SlotMode::Migrated).then_some(2),
                    "{label}"
                );
                assert_eq!(
                    final_state.presence_slots,
                    u8::from(mode == SlotMode::Migrated),
                    "{label}"
                );
                if mode == SlotMode::Migrated {
                    assert!(backend.exists(&spare).unwrap(), "{label}: spare promoted");
                    assert!(!backend.exists(&old).unwrap(), "{label}: old slot retired");
                }
            }
        }
    }
}

// I-10: engine-level failures that never reach the journal flip, plus the
// C8/C9/C10/C11 rows that hand-built fixtures previously skipped.
#[test]
fn engine_failures_leave_the_old_identity_and_no_journal() {
    struct BadCrypto;
    impl IdentityCrypto for BadCrypto {
        fn recipient(&self, identity: &[u8]) -> HkResult<String> {
            Ok(String::from_utf8(identity.to_vec()).unwrap())
        }
        fn encrypt(&self, identity: &[u8], passphrase: &[u8]) -> HkResult<Vec<u8>> {
            TestCrypto.encrypt(identity, passphrase)
        }
        fn decrypt(&self, _envelope: &[u8], _passphrase: &[u8]) -> HkResult<Vec<u8>> {
            Ok(b"DIFFERENT-IDENTITY".to_vec())
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let backend = FakeKeychain::new();
    fs::write(dir.path().join("identity.age"), b"OLD-IDENTITY").unwrap();
    write_state(dir.path(), &complete_state()).unwrap();
    let engine = RotationEngine::new(backend.clone(), BadCrypto, Arc::new(FakeClock::new(7)));
    let result = engine.rotate(RotationInput {
        vault: dir.path().to_owned(),
        identity: Zeroizing::new(b"NEW-IDENTITY".to_vec()),
        new_passphrase: Zeroizing::new(b"a-brand-new-passphrase".to_vec()),
        slot_mode: SlotMode::Absent,
        old_slot: None,
        spare_slot: None,
    });
    assert!(
        matches!(result, Err(ref error) if error.code() == Code::RotationFailed),
        "canary mismatch: {result:?}"
    );
    assert_eq!(
        fs::read(dir.path().join("identity.age")).unwrap(),
        b"OLD-IDENTITY"
    );
    assert!(!dir.path().join(".rotation.json").exists());
    assert!(!dir.path().join("identity.age.new").exists());
}

#[test]
fn recovery_subsets_c8_c9_c10_c11_and_concurrent_recovery() {
    for mode in all_modes() {
        // C8: `.prev` was already removed while the live file stayed NEW.
        let (dir, backend) = scenario(mode, Phase::Published);
        fs::remove_file(dir.path().join("identity.age.prev")).unwrap();
        assert_eq!(
            symvault_hk::recover(dir.path(), &backend).unwrap(),
            RecoveryOutcome::Complete {
                postcheck_required: mode == SlotMode::Migrated
            },
            "{mode:?} C8"
        );

        // C9: marker cleared but journal still present.
        let (dir, backend) = scenario(mode, Phase::Verified);
        let mut state = symvault_hk::read_state(dir.path()).unwrap().unwrap();
        state.clear_marker();
        write_state(dir.path(), &state).unwrap();
        assert_eq!(
            symvault_hk::recover(dir.path(), &backend).unwrap(),
            RecoveryOutcome::Complete {
                postcheck_required: mode == SlotMode::Migrated
            },
            "{mode:?} C9"
        );

        // C10 in another phase, and neither digest matching: incomplete,
        // journal kept for a human, no deletion of the live file.
        let (dir, backend) = scenario(mode, Phase::Published);
        let mut journal = symvault_hk::read_journal(dir.path()).unwrap().unwrap();
        journal.new_digest = Some(digest(b"NEVER-PUBLISHED"));
        write_journal(dir.path(), &journal).unwrap();
        let outcome = symvault_hk::recover(dir.path(), &backend).unwrap();
        assert!(
            matches!(outcome, RecoveryOutcome::Incomplete { .. }),
            "{mode:?} C10"
        );
        assert_eq!(fs::read(dir.path().join("identity.age")).unwrap(), b"NEW");
        assert!(dir.path().join(".rotation.json").exists(), "{mode:?} C10");

        // Concurrent recovery: both processes take the same lock and only one
        // performs the transition; neither leaves residue or double-bumps.
        let (dir, backend) = scenario(mode, Phase::Verified);
        let outcomes = std::thread::scope(|scope| {
            let first = scope.spawn(|| symvault_hk::recover(dir.path(), &backend));
            let second = scope.spawn(|| symvault_hk::recover(dir.path(), &backend));
            [
                first.join().unwrap().unwrap(),
                second.join().unwrap().unwrap(),
            ]
        });
        assert_eq!(
            outcomes
                .iter()
                .filter(|o| matches!(o, RecoveryOutcome::Complete { .. }))
                .count(),
            1,
            "{mode:?}: exactly one recovery did the work"
        );
        assert!(outcomes.iter().all(|o| matches!(
            o,
            RecoveryOutcome::Complete { .. } | RecoveryOutcome::None | RecoveryOutcome::InProgress
        )));
        assert_eq!(
            symvault_hk::read_state(dir.path())
                .unwrap()
                .unwrap()
                .generation,
            6,
            "{mode:?}: single generation bump"
        );
        assert!(!dir.path().join("identity.age.prev").exists(), "{mode:?}");
    }

    // C11: unreadable (truncated) journal must not delete anything.
    let (dir, backend) = scenario(SlotMode::Migrated, Phase::Published);
    fs::write(dir.path().join(".rotation.json"), b"{").unwrap();
    let result = symvault_hk::recover(dir.path(), &backend);
    assert!(
        matches!(
            result,
            Err(ref error) if error.code() == Code::RotationIncomplete
        ) || matches!(result, Ok(RecoveryOutcome::Incomplete { .. })),
        "C11 must fail closed: {result:?}"
    );
    assert_eq!(fs::read(dir.path().join("identity.age")).unwrap(), b"NEW");
    let spare = symvault_hk::ItemRef::new(dir.path(), symvault_hk::ItemClass::PassphraseSlot(2));
    assert!(backend.exists(&spare).unwrap(), "C11 deletes nothing");
}
