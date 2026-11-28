//! HK2 mechanism 3: R0–R9 rotation and C0–C11 startup recovery.
//!
//! Fault injection covers every journal phase in all three slot modes with a
//! fake Keychain and a temp vault; no real keychain, prompt or identity file
//! from Daniel's vault is touched.
use std::{fs, sync::Arc};

use symvault_hk::{
    FakeClock, FakeKeychain, Fault, IdentityCrypto, Journal, KeychainBackend, Phase,
    RecoveryOutcome, RotationEngine, RotationInput, RotationReport, RotationState, SlotMode,
    StateRecord, TestCrypto, write_journal, write_state,
};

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
    let mut state = StateRecord {
        generation: 5,
        passphrase_presence: match mode {
            SlotMode::Migrated => symvault_hk::PassphrasePresence::Migrated,
            _ => symvault_hk::PassphrasePresence::Absent,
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
    } else {
        fs::write(dir.path().join("identity.age.new"), b"NEW").unwrap();
        if phase == Phase::PrevKept {
            fs::write(dir.path().join("identity.age.prev"), b"OLD").unwrap();
        }
    }
    if mode == SlotMode::Migrated {
        if matches!(
            phase,
            Phase::SlotWritten | Phase::Published | Phase::Flipped | Phase::Verified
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
                !dir.path().join(".rotation.lock").exists(),
                "{mode:?} {phase:?}"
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
            passphrase_presence: if mode == SlotMode::Migrated {
                symvault_hk::PassphrasePresence::Migrated
            } else {
                symvault_hk::PassphrasePresence::Absent
            },
            ..StateRecord::default()
        };
        write_state(dir.path(), &state).unwrap();
        let engine = RotationEngine::new(backend.clone(), TestCrypto, Arc::new(FakeClock::new(7)));
        let report = engine
            .rotate(RotationInput {
                vault: dir.path().to_owned(),
                identity: b"NEW-IDENTITY".to_vec(),
                new_passphrase: b"a-brand-new-passphrase".to_vec(),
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
        assert!(!dir.path().join(".rotation.lock").exists());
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
