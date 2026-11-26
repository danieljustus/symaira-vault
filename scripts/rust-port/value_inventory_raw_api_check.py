#!/usr/bin/env python3
"""Prove every banned raw value API rejects an unreviewed downstream call.

The probe is a throwaway crate outside the product workspace: it crosses the
same public API boundary as CLI/MCP/FFI consumers, with its own
``#![deny(clippy::disallowed_methods)]`` and a copy of the repository's
clippy.toml. Every configured prohibited path needs a type-correct call here;
a missing call is a guard failure, not a skipped probe. The second probe is a
supported-API control that must compile cleanly.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

CALLS = {
    'symvault_crypto::decrypt': '''
pub fn p_decrypt(ciphertext: &[u8], identity: &Identity) {
    let _ = symvault_crypto::decrypt(ciphertext, identity);
}''',
    'symvault_crypto::decrypt_bounded': '''
pub fn p_decrypt_bounded(ciphertext: &[u8], identity: &Identity) {
    let _ = symvault_crypto::decrypt_bounded(ciphertext, identity, 1024);
}''',
    'symvault_crypto::entry_decryptor': '''
pub fn p_entry_decryptor(raw: &[u8]) {
    let _ = symvault_crypto::entry_decryptor(raw);
}''',
    'symvault_core::secret::Secret::expose_secret': '''
pub fn p_expose(secret: &Secret<String>) -> &String {
    secret.expose_secret()
}''',
    'symvault_core::secret::Secret::expose_secret_mut': '''
pub fn p_expose_mut(secret: &mut Secret<String>) -> &mut String {
    secret.expose_secret_mut()
}''',
    'symvault_store::Store::get': '''
pub fn p_store_get(store: &Store, path: &str, identity: &Identity) -> Result<Entry, StoreError> {
    store.get(path, identity)
}''',
    'symvault_store::ReadSession::get': '''
pub fn p_session_get(session: &ReadSession<'_>, path: &str) -> Result<Entry, StoreError> {
    session.get(path)
}''',
    'symvault_crypto::decrypt_scrypt': '''
pub fn p_decrypt_scrypt(ciphertext: &[u8], passphrase: &SecretBytes) {
    let _ = symvault_crypto::decrypt_scrypt(ciphertext, passphrase);
}''',
    'symvault_crypto::decrypt_argon2id': '''
pub fn p_decrypt_argon2id(ciphertext: &[u8], passphrase: &SecretBytes) {
    let _ = symvault_crypto::decrypt_argon2id(ciphertext, passphrase);
}''',
    'symvault_crypto::decrypt_index': '''
pub fn p_decrypt_index(ciphertext: &[u8], identity: &Identity, salt: &[u8]) {
    let _ = symvault_crypto::decrypt_index(ciphertext, identity, salt);
}''',
    'symvault_crypto::decrypt_identity': '''
pub fn p_decrypt_identity(ciphertext: &[u8], passphrase: &SecretBytes) {
    let _ = symvault_crypto::decrypt_identity(ciphertext, passphrase);
}''',
    'symvault_crypto::decrypt_identity_for_legacy_kdf_migration': '''
pub fn p_decrypt_identity_legacy(ciphertext: &[u8], passphrase: &SecretBytes) {
    let _ = symvault_crypto::decrypt_identity_for_legacy_kdf_migration(ciphertext, passphrase);
}''',
    'symvault_crypto::recover_zero_key_identity': '''
pub fn p_recover_zero_key(raw: &[u8], len: usize, authority: ZeroKeyAuthority<'_>) {
    let _ = symvault_crypto::recover_zero_key_identity(raw, len, authority);
}''',
    'symvault_crypto::recover_zero_key_identity_with_authorities': '''
pub fn p_recover_zero_key_many(raw: &[u8], len: usize, authorities: &[ZeroKeyAuthority<'_>]) {
    let _ = symvault_crypto::recover_zero_key_identity_with_authorities(raw, len, authorities);
}''',
    'symvault_store::Store::entry_snapshot': '''
pub fn p_entry_snapshot(
    store: &Store,
    path: &str,
    identity: &Identity,
) -> Result<(VersionToken, Entry), StoreError> {
    store.entry_snapshot(path, identity)
}''',
    'symvault_store::decode_entry_plaintext': '''
pub fn p_decode_plaintext(plaintext: &[u8], logical: &str) -> Result<Entry, StoreError> {
    symvault_store::decode_entry_plaintext(plaintext, logical)
}''',
}

PREAMBLE = '''#![deny(clippy::disallowed_methods)]
use symvault_core::gate::VersionToken;
use symvault_core::secret::Secret;
use symvault_crypto::{Identity, SecretBytes, ZeroKeyAuthority};
use symvault_store::{Entry, ReadSession, Store, StoreError};
'''

SUPPORTED = '''#![deny(clippy::disallowed_methods)]
use symvault_core::gate::ApprovedCall;
use symvault_crypto::Identity;
use symvault_store::{Entry, Store, StoreError};

pub fn supported_release(
    store: &Store,
    call: &ApprovedCall,
    path: &str,
    identity: &Identity,
) -> Result<Entry, StoreError> {
    store.release(call, path, identity)
}
'''


def run_cargo(cargo, manifest, expect_rc):
    env = os.environ.copy()
    env['CLIPPY_CONF_DIR'] = str(manifest.parent)
    env['CARGO_INCREMENTAL'] = '0'
    result = subprocess.run(
        [*cargo, 'clippy', '--manifest-path', str(manifest), '--lib', '--color', 'never'],
        cwd=manifest.parent, env=env, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, check=False,
    )
    if (result.returncode == 0) != (expect_rc == 0):
        sys.exit(f'probe {manifest.name}: expected rc {expect_rc}, got {result.returncode}\n'
                 f'{result.stdout}')
    return result.stdout


def main():
    cargo = sys.argv[1:]
    if not cargo:
        sys.exit('usage: value_inventory_raw_api_check.py CARGO [launcher arguments]')
    config = tomllib.loads((ROOT / 'clippy.toml').read_text(encoding='utf-8'))
    banned = [entry['path'] for entry in config['disallowed-methods']]
    if len(banned) != len(set(banned)) or set(banned) != set(CALLS):
        sys.exit(f'raw-API probe drift: config={banned}; probed={sorted(CALLS)}')
    scratch = Path('/Users/daniel/.hermes/cache/scratch')
    scratch.mkdir(parents=True, exist_ok=True)
    probe = Path(tempfile.mkdtemp(prefix='symvault-raw-api-probe-', dir=scratch))
    try:
        (probe / 'src').mkdir()
        shutil.copy(ROOT / 'clippy.toml', probe / 'clippy.toml')
        (probe / 'Cargo.toml').write_text('''[package]
name = "symvault-raw-api-probe"
version = "0.0.0"
edition = "2024"
publish = false

[workspace]

[dependencies]
symvault-core = { path = "%s/crates/symvault-core" }
symvault-crypto = { path = "%s/crates/symvault-crypto" }
symvault-store = { path = "%s/crates/symvault-store" }
''' % (ROOT, ROOT, ROOT), encoding='utf-8')
        (probe / 'src/lib.rs').write_text(
            PREAMBLE + ''.join(CALLS[path] for path in banned), encoding='utf-8')
        output = run_cargo(cargo, probe / 'Cargo.toml', 101)
        for path in banned:
            marker = f'use of a disallowed method `{path}`'
            if marker not in output:
                sys.exit(f'{path}: unreviewed downstream call was not rejected\n{output}')
            print(f'rejected downstream call: {path}', flush=True)
        (probe / 'src/lib.rs').write_text(SUPPORTED, encoding='utf-8')
        run_cargo(cargo, probe / 'Cargo.toml', 0)
        print(f'supported release API: compiles cleanly ({len(banned)} banned paths probed)',
              flush=True)
    finally:
        shutil.rmtree(probe, ignore_errors=True)


if __name__ == '__main__':
    main()
