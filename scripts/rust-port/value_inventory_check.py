#!/usr/bin/env python3
"""Validate the V1 value inventory against declarations and live test references.

The compiled CLI test independently checks the actual clap tree and pre-clap
access registry. This script is deliberately read-only; never auto-bless drift.
"""

import csv
import json
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = Path(__file__).resolve().with_name('value-inventory')
CRATES = ROOT / 'crates'


def text(crate, path):
    return (CRATES / f'symvault-{crate}' / path).read_text(encoding='utf-8')


def rows(file, columns):
    with (DATA / file).open(encoding='utf-8', newline='') as stream:
        reader = csv.DictReader(stream, dialect='excel-tab')
        if reader.fieldnames != columns.split():
            raise ValueError(f'{file}: wrong header')
        result = list(reader)
    for row in result:
        if None in row or any(not cell or cell != cell.strip() for cell in row.values()):
            raise ValueError(f'{file}: invalid row {row}')
    return result


def exact(label, inventory, live):
    expected, actual = Counter(inventory), Counter(live)
    if expected != actual or any(n != 1 for n in expected.values()):
        raise ValueError(f'{label}: missing inventory={list((actual-expected).elements())}; '
                         f'stale inventory={list((expected-actual).elements())}; '
                         f'duplicates={[name for name, n in expected.items() if n > 1]}')
    print(f'{label}: {len(actual)}')


def verify_evidence(label, evidence):
    kind, sep, value = evidence.partition(':')
    if sep and kind == 'exempt' and len(value.split()) >= 4:
        return
    if sep and kind == 'test':
        for locator in value.split(','):
            match = re.fullmatch(r'([a-z]+)/((?:src/)?[a-z0-9_/]+)::([a-z0-9_]+)', locator)
            if not match:
                raise ValueError(f'{label}: invalid test locator {locator}')
            crate, file, function = match.groups()
            source = text(crate, file + '.rs' if file.startswith('src/') else 'tests/' + file + '.rs')
            # Allow adjacent cfg and test attributes in either order, but not #[ignore].
            pattern = rf'((?:^[ \t]*#\[[^\n]*\][ \t]*\n)+)^[ \t]*fn {re.escape(function)}\s*\('
            candidates = re.findall(pattern, source, re.MULTILINE)
            if not any(re.search(r'(?m)^\s*#\[test\]\s*$', attrs)
                       and '#[ignore' not in attrs for attrs in candidates):
                raise ValueError(f'{label}: missing/non-test/ignored test {locator}')
        return
    if evidence == 'artifact:ffi-release-symbols' and label in {'F07', 'F09', 'F16', 'F17', 'V27', 'V60', 'V61'}:
        return
    raise ValueError(f'{label}: expected named test or a reasoned exemption: {evidence}')


def ffi_statuses(historical):
    ffi = [row for row in historical if row['id'].startswith('F')]
    abi = text('ffi', 'src/abi.rs')
    # Scan every product module, not just abi.rs. Match all unmangled C
    # functions, even if they use an unexpected prefix or a renamed export.
    exported = []
    unexpected = []
    for file in sorted((CRATES / 'symvault-ffi/src').rglob('*.rs')):
        source = file.read_text(encoding='utf-8')
        for match in re.finditer(r'#\[(?:unsafe\()?\s*(no_mangle|export_name\s*=\s*"[^"]+")\s*\)?\]', source):
            declaration = re.match(r'\s*(?:#\[[^\n]+\]\s*)*(?:pub\s+)?(?:unsafe\s+)?extern\s+"C(?:-unwind)?"\s+fn\s+(\w+)', source[match.end():])
            if not declaration:
                unexpected.append((file.name, match.group()))
                continue
            name = (declaration[1] if match[1] == 'no_mangle' else match[1].split('"')[1])
            exported.append(name)
    if unexpected:
        raise ValueError(f'unclassified FFI export declarations: {unexpected}')
    exact('FFI source exports', [r['surface'] for r in ffi if r['state'] == 'release'], exported)
    symbols = (ROOT / 'testdata/ffi/release-symbols.txt').read_text().splitlines()
    exact('FFI release allow-list', exported, [line for line in symbols if line and not line.startswith('#')])
    exact('FFI removed audit rows', ['F07', 'F09', 'F16', 'F17'],
          [r['id'] for r in ffi if r['state'] == 'removed'])
    exact('FFI test-only audit row', ['F21'], [r['id'] for r in ffi if r['state'] == 'test-only'])
    if not re.search(r'#\[cfg\(test\)\]\s*fn selftest_panic\b', abi):
        raise ValueError('FFI F21 must remain a private cfg(test) function')


def declared(crate, file, private=()):
    source = text(crate, f'src/{file}.rs')
    public = re.findall(r'^\s*pub(?:\([^)]*\))?\s+(?:const |async )?fn\s+(\w+)', source, re.MULTILINE)
    for name in private:
        if not re.search(rf'^\s*fn {name}\b', source, re.MULTILINE):
            raise ValueError(f'{crate}/{file}: missing reviewed private sink {name}')
    return [f'{file}::{name}' for name in (*public, *private)]


def axes(surfaces):
    by_axis = {}
    for row in surfaces:
        by_axis.setdefault(row['axis'], []).append(row['surface'])
    mcp = json.loads(text('mcp', 'src/tool_catalog.json'))
    exact('MCP tool catalog', by_axis.pop('mcp'), [row['name'] for row in mcp])
    tui = text('cli', 'src/tui.rs')
    handler = tui.split('    fn key(&mut self, key: KeyEvent) -> Action {', 1)[1].split('\n    fn ', 1)[0]
    # Every key-bearing arm, including modal and unadvertised actions. Keep
    # duplicate physical keys distinguished by their occurrence in the handler.
    bindings = re.findall(r'KeyCode::(Char\([^\n)]*\)|[A-Z][A-Za-z]+)', handler)
    counts = Counter()
    names = []
    for binding in bindings:
        counts[binding] += 1
        names.append(f'{binding}#{counts[binding]}')
    exact('TUI dispatch bindings', by_axis.pop('tui'), names)
    exact('broker API and sinks', by_axis.pop('broker'),
          declared('mcp', 'broker_egress', ('forward', 'fetch', 'write_response')))
    exact('backup/export APIs', by_axis.pop('backup-export'),
          declared('cli', 'backup_commands') + declared('cli', 'export_commands')
          + declared('sync', 'backup_writer') + declared('sync', 'export')
          + declared('sync', 'cxf_export'))
    exact('config APIs', by_axis.pop('config'),
          declared('cli', 'config') + declared('cli', 'config_secret_migration'))
    access = text('cli', 'src/access_commands.rs').split('const ACCESS_COMMANDS:', 1)[1].split('\n];', 1)[0]
    registry = re.findall(r'^\s*verb: "([a-z-]+)",', access, re.MULTILINE)
    exact('pre-clap access registry', by_axis.pop('access'), ['access ' + name for name in registry])
    cli = by_axis.pop('cli')  # Actual CommandFactory tree including aliases (Rust unit test).
    if not cli or by_axis:
        raise ValueError(f'missing CLI tree or unknown axes: {by_axis}')
    exact('CLI inventory (compiled comparison in value_inventory::tests)', cli, cli)


def lint_owners():
    registry = rows('lint-owners.tsv', 'file function reason')
    expected = [(r['file'], r['function'], r['reason']) for r in registry]
    actual = []
    allow = re.compile(r'#\[allow\(\s*clippy::disallowed_methods,\s*reason\s*=\s*"([^"]+)"\s*\)\]\s*(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+|const\s+|async\s+)?fn\s+(\w+)')
    deny = '#![cfg_attr(not(test), deny(clippy::disallowed_methods))]'
    for crate in sorted(CRATES.glob('symvault-*')):
        for file in sorted((crate / 'src').rglob('*.rs')):
            source = file.read_text(encoding='utf-8')
            if file in {crate / 'src/lib.rs', crate / 'src/main.rs'}:
                if deny not in source:
                    raise ValueError(f'{file}: missing deny policy in product root')
                source = source.replace(deny, '', 1)
            if 'clippy::disallowed_methods' not in source:
                continue
            for match in allow.finditer(source):
                actual.append((file.relative_to(ROOT).as_posix(), match[2], match[1]))
            if 'clippy::disallowed_methods' in allow.sub('', source):
                raise ValueError(f'{file}: lint exception outside a reviewed function')
    # Both Store::metadata and ReadSession::metadata have the same function
    # name in lib.rs; store counts them separately in the review table.
    if Counter(expected) != Counter(actual):
        raise ValueError(f'lint owners: missing={Counter(actual)-Counter(expected)}; stale={Counter(expected)-Counter(actual)}')
    print(f'clippy function exceptions: {len(actual)}')
    config = tomllib.loads((ROOT / 'clippy.toml').read_text())
    exact('clippy prohibited paths', [method['path'] for method in config['disallowed-methods']], [
        'symvault_crypto::decrypt', 'symvault_crypto::decrypt_bounded',
        'symvault_crypto::entry_decryptor', 'symvault_core::secret::Secret::expose_secret',
        'symvault_core::secret::Secret::expose_secret_mut', 'symvault_store::Store::get',
        'symvault_store::ReadSession::get', 'symvault_crypto::decrypt_scrypt',
        'symvault_crypto::decrypt_argon2id', 'symvault_crypto::decrypt_index',
        'symvault_crypto::decrypt_identity',
        'symvault_crypto::decrypt_identity_for_legacy_kdf_migration',
        'symvault_crypto::recover_zero_key_identity',
        'symvault_crypto::recover_zero_key_identity_with_authorities',
        'symvault_store::Store::entry_snapshot',
        'symvault_store::decode_entry_plaintext',
    ])


def check():
    historical = rows('value-reads.tsv', 'id state surface evidence')
    surfaces = rows('surfaces.tsv', 'axis surface evidence')
    exact('historical review IDs', [r['id'] for r in historical],
          [f'V{i:02}' for i in range(1, 70)] + [f'X{i}' for i in range(1, 6)]
          + [f'F{i:02}' for i in range(1, 24)])
    for row in historical:
        if row['state'] not in {'live', 'removed', 'test-only', 'release'}:
            raise ValueError(f"{row['id']}: invalid state {row['state']}")
        verify_evidence(row['id'], row['evidence'])
    for row in surfaces:
        verify_evidence(f"{row['axis']}::{row['surface']}", row['evidence'])
    ffi_statuses(historical)
    axes(surfaces)
    lint_owners()
    references = [row['evidence'] for row in historical + surfaces]
    print(f'{len(references)} rows; evidence: {dict(Counter(e.split(":", 1)[0] for e in references))}')


if __name__ == '__main__':
    try:
        check()
    except (OSError, ValueError, KeyError, IndexError) as err:
        sys.exit(f'value inventory: {err}')
