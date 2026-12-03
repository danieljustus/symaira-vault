#!/usr/bin/env python3
"""Driver equivalence evidence: the Python driver reproduced the Go helper's Rust-side rows.

  tui_driver_equivalence.py check [EVIDENCE]     replay (no Go, no run)

The committed evidence (docs/rust-port/evidence/tui-driver-equivalence.<goos>.json) was proven once, on a
Go capture host: the Rust binary driven by the former Go fixture helper on the recorded seeds, and the same
binary driven by tui_driver.py, produced identical rows. The proof cannot be repeated in this tree (the Go
helper and its capture mode are gone; tag `legacy/go-oracle` holds them).

`check` fails when the committed evidence is missing for this OS, is not an identical verdict, or
no longer describes the driver, the snapshot tool or the recorded observation in the tree.

The evidence itself is immutable. A later change of the snapshot tool source is accepted only
through a reviewed successor in docs/rust-port/evidence/tui-driver-equivalence.successors.json
(from digest, to digest, commit, reason), so the proof is never relabelled to new source.
"""
from pathlib import Path
import json
import sys

import go_observations_common as obs
import tui_contract as tui

SNAPSHOT_SOURCE = tui.ROOT/'crates/symvault-store/examples/tui-snapshot.rs'


def evidence_path(goos=None):
    return tui.ROOT/'docs/rust-port/evidence'/f'tui-driver-equivalence.{goos or obs.host_goos()}.json'


SUCCESSORS = tui.ROOT/'docs/rust-port/evidence'/'tui-driver-equivalence.successors.json'


def snapshot_source_accepted(recorded, current):
    """True when `current` is the recorded snapshot-tool digest or reached from it by reviewed successors."""
    if recorded == current:
        return True
    if not SUCCESSORS.is_file():
        return False
    document = json.loads(SUCCESSORS.read_bytes())
    assert document.get('contract') == 'tui-driver-equivalence-successors', 'not a successor record'
    steps = {}
    for row in document['snapshot_tool_source']:
        assert row['from_sha256'] not in steps, f"two successors for {row['from_sha256']}"
        assert row.get('commit') and row.get('reason'), 'successor without commit or reason'
        steps[row['from_sha256']] = row['to_sha256']
    seen = {recorded}
    while recorded in steps:
        recorded = steps[recorded]
        assert recorded not in seen, 'successor cycle'
        seen.add(recorded)
    return recorded == current


def check(path):
    if not path.is_file():
        raise AssertionError(f'missing driver equivalence evidence {obs.rel(path)} (recorded once on a Go capture host; see tag legacy/go-oracle)')
    document = json.loads(path.read_bytes())
    assert document.get('contract') == 'tui-driver-equivalence' and document.get('identical') is True, 'not an identical verdict'
    assert document['cases'] == len(tui.CASES) and document['snapshots_compared'] > 0, 'evidence compared nothing'
    observation = obs.path(tui.OBS_NAME)
    assert observation.is_file(), f'missing recorded Go observation {obs.rel(observation)}'
    for key, current in [('python_driver_source_sha256', tui.digest(tui.DRIVER)),
                         ('observation_sha256', tui.digest(observation))]:
        assert document.get(key) == current, f'{key}: the evidence describes a different {key.split("_")[0]}'
    assert snapshot_source_accepted(document.get('snapshot_tool_source_sha256'), tui.digest(SNAPSHOT_SOURCE)), \
        'snapshot_tool_source_sha256: the evidence describes a different snapshot (no reviewed successor reaches it)'
    print(f"equivalence evidence ok: {document['cases']} cases, {document['snapshots_compared']} store snapshots "
          f"({obs.rel(path)})")


def main():
    if sys.argv[1:2] != ['check']:
        sys.exit(__doc__)
    check(Path(sys.argv[2]) if len(sys.argv) > 2 else evidence_path())


if __name__ == '__main__':
    try:
        main()
    except AssertionError as error:
        sys.exit(f'FAIL: {error}')
