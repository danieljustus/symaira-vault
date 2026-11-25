#!/usr/bin/env python3
"""Prove release rejects the scripted approver feature, not just any failure."""

import subprocess
import sys


if len(sys.argv) < 2:
    sys.exit('usage: value_inventory_release_check.py CARGO [launcher arguments]')

marker = 'error: feature `approver-test-double` is a test double and must never be enabled in a release build'
for package in ('symvault-cli', 'symvault-mcp', 'symvault-ffi'):
    result = subprocess.run(
        [*sys.argv[1:], 'check', '--release', '--locked', '-p', package,
         '--features', 'approver-test-double', '--color', 'never'],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False,
    )
    if result.returncode != 101 or marker not in result.stdout:
        sys.exit(f'{package}: expected the release approver compiler error, got {result.returncode}\n{result.stdout}')
    print(f'{package}: rc={result.returncode}; {marker}', flush=True)
