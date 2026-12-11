#!/usr/bin/env python3
"""Verify the standalone Rust CLI surface against the recorded Go CLI artifacts (replay only)."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import shlex
import subprocess
import tempfile

import go_observations_common as observations

ROOT = Path(__file__).resolve().parents[2]


def target_dir():
    """Cargo's target dir; a worktree's `target` may be a host symlink that dangles in the gate container."""
    configured = os.environ.get('CARGO_TARGET_DIR')
    return Path(configured) if configured else ROOT / 'target'
# CLI manuals intentionally correct Markdown interpretation of dynamic paths.
# The earlier oracle's diagnostic (manual_path_probe.py) lives at tag legacy/go-oracle.
PIN = "5cf3da06f1750afad974f2b722734af52ce87362"
ARTIFACT = ROOT / "testdata/port/cli/artifacts.json"
PROBE = ROOT / "scripts/rust-port/cli_artifacts_probe.go.txt"
BASH_COMPLETION_COMMIT = "79d225bad8939a3833314b5af93509131c03f2f8"
BASH_COMPLETION_SHA256 = "f347b832c91d44358bb335e69fa7576241d67040795a1a4d8897317c739d35b1"
BASH_COMPAT_SHA256 = "ffe73ddfefc93936eae2a8aac8a3f749da8ed160485717393a272e84f9c754e2"


def write_utf8(path, text):
    # Never use the Windows process codepage or translate script newlines.
    path.write_bytes(text.encode('utf-8'))


def literal_roff_text(text):
    # Shared with the revised Go manual renderer and the standalone Rust CLI.
    escapes = {'\a': 'a', '\b': 'b', '\t': 't', '\n': 'n', '\v': 'v', '\f': 'f', '\r': 'r'}
    result = '\\&' if text.startswith(('.', "'")) else ''
    for char in text:
        code = ord(char)
        if char == '\\':
            result += '\\\\'
        elif char in escapes:
            result += '\\\\' + escapes[char]
        elif code < 32 or code == 127:
            result += f'\\\\x{code:02x}'
        elif 128 <= code <= 159 or code in (0x2028, 0x2029):
            result += f'\\\\u{code:04x}'
        else:
            result += char
    return result


def normalized_man(path, config_path):
    return path.read_bytes().decode('utf-8').replace(literal_roff_text(config_path),'__CONFIG_PATH__')


def execute(args, cwd, env, data=None, timeout=120):
    try:
        result = subprocess.run([str(a) for a in args], cwd=cwd, env=env,
                                input=data, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        result = error
    returncode = getattr(result, 'returncode', None)
    # Preserve raw bytes BEFORE either a child failure or a caller's byte/ID
    # assertion can raise. The disposable oracle directory is later removed.
    capture_dir = env.get('CLI_ARTIFACTS_EXECUTION_DIR')
    record = None
    if capture_dir or returncode != 0:
        directory = Path(capture_dir) if capture_dir else target_dir() / 'cli-artifacts-failures'
        directory.mkdir(parents=True, exist_ok=True)
        record = Path(tempfile.mkdtemp(prefix='execution-', dir=directory))
        (record / 'stdout.bin').write_bytes(result.stdout or b'')
        (record / 'stderr.bin').write_bytes(result.stderr or b'')
        if data is not None:
            (record / 'stdin.bin').write_bytes(data)
        write_utf8(record / 'command.json', json.dumps({
            'args': [str(a) for a in args], 'cwd': str(cwd),
            'returncode': returncode, 'timeout_seconds': timeout,
            'timed_out': isinstance(result, subprocess.TimeoutExpired),
            'driver_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        }, indent=2) + '\n')
    if isinstance(result, subprocess.TimeoutExpired):
        raise result
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}): "
                           + result.stderr.decode(errors="replace")[-3000:]
                           + f"; raw capture: {record}")
    return result


def requests(commands):
    result = []
    for command in ["get", "show", "cat", "list", "ls", "find", "delete", "set", "add", "edit"]:
        for prefix in ["", "alpha", "missing"]:
            result.append({"name": f"{command}-{prefix or 'all'}", "args": [command, prefix], "state": "cached"})
    for state in ["absent", "locked", "malformed", "expired"]:
        result.append({"name": f"get-{state}", "args": ["get", "alpha"], "state": state})
    result.append({"name": "get-second-argument", "args": ["get", "alpha/account", ""], "state": "cached"})
    for c in commands:
        for prefix in ["", "-", "--h"]:
            result.append({"name": f"{c['path']}/{prefix}", "args": c['path'].split()[1:]+[prefix], "state": "absent"})
    for name, args in PARSER_REQUESTS:
        result.append({"name": f"parser/{name}", "args": args, "state": "absent"})
    assert len(result) == 35 + 3 * len(commands) + len(PARSER_REQUESTS)
    assert len({c['name'] for c in result}) == len(result), 'duplicate completion request ID'
    return result


# Inputs only: every expected byte is captured from the pinned production Go.
# Append to the historical inventory, never replace its stateful controls.
PARSER_REQUESTS = [
    ('before-leaf-int', ['--length', '2', 'add', '--']),
    ('after-leaf-int', ['add', '--length', '2', '--']),
    ('before-leaf-inline-int', ['--length=2', 'add', '--']),
    ('before-leaf-short-int', ['-l', '2', 'generate', '--']),
    ('after-leaf-short-int', ['generate', '-l', '2', '--']),
    ('before-nested-duration', ['--interval', '2s', 'intake', 'watch', '--']),
    ('after-nested-duration', ['intake', 'watch', '--interval', '2s', '--']),
    ('before-leaf-invalid-int', ['--length', 'not-number', 'add', '--']),
    ('invalid-int', ['add', '--length', 'not-number', '--']),
    ('invalid-inline-int', ['add', '--length=not-number', '--']),
    ('invalid-short-int', ['generate', '-l', 'not-number', '--']),
    ('invalid-short-inline-int', ['generate', '-l=not-number', '--']),
    ('invalid-short-attached-int', ['generate', '-lnot-number', '--']),
    ('int-overflow', ['add', '--length', '9223372036854775808', '--']),
    ('int-underflow', ['add', '--length', '-9223372036854775809', '--']),
    ('int-empty', ['add', '--length=', '--']),
    ('int-negative', ['add', '--length', '-2', '--']),
    ('int-hex', ['add', '--length', '0x10', '--']),
    ('int-octal', ['add', '--length', '010', '--']),
    ('int-binary', ['add', '--length', '0b10', '--']),
    ('int-underscores', ['add', '--length', '1_000', '--']),
    ('int-invalid-octal', ['add', '--length', '08', '--']),
    ('int-invalid-underscores', ['add', '--length', '1__0', '--']),
    ('int64-invalid', ['intake', '--batch-limit', 'not-number', '--']),
    ('invalid-bool', ['add', '--generate=not-bool', '--']),
    ('before-leaf-invalid-bool', ['--json=not-bool', 'add', '--']),
    ('invalid-short-bool', ['audit', '-j=not-bool', '--']),
    ('bool-false', ['add', '--generate=false', '--']),
    ('bool-true-spelling', ['add', '--generate=TRUE', '--']),
    ('help-false', ['add', '--help=false', '--']),
    ('help-before-invalid-int', ['add', '--help', '--length=not-number', '--']),
    ('bool-separate-positional', ['add', '--generate', 'false', '']),
    ('invalid-duration', ['intake', 'watch', '--interval', 'not-duration', '--']),
    ('invalid-inline-duration', ['intake', 'watch', '--interval=not-duration', '--']),
    ('invalid-short-duration', ['run', '-t', 'not-duration', '--']),
    ('invalid-short-inline-duration', ['run', '-t=not-duration', '--']),
    ('duration-missing-unit', ['unlock', '--ttl', '2', '--']),
    ('duration-unknown-unit', ['unlock', '--ttl', '2d', '--']),
    ('duration-negative', ['unlock', '--ttl', '-2s', '--']),
    ('literal-config-equals', ['config', 'get', 'invalid=vaultDir']),
    ('literal-config-valid', ['config', 'get', 'vaultDir']),
    ('literal-config-typed-equals', ['config', 'get', 'invalid=vaultDir', 'vault']),
    ('literal-entry-equals', ['get', 'invalid=alpha']),
    ('literal-entry-typed-equals', ['get', 'invalid=alpha', '']),
    ('unknown-final-inline', ['config', 'get', '--bogus=foo']),
    ('unknown-typed-inline', ['config', 'get', '--bogus=foo', '']),
    ('unknown-typed-long', ['config', 'get', '--bogus', 'foo', '']),
    ('unknown-final-value', ['config', 'get', '--bogus', 'foo']),
    ('unknown-typed-short', ['add', '-l', 'not-number', '--']),
    ('unknown-final-short-inline', ['config', 'get', '-z=foo']),
    ('unfinished-int', ['add', '--length', 'not-number']),
    ('unfinished-inline-int', ['add', '--length=not-number']),
    ('unfinished-short-int', ['generate', '-l', 'not-number']),
    ('unfinished-short-inline-int', ['generate', '-l=not-number']),
    ('unfinished-duration', ['unlock', '--ttl', 'not-duration']),
    ('unfinished-bool-inline', ['add', '--generate=not-bool']),
    ('missing-int-before-flag-prefix', ['add', '--length', '--']),
    ('missing-int-before-separator', ['add', '--length', '--', '']),
    ('separator-literal-inline', ['config', 'get', '--', '--bogus=vaultDir']),
    ('separator-literal-equals', ['config', 'get', '--', 'invalid=vaultDir']),
    ('short-cluster-bools', ['sync', '-fp', '--']),
    ('short-cluster-invalid-bool', ['sync', '-fp=not-bool', '--']),
    ('short-attached-valid-int', ['generate', '-l2', '--']),
    ('short-cluster-value', ['generate', '-sl2', '--']),
]

# Exercise both layers of Go's typed-value diagnostic, including duration's
# intentionally different quoting. Expected bytes still come from real Go.
for kind, args in [('int', ['add', '--length']),
                   ('bool', ['add', '--generate']),
                   ('duration', ['unlock', '--ttl'])]:
    for name, value in [('bel', '\x07'), ('esc', '\x1b'), ('tab', '\t'),
                        ('nbsp', '\u00a0'), ('separator', '\u2028'),
                        ('emoji', '\U0001f600')]:
        words = [*args[:-1], args[-1] + '=' + value, '--']
        PARSER_REQUESTS.append((f'{kind}-quoted-{name}', words))


# Rust-only local flags (#1554, #1605) the frozen Go artifacts predate. The Rust CLI
# documents them in `--help` and in the manual pages (overlay
# `RUST_ONLY_FLAGS` in crates/symvault-cli/src/cli_artifacts.rs); the exact text
# it adds is declared here and removed before the byte comparison, so any other
# difference from the Go artifacts still fails. Pinned from the Rust side by
# crates/symvault-cli/tests/broker_templates.rs and intake_stdin.rs.
RUN_TEMPLATES_USAGE = ('With --broker: inject credentials only for these templates (comma-separated, '
                       'built-in or vault-local names); other template hosts are treated as hosts without a template')
BROKER_TEMPLATES_USAGE = ('Inject credentials only for these templates (comma-separated, built-in or '
                          'vault-local names); other template hosts are treated as hosts without a template')
INTAKE_STDIN_USAGE = ('Read one text source from stdin instead of files and stage it for this entry path '
                      '(refused if the entry exists)')  # #1605
FIND_SCOPE_USAGE = ('Search scope: paths (paths and field names, ungated) or values (gated: matches '
                    'stored values)')  # v1 S6, help and completion only (documented_in_man: false)
APPROVAL_PAIR_START_SERVER_USAGE = ("Start 'symvault serve' in the background when none is running for this "
                                    "vault, then pair against it")  # #1739, a bool flag: no type name
RUST_ONLY_HELP = {
    'symvault intake': f'      --stdin-as string   {INTAKE_STDIN_USAGE}\n',
    'symvault run': f'      --broker-templates strings     {RUN_TEMPLATES_USAGE}\n',
    'symvault broker': f'      --templates strings     {BROKER_TEMPLATES_USAGE}\n',
    # Wider than the frozen column: Rust re-aligns the block like pflag does.
    'symvault find': f'      --scope string   {FIND_SCOPE_USAGE}\n',
    # A bool flag shows no type name; wider than the frozen column as well.
    'symvault device approval-pair':
        f'      --start-server   {APPROVAL_PAIR_START_SERVER_USAGE}\n',
}
# ADR 0056: the captured Go pairing pages predate verified encrypted Git
# delivery. Rust replaces the prose before `Flags:` and one flag usage; flags
# and global usage stay frozen (crates/symvault-cli/src/help_commands.rs).
RUST_REPLACED_HELP = {
    'symvault device pair': (
        "Generate a pairing token for an existing vault.\n\nWith a usable origin, publish an encrypted invitation "
        "in a dedicated Git ref.\nThe pairing file remains available for manual transfer. Only give the token\nto "
        "the intended device. After it joins, run 'symvault device accept <token>'.\n\nUsage:\n  symvault device "
        "pair [flags]\n\n"),
    'symvault device join': (
        "Join an existing vault and generate a local device identity.\n\nGit transport requires a verified encrypted "
        "invitation from 'device pair'.\nJoin checks out the vault branch bound to that invitation and succeeds only\n"
        "after the encrypted response commit is pushed and read back from origin. If\ndelivery cannot be verified, "
        "keep the local vault and check origin before\nretrying with a new invitation.\n\nFor file transport, copy "
        "the printed response artifact to .symvault/pairing/\non the existing device. With either transport, run "
        "'device accept <token>'\non the existing device to re-encrypt the entries.\n\nUsage:\n  symvault device "
        "join <remote-url> <token> [flags]\n  symvault device join --pairing-file <path> <token> [flags]\n\n"),
    'symvault device accept': (
        "Accept a device join request and re-encrypt the vault entries.\n\nFor Git pairing, the issuing device reads "
        "the encrypted response from origin.\nKeep the invited vault branch checked out. Accept verifies delivery to "
        "that\nbranch before reporting success; then pull on the joining device.\n\nFor file pairing, deliver the "
        "response to .symvault/pairing/ before accepting;\nthen transfer the re-encrypted entries without overwriting "
        "the new identity.\n\nUsage:\n  symvault device accept <token> [flags]\n\n"),
}


def expected_help(path, go_text):
    """The Go page with the declared ADR 0056 prose replacement applied."""
    prose = RUST_REPLACED_HELP.get(path)
    if prose is None:
        return go_text
    head, flags = go_text.split('\nFlags:\n', 1)
    assert head, ('replaced help page without prose', path)
    flags = flags.replace('path to the <token>.json invitation artifact', 'path to the invitation artifact')
    return prose + 'Flags:\n' + flags


def realign_flag_block(text):
    """pflag's alignment: every usage three spaces after the widest flag label."""
    head, sep, rest = text.partition('Flags:\n')
    if not sep:
        return text
    block, blank, tail = rest.partition('\n\n')
    lines = block.split('\n')
    column = next((line.find('help for ') for line in lines if 'help for ' in line), -1)
    if column < 0:
        return text
    width = max(len(line[:column].rstrip()) for line in lines if line[:column].strip()) + 3
    lines = [line[:column].rstrip().ljust(width) + line[column:] if len(line) > column else line for line in lines]
    return head + sep + '\n'.join(lines) + blank + tail
# Each manual entry sits in OPTIONS between two `.PP` separators (or at the end).
RUST_ONLY_COMPLETION = {  # case name -> the candidate line added to its flag listing
    'symvault intake/-': f'--stdin-as\t{INTAKE_STDIN_USAGE}\n',
    'symvault run/-': f'--broker-templates\t{RUN_TEMPLATES_USAGE}\n',
    'symvault broker/-': f'--templates\t{BROKER_TEMPLATES_USAGE}\n',
    'symvault find/-': f'--scope\t{FIND_SCOPE_USAGE}\n',
    'symvault device approval-pair/-': f'--start-server\t{APPROVAL_PAIR_START_SERVER_USAGE}\n',
}
RUST_ONLY_MAN = {
    'symvault-intake.1': (f'\\fB--stdin-as\\fP=""\n\t{INTAKE_STDIN_USAGE}', 'last'),
    'symvault-run.1': (f'\\fB--broker-templates\\fP=[]\n\t{RUN_TEMPLATES_USAGE}', 'inner'),
    'symvault-broker.1': (f'\\fB--templates\\fP=[]\n\t{BROKER_TEMPLATES_USAGE}', 'last'),
    # #1739: `--start-server` sorts after `--host`, so it closes OPTIONS.
    'symvault-device-approval-pair.1': (
        f'\\fB--start-server\\fP[=false]\n\t{APPROVAL_PAIR_START_SERVER_USAGE}', 'last'),
}


# Declared Rust-only closing paragraphs, in page order (`help_commands::migrate_help`).
# The frozen Go page keeps every byte; Rust appends paragraphs that name commands
# the Go oracle cannot: `migrate pq` (#1661) and the hardening cutover group (#1675).
RUST_APPENDED_HELP = {
    'symvault migrate': (
        "\nPost-quantum transition:\n"
        "'symvault migrate pq' re-encrypts every entry of a vault from X25519 to\n"
        "hybrid mlkem768x25519 recipients. It writes a verified backup first,\n"
        "keeps the old key in identity-legacy.age for reading older entries, and\n"
        "supports '--dry-run' to preview. See docs/migration-pq.md.\n",
        "\nHardening cutover:\n"
        "A vault that has not finished the keychain hardening cutover refuses\n"
        "product commands with 'hardening_migration_required' (exit 5). Inspect it\n"
        "with 'symvault hardening status' and complete it with\n"
        "'symvault hardening migrate' (see docs/migration-0.26.md).\n",
    ),
}


def without_rust_only_help(path, text):
    for paragraph in reversed(RUST_APPENDED_HELP.get(path, ())):
        assert text.endswith(paragraph) and text.count(paragraph) == 1, \
            ('declared Rust-only help paragraph missing', path)
        text = text[:-len(paragraph)]
    line = RUST_ONLY_HELP.get(path)
    if line is None:
        return text
    assert text.count(line) == 1, ('declared Rust-only help line missing', path)
    return realign_flag_block(text.replace(line, ''))


def without_rust_only_man(name, text):
    declared = RUST_ONLY_MAN.get(name)
    if declared is None:
        return text
    entry, where = declared
    # An entry inside OPTIONS is followed by its separator; the last one is preceded by it.
    block = entry + '\n\n.PP\n' if where == 'inner' else '\n\n.PP\n' + entry
    assert text.count(block) == 1, ('declared Rust-only manual entry missing', name)
    return text.replace(block, '')


def validate_observations(observations, commands):
    declared = requests(commands)
    assert len(observations) == len(declared), 'missing or extra Go completion observation'
    assert [{k: c[k] for k in ('name', 'args', 'state')} for c in observations] == declared, 'completion request inventory changed'
    assert all(not c.get('error') for c in observations), 'Go completion execution failed'
    assert all(isinstance(c['stdout'], str) and isinstance(c['stderr'], str) for c in observations)
    return [c for c in observations if c['state'] == 'absent']


def verify_rust(binary, artifact, base, env):
    counts = {}
    config_path = str(Path(env['XDG_CONFIG_HOME'])/'symaira-vault/config.yaml')
    for path, expected in artifact['help'].items():
        result = execute([binary, *path.split()[1:], '--help'], base, env)
        actual = without_rust_only_help(path, result.stdout.decode().replace(config_path,'__CONFIG_PATH__'))
        assert actual == expected_help(path, expected) and not result.stderr, ('help', path)
    counts['help_pages'] = len(artifact['help'])
    for key, expected in artifact['completions'].items():
        shell, mode = key.split('/')
        args = [binary, 'completion', shell]
        if mode == 'plain': args.append('--no-descriptions')
        result = execute(args, base, env)
        assert result.stdout == expected.encode() and not result.stderr, ('script', key)
    counts['scripts'] = len(artifact['completions'])
    man = base / 'rust-man'
    result = execute([binary, 'generate', 'manpages', man], base, env)
    assert not result.stderr
    actual = {p.name: without_rust_only_man(p.name, normalized_man(p,config_path)) for p in sorted(man.glob('*.1'))}
    assert actual == artifact['manpages'], 'all manual filenames and bytes must match real Go'
    counts['manuals'] = len(actual)
    queries = validate_observations(artifact['entry_completions'], artifact['commands'])
    executed = []
    for case in queries:
        result = execute([binary, '--vault', 'absent-vault', '__complete', *case['args']], base, env)
        assert result.returncode == 0, ('protocol exit', case['name'], result.returncode)
        stdout = result.stdout.decode()
        extra = RUST_ONLY_COMPLETION.get(case['name'])
        if extra is not None:
            assert stdout.count(extra) == 1, ('declared Rust-only completion missing', case['name'])
            stdout = stdout.replace(extra, '')
        assert stdout == case['stdout'], ('protocol', case['name'], result.stdout)
        assert result.stderr.decode() == case['stderr'], ('protocol stderr', case['name'])
        executed.append(case['name'])
    assert executed == [c['name'] for c in queries], 'completion execution inventory changed'
    counts['actual_cli_queries'] = len(queries)
    assert not (base / 'absent-vault').exists(), 'completion must never unlock or initialize a vault'
    return counts


def terminal_completion(shell, setup, base, env):
    # Real Tab completion needs the shell's completion context (not a mocked
    # compadd/compopt function). The Unix native jobs use an actual PTY.
    import errno
    import pty
    import select
    import signal
    import time
    master, slave = pty.openpty()
    process = subprocess.Popen([shell, '-f' if Path(shell).name == 'zsh' else '--norc', '-i'],
                               cwd=base, env=dict(env, TERM='dumb'),
                               stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
    os.close(slave)

    def read_until(marker):
        output = b''
        deadline = time.monotonic() + 10
        while marker not in output and time.monotonic() < deadline:
            if not select.select([master], [], [], .1)[0]:
                continue
            try:
                chunk = os.read(master, 65536)
            except OSError as error:
                if error.errno != errno.EIO: raise
                break
            if not chunk: break
            output += chunk
        assert marker in output, ('actual shell completion timed out', output)
        return output

    try:
        os.write(master, (setup + '; printf "\\nSHELL-%s\\n" READY\n').encode())
        read_until(b'SHELL-READY')
        os.write(master, b'symvault g\t\t')
        output = read_until(b'generate')
        # Both names may arrive in separate terminal writes.
        if b'get' not in output:
            output += read_until(b'get')
        while select.select([master], [], [], .2)[0]:
            output += os.read(master, 65536)
        screen = output.decode(errors='replace').replace('\r', '')
        return {'screen':screen,
                'candidates':[line.strip() for line in screen.splitlines()
                              if re.match(r'^(?:generate|get|git)(?:\s|$)',line)]}
    finally:
        try:
            if process.poll() is None:
                try:
                    os.write(master, b'\x15exit\n')
                    process.wait(timeout=3)
                except (OSError, subprocess.TimeoutExpired):
                    # Interactive shells may ignore SIGTERM. Kill the owned
                    # session group, then reap it; never mask a failed Tab case
                    # with a second cleanup timeout.
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=3)
        finally:
            os.close(master)


BASH_COMPLETION_DIR = Path(__file__).resolve().parent / 'fixtures' / 'bash-completion'


def vendored_bash_completion(name, sha256):
    """A bash-completion file of the pinned upstream commit; any other bytes are a failure."""
    data = (BASH_COMPLETION_DIR / name).read_bytes()
    assert hashlib.sha256(data).hexdigest() == sha256, f'{name} is not the bash-completion {BASH_COMPLETION_COMMIT[:8]} file'
    return data


def shell_fixtures(artifact, base):
    """Completion scripts and the pinned bash-completion library every shell side sources."""
    scripts = base / 'shell-scripts'
    scripts.mkdir()
    write_utf8(scripts / 'symvault.bash', artifact['completions']['bash/descriptions'])
    bash = os.environ.get('CLI_ARTIFACTS_BASH') or shutil.which('bash')
    assert bash, 'actual Bash completion execution is required on every runner'
    # Cobra's compatibility fallback calls the real bash-completion library: the sha-pinned copy under
    # fixtures/bash-completion (README there), a test prerequisite that is not embedded in the executable.
    # Nothing is downloaded: replay and capture are offline.
    library = scripts / 'bash_completion'
    library.write_bytes(vendored_bash_completion('bash_completion', BASH_COMPLETION_SHA256))
    compat = scripts / 'bash_completion.d'
    compat.mkdir()
    (compat / '000_bash_completion_compat.bash').write_bytes(
        vendored_bash_completion('000_bash_completion_compat.bash', BASH_COMPAT_SHA256))
    for shell in ['zsh', 'fish']:
        write_utf8(scripts / f'symvault.{shell}', artifact['completions'][shell + '/descriptions'])
    return scripts, bash, library, compat


def run_shell_side(name, binary, artifact, base, env, fixtures, require_native_shells):
    """Everything one implementation returns from the actual native shells (Unix only)."""
    assert os.name != 'nt' and platform.system() != 'Windows', 'native Windows shells are out of scope for the local port'
    scripts, bash, library, compat = fixtures
    directory = base / f'{name}-shell-bin'
    directory.mkdir()
    shutil.copy2(binary, directory / 'symvault')
    command = 'source "$1"; source "$2"; COMP_WORDS=(symvault g); COMP_CWORD=1; COMP_LINE="symvault g"; COMP_POINT=${#COMP_LINE}; __start_symvault; printf "%s\\n" "${COMPREPLY[@]}"'
    shell_env = dict(env, PATH=str(directory) + os.pathsep + env['PATH'],
                     BASH_COMPLETION_COMPAT_DIR=str(compat), BASH_COMPLETION_USER_FILE='/dev/null')
    side = {'bash': execute([bash, '--noprofile', '--norc', '-c', command, 'contract', library, scripts / 'symvault.bash'],
                            base, shell_env).stdout.decode(), 'terminal': {}, 'fish': None}
    assert 'get' in side['bash'] and 'generate' in side['bash'], (name, side['bash'])
    for shell in ['bash', 'zsh']:
        executable = bash if shell == 'bash' else shutil.which(shell)
        assert executable, f'actual {shell} is required on Unix native runners'
        # Fix readline's display layout in this disposable shell. Native
        # macOS Bash otherwise puts all bare names on one horizontal row.
        setup = (f'PS1="contract> "; bind "set completion-display-width 1"; source {shlex.quote(str(library))}' if shell == 'bash'
                 else 'PROMPT="contract> "; RPROMPT=""; autoload -Uz compinit; compinit -i -D')
        setup += '; source ' + shlex.quote(str(scripts / f'symvault.{shell}'))
        result = terminal_completion(executable, setup, base, shell_env)
        candidates = result['candidates']
        assert any(c == 'get' or c.startswith('get ') for c in candidates) and any(c == 'generate' or c.startswith('generate ') for c in candidates), (name, shell, result)
        side['terminal'][shell] = result
    fish = shutil.which('fish')
    assert fish or not require_native_shells, 'actual Fish is required for native Unix acceptance'
    if fish:
        fish_env = dict(env, PATH=str(directory) + os.pathsep + env['PATH'])
        command = f'source {shlex.quote(str(scripts / "symvault.fish"))}; complete --do-complete "symvault g"'
        side['fish'] = execute([fish, '--no-config', '-c', command], base, fish_env).stdout.decode()
        assert 'get' in side['fish'] and 'generate' in side['fish'], (name, side['fish'])
    return side


def verify_shells(go_record, rust, artifact, base, env, require_native_shells):
    """Rust's native-shell completions against the recorded Go ones."""
    fixtures = shell_fixtures(artifact, base)
    side = run_shell_side('rust', rust, artifact, base, env, fixtures, require_native_shells)
    assert side['bash'] == go_record['bash'], ('actual sourced Bash scripts must return the same candidates', side['bash'], go_record['bash'])
    proof = {'bash': {'go': go_record['bash'], 'rust': side['bash'], 'library_commit': BASH_COMPLETION_COMMIT,
                      'library_sha256': BASH_COMPLETION_SHA256, 'compat_sha256': BASH_COMPAT_SHA256}}
    assert set(go_record['terminal']) == set(side['terminal']) == {'bash', 'zsh'}
    for shell, result in side['terminal'].items():
        assert result['candidates'] == go_record['terminal'][shell]['candidates'], (shell, result, go_record['terminal'][shell])
        proof.setdefault(shell, {})['terminal'] = {'go': go_record['terminal'][shell], 'rust': result}
    if go_record['fish'] is not None or side['fish'] is not None:
        assert side['fish'] == go_record['fish'], ('fish', side['fish'], go_record['fish'])
        proof['fish'] = {'go': go_record['fish'], 'rust': side['fish']}
    return proof


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--captured-output", type=Path)
    parser.add_argument("--allow-dirty-for-development", action="store_true")
    parser.add_argument("--require-native-shells", action="store_true")
    args = parser.parse_args()
    clean = not subprocess.check_output(['git','status','--porcelain=v1','--untracked-files=normal'],cwd=ROOT).strip()
    assert args.receipt, 'a source/binary receipt is required for native acceptance'
    assert clean or args.allow_dirty_for_development, 'commit the candidate before recording acceptance'
    with tempfile.TemporaryDirectory(prefix="symvault-cli-artifacts-") as raw:
        base = Path(raw)
        home = base / "home"
        home.mkdir()
        env = {k: v for k, v in os.environ.items() if not k.startswith("SYMVAULT_")}
        env.update(HOME=str(home), USERPROFILE=str(home), XDG_CONFIG_HOME=str(home / "config"),
                   XDG_DATA_HOME=str(home / "data"), XDG_CACHE_HOME=str(home / "cache"),
                   SYMVAULT_TEST_KEYRING="memory", TZ="UTC", SOURCE_DATE_EPOCH="0")
        if 'CLI_ARTIFACTS_EXECUTION_DIR' not in env:
            directory = target_dir() / 'cli-artifacts-captures'
            directory.mkdir(parents=True, exist_ok=True)
            env['CLI_ARTIFACTS_EXECUTION_DIR'] = tempfile.mkdtemp(prefix='capture-', dir=directory)
        from manual_path_contract import verify_manual_paths
        recorded = observations.load('cli-artifacts-contract', oracle_commit=PIN)['observations']
        artifact_bytes = ARTIFACT.read_bytes()
        assert hashlib.sha256(artifact_bytes).hexdigest() == recorded['artifact_sha256'], 'testdata/port/cli/artifacts.json no longer has the bytes the Go oracle produced'
        subprocess.run(['git', 'cat-file', '-e', PIN + '^{commit}'], cwd=ROOT, check=True)
        artifact = json.loads(artifact_bytes)
        if args.captured_output:
            write_utf8(args.captured_output, artifact_bytes.decode('utf-8'))
        rust = args.rust.resolve()
        counts = verify_rust(rust, artifact, base, env)
        manual_paths = verify_manual_paths(rust, base/'manual-path-controls', env, artifact, recorded['manual_paths'],
                                           without_rust_only_man)
        shells = verify_shells(recorded['shells'], rust, artifact, base, env, args.require_native_shells)
        candidate_files = subprocess.check_output(['git','ls-files','--cached','--others','--exclude-standard'],cwd=ROOT,text=True).splitlines()
        candidate_files = sorted(p for p in candidate_files if (p.startswith(('crates/','third_party/','testdata/')) and p.endswith(('.rs','.toml','.lock','.json','.txt'))) or p.startswith(('scripts/rust-port/cligap','scripts/rust-port/manual_path_')) or p in {'Cargo.toml','Cargo.lock','scripts/rust-port/cli_artifacts_contract.py','scripts/rust-port/test_cli_artifacts_contract.py','scripts/rust-port/cli_artifacts_probe.go.txt','.github/workflows/rust-cli-artifacts.yml','docs/adr/0011-cli-artifacts-and-completion-protocol.md'})
        digest = hashlib.sha256()
        for path in candidate_files:
            digest.update(path.encode()+b'\0'+(ROOT/path).read_bytes()+b'\0')
        receipt = {'passed': True, 'candidate_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
            'candidate_worktree_clean':clean,'candidate_source_files':candidate_files,'candidate_source_digest':digest.hexdigest(),
            'oracle_commit':PIN,'oracle_source_files':recorded['oracle_source_files'],'oracle_source_digest':recorded['oracle_source_digest'],
            'probe_sha256':recorded['probe_sha256'],'driver_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'go_binary_sha256':recorded['go_binary_sha256'],'rust_binary_sha256':hashlib.sha256(rust.read_bytes()).hexdigest(),
            'native_os':platform.system(),'architecture':platform.machine(),'keyring':'memory','actual_counts':counts,
            'go_protocol_observations':artifact['entry_completions'],'actual_shells':shells,
            'manual_path_controls':manual_paths,
            'go_observation':'replayed from scripts/rust-port/fixtures/go-observations/cli-artifacts-contract.%s.json' % observations.host_goos(),
            'execution_capture_directory':env['CLI_ARTIFACTS_EXECUTION_DIR']}
        write_utf8(args.receipt,json.dumps(receipt,indent=2)+'\n')
        print(f'PASS recorded Go / live Rust CLI artifacts: {counts}')


if __name__ == "__main__":
    main()
