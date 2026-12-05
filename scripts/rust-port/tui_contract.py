#!/usr/bin/env python3
"""Actual immutable Go/Rust browser processes, private terminals and providers.

pyte decodes real terminal output; it never supplies browser behavior. Windows
uses native ConPTY. macOS/Windows clipboard tests require disposable CI hosts;
Linux owns an authenticated, private X server and never uses the user's display.
"""
import argparse
import codecs
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import queue
import re
import secrets
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time

import pyte

import go_observations_common as obs

ROOT = Path(__file__).resolve().parents[2]
ORACLE = 'd1cd0f97ac550bc3020bc86b0514989f8d28d95c'
PHRASE = 'public-tui-passphrase-782a'
CANARIES = ['public-tui-secret-alpha-782a', 'public-tui-secret-beta-782a',
            'public-tui-secret-gamma-782a', 'public-tui-edited-secret-782a']
PATHS = ['alpha/login', 'beta/api', 'gamma/control']
CASES = ['browser-navigation-filter-sort-help', 'native-copy-expiry-quit',
         'generated-password-not-persisted', 'editor-valid-and-expiry',
         'editor-invalid', 'editor-empty', 'editor-failure', 'add-valid',
         'add-invalid-no-initial-write', 'delete-confirmation',
         'zero-ttl-quit-cleanup', 'ctrl-c-filter-cleanup', 'locked-wrong-passphrase',
         'uninitialized', 'public-keybinding-table']
# Actual clipboard-free pinned Go and source-equivalent Rust console captures.
EXIT_CLASSES = {'locked-wrong-passphrase': {'go': 1, 'rust': 1},
                'uninitialized': {'go': 3, 'rust': 3}}
# V1 browser decisions the recorded Go observation predates. Each is asserted live on the Rust side and
# recorded in the receipt's declared_differences; none weakens a store, exit-class or disclosure check.
# ADR 0040 row 8: the details pane masks every value, `username` included, until a tui_display reveal.
MASKED = '\u2022'*4
# ADR 0056 item 2: tag input is disabled (the prompt only consumes input until Enter/Esc), the two type
# sort modes are gone, and the public keybinding table drops its `t` row.
V1_SORTS = [('name\u2193', PATHS[2]), ('updated\u2191', PATHS[0]), ('updated\u2193', PATHS[2]),
            ('name\u2191', PATHS[0])]
V1_REMOVED_KEYS = {'t'}
V1_BROWSER_DIFFERENCES = [
    {'field': 'details_pane_username', 'go': 'visible', 'rust': 'masked', 'decision': 'ADR-0040'},
    {'field': 'tag_filter', 'go': 'filters', 'rust': 'disabled', 'decision': 'ADR-0056'},
    {'field': 'sort_modes', 'go': 6, 'rust': 4, 'decision': 'ADR-0056'}]
V1_EDITOR_DIFFERENCE = {'field': 'editor_result_display', 'go': 'value', 'rust': 'status', 'decision': 'ADR-0040'}
V1_KEYBINDING_DIFFERENCE = {'field': 'keybinding_rows', 'go': 'with t', 'rust': 'without t', 'decision': 'ADR-0056'}
COMMAND_OUTPUT = None
COMMAND_NUMBER = 0
CAPTURE_OUTPUT = None
# config.yaml of a recorded seed names its vault directory; restored to this synthetic path on every run so the
# hashed seeded files are identical (no run uses it: the vault is always passed explicitly).
SEED_TREE_ROOT = '/nonexistent/symvault-tui-seed'
OBS_NAME = 'tui-contract'
DRIVER = ROOT/'scripts/rust-port/tui_driver.py'
# The Rust `tui-snapshot` example. Set for the Go-free replay: the snapshot of the Rust runs is read
# by it, not by the Go helper (which only the one-time Go capture still builds).
SNAPSHOT_BIN = None


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def inventory(root, names):
    return {name: digest(root / name) for name in names}


def checked(argv, cwd=ROOT, env=None, timeout=240):
    global COMMAND_NUMBER
    COMMAND_NUMBER += 1
    prefix = None
    if COMMAND_OUTPUT is not None:
        COMMAND_OUTPUT.mkdir(parents=True, exist_ok=True)
        prefix = COMMAND_OUTPUT/str(COMMAND_NUMBER)
    try:
        result = subprocess.run([str(x) for x in argv], cwd=cwd, env=env,
                                capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired as error:
        if prefix is not None:
            prefix.with_suffix('.stdout').write_bytes(error.stdout or b'')
            prefix.with_suffix('.stderr').write_bytes(error.stderr or b'')
            prefix.with_suffix('.json').write_text(json.dumps({'argv': [str(x) for x in argv], 'timed_out': True}))
        raise
    if prefix is not None:
        prefix.with_suffix('.stdout').write_bytes(result.stdout)
        prefix.with_suffix('.stderr').write_bytes(result.stderr)
        prefix.with_suffix('.json').write_text(json.dumps({'argv': [str(x) for x in argv], 'exit_code': result.returncode, 'timed_out': False}))
    assert result.returncode == 0, (Path(argv[0]).name, result.returncode,
                                  scrub(result.stderr.decode(errors='replace')[-1800:]))
    return result.stdout


def scrub(text):
    for value in [PHRASE, *CANARIES]:
        text = text.replace(value, '__PUBLIC_CANARY__')
    return text


def fixture_env(home, provider):
    home.mkdir(parents=True)
    temporary = home / 'tmp'
    temporary.mkdir()
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(('SYMVAULT_', 'SYMAIRA_'))
           and k not in {'DISPLAY', 'WAYLAND_DISPLAY', 'DBUS_SESSION_BUS_ADDRESS',
                         'XAUTHORITY', 'EDITOR', 'VISUAL'} }
    env.update(HOME=str(home), USERPROFILE=str(home), XDG_CONFIG_HOME=str(home/'config'),
               XDG_DATA_HOME=str(home/'data'), XDG_CACHE_HOME=str(home/'cache'),
               TMPDIR=str(temporary), TEMP=str(temporary), TMP=str(temporary),
               SYMVAULT_TEST_KEYRING='memory', SYMVAULT_NO_NOTIFY='1',
               # pyte is a screen decoder, not an xterm OSC color-query peer.
               # Advertising xterm makes Go's lazy termenv query reader compete
               # with Bubble Tea for confirmation keys. screen-256color is the
               # actual emulated capability set (no OSC 10/11 reports).
               TERM='screen-256color', TZ='UTC', NO_COLOR='1',
               TUI_PRIVATE_ENV='public-environment-filter-canary')
    env.update(provider)
    return env


@contextlib.contextmanager
def private_provider(base, xvfb, xclip):
    if platform.system() != 'Linux':
        assert platform.system() in {'Darwin', 'Windows'}
        assert os.environ.get('GITHUB_ACTIONS') == 'true'
        assert os.environ.get('SYMVAULT_DISPOSABLE_NATIVE_RUNNER') == '1', \
            'native shared clipboard proof requires a disposable CI host'
        yield {}
        return
    xvfb, xclip = Path(xvfb).resolve(), Path(xclip).resolve()
    assert xvfb.is_file() and xclip.is_file()
    auth = base / 'Xauthority'
    cookie = secrets.token_bytes(16)

    def authority(number):
        values = [b'', str(number).encode(), b'MIT-MAGIC-COOKIE-1', cookie]
        auth.write_bytes(struct.pack('>H', 65535) + b''.join(
            struct.pack('>H', len(value)) + value for value in values))
        auth.chmod(0o600)

    authority(0)
    with (base/'xvfb.log').open('wb') as log:
        server = subprocess.Popen([xvfb, '-displayfd', '1', '-screen', '0',
                                   '1280x800x24', '-nolisten', 'tcp', '-noreset',
                                   '-auth', auth, '-fp', 'built-ins'],
                                  stdout=subprocess.PIPE, stderr=log)
        lines = queue.Queue()
        reader = threading.Thread(target=lambda: lines.put(server.stdout.readline()))
        reader.start()
        try:
            number = lines.get(timeout=15).decode().strip()
            assert number.isdecimal(), 'private authenticated X server failed'
            authority(number)
            yield {'DISPLAY': ':'+number, 'XAUTHORITY': str(auth),
                   'PATH': str(xclip.parent)+os.pathsep+os.environ['PATH']}
        finally:
            if server.poll() is None:
                server.terminate()
            server.wait(timeout=10)
            reader.join(timeout=5)
            server.stdout.close()
            assert not reader.is_alive(), 'private display reader did not join'


ERROR_ACCESS_DENIED = 5  # OpenClipboard while another thread/process holds it
ERROR_CLIPBOARD_NOT_OPEN = 1418


class ClipboardBusy(AssertionError):
    """The native clipboard was contended; the read says nothing about its content.

    Subclasses AssertionError so an unhandled busy clipboard still fails the
    harness exactly as before. Browser.wait() treats it as "not yet satisfied"
    (neither empty nor populated) and polls again inside its own timeout.
    """


def windows_clipboard_once(user, kernel, last_error, wstring_at):
    """One Open/Get/Close pass. CloseClipboard only follows a successful Open."""
    if not user.OpenClipboard(None):
        error = last_error()
        if error == ERROR_ACCESS_DENIED:
            raise ClipboardBusy(('native clipboard busy', error))
        raise AssertionError(('native clipboard did not open', error))
    try:
        handle = user.GetClipboardData(13)  # actual CF_UNICODETEXT
        if not handle:
            data = b''
        else:
            pointer = kernel.GlobalLock(handle)
            if not pointer:
                raise AssertionError(('native clipboard handle did not lock', last_error()))
            try:
                data = wstring_at(pointer).encode('utf-8')
            finally:
                kernel.GlobalUnlock(handle)
    except BaseException:
        user.CloseClipboard()  # never mask the primary failure
        raise
    if not user.CloseClipboard():
        error = last_error()
        if error == ERROR_CLIPBOARD_NOT_OPEN:
            # The clipboard was closed under us; the bytes read are unproven.
            raise ClipboardBusy(('native clipboard closed concurrently', error))
        raise AssertionError(('native clipboard did not close', error))
    return data


def clipboard(env, busy_timeout=2):
    """Read the native clipboard. On Windows a contended clipboard is retried for
    busy_timeout seconds; busy_timeout=0 raises ClipboardBusy at once so a
    Browser.wait() poll can treat it as not-yet-satisfied."""
    if platform.system() == 'Darwin':
        return checked(['/usr/bin/pbpaste'], env=env, timeout=5)
    if platform.system() == 'Windows':
        import ctypes
        from ctypes import wintypes
        user = ctypes.WinDLL('user32', use_last_error=True)
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        user.OpenClipboard.argtypes = [wintypes.HWND]
        user.OpenClipboard.restype = wintypes.BOOL
        user.CloseClipboard.argtypes = []
        user.CloseClipboard.restype = wintypes.BOOL
        user.GetClipboardData.argtypes = [wintypes.UINT]
        user.GetClipboardData.restype = wintypes.HANDLE
        kernel.GlobalLock.argtypes = [wintypes.HGLOBAL]
        kernel.GlobalLock.restype = ctypes.c_void_p
        kernel.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        until = time.monotonic()+busy_timeout
        while True:
            try:
                return windows_clipboard_once(user, kernel, ctypes.get_last_error, ctypes.wstring_at)
            except ClipboardBusy as busy:
                if time.monotonic() >= until:
                    raise ClipboardBusy(('native clipboard remained busy', *busy.args)) from None
                time.sleep(0.02)
    executable = shutil.which('xclip', path=env['PATH'])
    assert executable
    result = subprocess.run([executable, '-selection', 'clipboard', '-out'],
                            env=env, capture_output=True, timeout=5)
    assert result.returncode == 0 or (result.returncode == 1 and
           re.search(rb'target (?:STRING|UTF8_STRING) not available', result.stderr)), \
        ('private clipboard query failed', result.returncode, scrub(result.stderr.decode(errors='replace')))
    return result.stdout


def terminal_modes(state):
    state = list(state)
    if platform.system() == 'Darwin':
        # Same documented kernel-only PENDIN exclusion as the Go observer.
        state[3] &= ~0x20000000
    return state


class Browser:
    def __init__(self, binary, helper, home, root, env):
        self.home, self.env = home, env
        self.capture = bytearray()
        self.screen = pyte.Screen(120, 32)
        self.stream = pyte.Stream(self.screen)
        self.decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
        self.escape_tail = b''
        self.console_receipt = home/'console.json'
        argv = [str(helper), '--root', str(root), '--console-binary', str(binary),
                '--console-receipt', str(self.console_receipt)]
        if os.name == 'nt':
            from winpty import Backend, PtyProcess
            # Explicit ConPTY backend, never a pipe or Wine emulation.
            self.child = PtyProcess.spawn(argv, cwd=str(home), env=env,
                                          dimensions=(32, 120), backend=str(Backend.ConPTY))
            self.master = None
        else:
            import fcntl
            import pty
            import termios
            self.master, self.slave = pty.openpty()
            fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack('HHHH', 32, 120, 0, 0))
            self.original = termios.tcgetattr(self.slave)

            def setup():
                os.setsid()
                fcntl.ioctl(self.slave, termios.TIOCSCTTY, 0)

            self.child = subprocess.Popen(argv, cwd=home, env=env, stdin=self.slave,
                                          stdout=self.slave, stderr=self.slave,
                                          preexec_fn=setup)

    def alive(self):
        return self.child.isalive() if os.name == 'nt' else self.child.poll() is None

    def write(self, value):
        if os.name == 'nt':
            self.child.write(value)
        else:
            os.write(self.master, value.encode())

    def pump(self, seconds=0.12):
        end = time.monotonic()+seconds
        while time.monotonic() < end:
            descriptor = self.child.fileobj if os.name == 'nt' else self.master
            ready, _, _ = select.select([descriptor], [], [], min(0.05, max(0, end-time.monotonic())))
            if not ready:
                continue
            try:
                data = self.child.read(65536).encode() if os.name == 'nt' else os.read(self.master, 65536)
            except (EOFError, OSError):
                if not self.alive():
                    return
                raise
            if not data:
                return
            self.capture.extend(data)
            query = self.escape_tail+data
            # Crossterm requests cursor position during clear/resize; answer the
            # actual terminal query, including when it spans reads.
            for _ in range(query.count(b'\x1b[6n')):
                self.write('\x1b[1;1R')
            self.escape_tail = query[-3:]
            self.stream.feed(self.decoder.decode(data))

    def view(self):
        return '\n'.join(self.rows())

    def detail(self):
        return '\n'.join(self.rows(42))

    def updated(self):
        """The details pane's `Updated:` value (border cells stripped), or None."""
        found = re.search(r'Updated: ([^\u2502]*)', self.detail())
        return found.group(1).strip() if found else None

    def deletion_visible(self):
        # A legitimate "Deleted alpha/login" status is not an entry.
        return PATHS[0] not in self.detail() and '[1/2]' in self.view()

    def rows(self, first=0):
        # Read actual cell positions. pyte 0.8.2's display accessor indexes an
        # empty wide-character stub after an ANSI partial overwrite and raises
        # IndexError. A stub carries no text; retain its cell as a blank instead
        # of modifying the stream or supplying any application behavior.
        return [''.join(self.screen.buffer[y][x].data or ' '
                        for x in range(first, self.screen.columns))
                for y in range(self.screen.lines)]

    def wait(self, predicate, description, timeout=15):
        end = time.monotonic()+timeout
        busy = []
        def satisfied():
            # A contended native clipboard is neither empty nor populated: not yet satisfied.
            try:
                return predicate()
            except ClipboardBusy as error:
                busy[:] = [error.args]
                return False
        while time.monotonic() < end:
            self.pump()
            if satisfied():
                return
            if not self.alive():
                break
        # Exit can occur between the predicate and alive() observations. A
        # receipt/exit predicate must be checked after that final transition.
        if satisfied():
            return
        raise AssertionError(description+(f'; last clipboard state={busy[0]}' if busy else '')
                             +'; screen='+scrub(self.view())[-2000:])

    def keys(self, text):
        for character in text:
            self.write(character)
            self.pump(0.09)  # individual keys, not Bubble Tea paste messages

    def select(self, path):
        self.write('\x1b[H')
        self.wait(lambda: PATHS[0] in self.detail(), 'home selection')
        for _ in range(PATHS.index(path)):
            self.write('j')
            self.pump(0.2)
        self.wait(lambda: path in self.detail(), 'selected encrypted entry '+path)

    def unlock(self):
        self.wait(lambda: 'passphrase' in self.view().lower(), 'actual hidden unlock prompt')
        self.write(PHRASE+('\r' if os.name == 'nt' else '\n'))
        # The field rows render in name order, so once the `username:` row is on screen the `password:`
        # row's bytes are already in the capture.
        self.wait(lambda: 'Entries' in self.view() and PATHS[0] in self.detail() and 'username: ' in self.detail(),
                  'actual encrypted browser')
        assert all(c.encode() not in self.capture for c in CANARIES), 'implicit canary reveal'
        assert b'public-tui-user' not in self.capture, 'ADR 0040: username shown before an approved reveal'
        self.wait(lambda: 'username: '+MASKED in self.detail(), 'ADR 0040: masked details pane')
        assert PHRASE.encode() not in self.capture, 'unlock passphrase echoed'

    def copy(self, value=CANARIES[0]):
        self.write('\r')
        self.wait(lambda: clipboard(self.env, busy_timeout=0) == value.encode(), 'actual native clipboard delivery')
        assert value not in self.view(), 'copy implicitly revealed a secret'

    def expiry(self, started=None):
        started = time.monotonic() if started is None else started
        self.wait(lambda: not clipboard(self.env, busy_timeout=0), 'actual native clipboard expiry', timeout=6)
        elapsed = time.monotonic()-started
        assert 1.3 <= elapsed <= 6, ('unexpected configured clipboard expiry', elapsed)
        return elapsed

    def finish(self, expected_exit, observation=None):
        # Keep the console wrapper alive until mode checks finish. Darwin
        # revokes slave ioctls when the controlling session leader exits.
        self.wait(self.console_receipt.is_file, 'actual CLI exit and native console receipt', timeout=10)
        receipt = json.loads(self.console_receipt.read_bytes())
        assert receipt == {'exit_code': expected_exit, 'input_restored': True, 'output_restored': True}, receipt
        if os.name != 'nt':
            import termios
            assert terminal_modes(termios.tcgetattr(self.slave)) == terminal_modes(self.original), 'controlling PTY was not restored'
        if observation is not None:
            observation()  # actual CLI has exited; wrapper/provider still live
        Path(str(self.console_receipt)+'.release').write_text('release\n')
        self.wait(lambda: not self.alive(), 'native console wrapper exit', timeout=10)
        self.pump(0.1)
        return receipt

    def quit(self, key='q', clipboard_owned=False, observe_clipboard=False):
        started = time.monotonic()
        self.write(key)
        clipboard_observation = {}
        def exited():
            if clipboard_owned:
                assert time.monotonic()-started < 1.3, 'quit was measured only after timer expiry'
                assert not clipboard(self.env), 'copied secret survived quit'
            if observe_clipboard:
                clipboard_observation['clipboard_survived_quit'] = clipboard(self.env) == CANARIES[0].encode()
        observed = self.finish(0, exited)
        assert PHRASE.encode() not in self.capture
        return {'exit_code': 0, 'terminal_restored': True,
                'input_restored': True, 'output_restored': True,
                'console': observed,
                **clipboard_observation,
                'capture_sha256': hashlib.sha256(self.capture).hexdigest()}

    def editor_terminal_restored(self):
        if os.name == 'nt':
            return None  # post-exit native input/output modes are independently checked
        import termios
        return terminal_modes(termios.tcgetattr(self.slave)) == terminal_modes(self.original)

    def resize(self):
        if os.name == 'nt':
            self.child.setwinsize(28, 100)
        else:
            import fcntl
            import termios
            fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack('HHHH', 28, 100, 0, 0))
            os.killpg(self.child.pid, signal.SIGWINCH)
        self.screen.resize(28, 100)
        self.pump(0.3)
        assert 'Entries' in self.view() and self.alive()

    def close(self):
        if os.name == 'nt':
            # Close both PtyProcess sockets even after isalive marks it closed.
            errors = []
            if self.alive():
                try:
                    # The ConPTY child is the console wrapper, not the CLI.
                    # Kill its descendants before the wrapper: terminating only
                    # the wrapper can leave the mutant holding its fixture cwd
                    # open, masking the expected reveal rejection with WinError 32.
                    checked(['taskkill.exe', '/PID', str(self.child.pid), '/T', '/F'], timeout=10)
                except Exception as error:
                    errors.append(error)
                try:
                    assert self.child.terminate(force=True), 'native ConPTY child did not terminate'
                except Exception as error:
                    errors.append(error)
            # terminate() already cancels pending I/O. Repeating cancel_io()
            # after it/natural exit raises WinptyError: Element not found.
            for cleanup in (self.child.fileobj.close, self.child._server.close,
                            lambda: self.child._thread.join(timeout=5)):
                try:
                    cleanup()
                except Exception as error:
                    errors.append(error)
            if self.child._thread.is_alive():
                errors.append(AssertionError('native ConPTY reader did not join'))
            if errors:
                raise ExceptionGroup('native ConPTY cleanup failed: '+
                                     '; '.join(scrub(type(e).__name__+': '+str(e)) for e in errors), errors)
        else:
            if self.alive():
                os.killpg(self.child.pid, signal.SIGKILL)
            self.child.wait(timeout=10)
            os.close(self.master)
            os.close(self.slave)


def snapshot(helper, root, home, env, config_receipt=None):
    command = [helper, '--root', root, '--snapshot']
    if config_receipt is not None:
        command.extend(['--config-receipt', config_receipt])
    if SNAPSHOT_BIN is not None:
        env = dict(env, TUI_SNAPSHOT_BIN=str(SNAPSHOT_BIN))
    return json.loads(checked(command, cwd=home, env=env))


def run_case(case, label, binary, helper, seed, base, provider):
    home = base/(case+'-'+label+'-home')
    env = fixture_env(home, provider)
    root = home/'vault'
    shutil.copytree(seed, root)
    seeded = inventory(seed, sorted(str(p.relative_to(seed)) for p in seed.rglob('*') if p.is_file()))
    assert inventory(root, list(seeded)) == seeded
    row = {'case': case, 'seeded_files': seeded, 'passed': False}
    try:
        config_receipt = home/'before-config.json'
        before = snapshot(helper, root, home, env, config_receipt)
        row['before'] = before
        row['before_config'] = json.loads(config_receipt.read_bytes())
        expected_ttl = 0 if case == 'zero-ttl-quit-cleanup' else 2
        assert all(type(row['before_config'][key]) is int and row['before_config'][key] == expected_ttl
                   for key in ['vault_clipboard_seconds', 'persisted_clipboard_seconds']), 'pre-runtime fixture duration changed'
    except Exception as error:
        row['failure'] = scrub(type(error).__name__+': '+str(error))
        raise CaseFailure(row) from error
    if case == 'uninitialized':
        root = home/'nonexistent'
    ready, release = home/'editor-ready.json', home/'editor-release'
    mode = 'invalid' if 'invalid' in case else 'empty' if case == 'editor-empty' else \
           'failure' if case == 'editor-failure' else 'valid'
    if case.startswith(('editor-', 'add-')):
        # Real editor environments correctly strip arbitrary fixture variables.
        # Configure this copied fixture executable through a private sidecar;
        # production environment filtering is exercised without an exception.
        editor = home/('fixture-editor.exe' if os.name == 'nt' else 'fixture-editor')
        shutil.copy2(helper, editor)
        with os.fdopen(os.open(str(editor)+'.editor.json', os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), 'w') as sidecar:
            json.dump({'Mode': mode, 'Ready': str(ready), 'Release': str(release),
                       'Console': str(home/'console.json.before')}, sidecar)
        env.update(EDITOR=str(editor))
    browser = Browser(binary, helper, home, root, env)
    try:
        if case in {'uninitialized', 'locked-wrong-passphrase'}:
            if case == 'locked-wrong-passphrase':
                browser.wait(lambda: 'passphrase' in browser.view().lower(), 'hidden locked prompt')
                browser.write('public-wrong-passphrase-782a'+('\r' if os.name == 'nt' else '\n'))
            observed = browser.finish(EXIT_CLASSES[case][label])
            assert all(c.encode() not in browser.capture for c in [PHRASE, *CANARIES])
            row.update(exit_code=observed['exit_code'], terminal_restored=True, console=observed,
                       diagnostic=scrub(browser.capture.decode(errors='replace')),
                       capture_sha256=hashlib.sha256(browser.capture).hexdigest())
            row.update(input_restored=True, output_restored=True,
                       after=snapshot(helper, home/'vault', home, env), canary_disclosure=False)
            assert row['after'] == before
            row['passed'] = True
            return row
        browser.unlock()
        if case == 'browser-navigation-filter-sort-help':
            browser.write('r')
            browser.wait(lambda: CANARIES[0] in browser.view(), 'explicit reveal')
            browser.write('r')
            browser.wait(lambda: CANARIES[0] not in browser.view(), 'explicit redact')
            browser.select(PATHS[-1])
            browser.select(PATHS[0])
            for label_text, selected in V1_SORTS:
                browser.write('s')
                browser.wait(lambda: '[sort: '+label_text+']' in browser.view() and selected in browser.detail(),
                             'actual selected sort order')
            browser.write('?')
            browser.wait(lambda: 'Help' in browser.view() and 'Ctrl+C' in browser.view(), 'actual help')
            browser.write('?'); browser.pump()
            # ADR 0056: the tag prompt is disabled; it consumes keys until Enter/Esc and never turns them
            # into a reveal or a copy, and the list keeps every entry. Its status line stays until the next
            # action, so leaving the prompt is shown by a navigation key acting again.
            for dismiss in ['\r', '\x1b']:
                browser.write('t')
                browser.wait(lambda: 'Tag filtering is unavailable' in browser.view(), 'disabled tag prompt')
                browser.keys('wjr'); browser.write(dismiss)
                browser.wait(lambda: '[1/3]' in browser.view() and PATHS[0] in browser.detail()
                             and PATHS[1] in browser.view(), 'disabled tag prompt kept every entry')
                assert CANARIES[0] not in browser.view(), 'disabled tag prompt revealed a value'
                assert clipboard(env, busy_timeout=0) != CANARIES[0].encode(), 'disabled tag prompt copied a value'
                browser.write('j')
                browser.wait(lambda: PATHS[1] in browser.detail() and '[2/3]' in browser.view(),
                             'disabled tag prompt dismissed')
                browser.select(PATHS[0])
            browser.write('/'); browser.pump(); browser.keys('alp'); browser.write('\x1b')
            browser.wait(lambda: '[1/1]' in browser.view() and PATHS[1] not in browser.view(), 'name escape retains query')
            browser.resize()
            row['explicit_reveal_observed'] = True
            row.update(browser.quit())
        elif case == 'native-copy-expiry-quit':
            browser.copy(); row['expiry_seconds'] = browser.expiry()
            browser.copy(); row.update(browser.quit(clipboard_owned=True))
        elif case == 'generated-password-not-persisted':
            browser.write('g'); browser.pump(); browser.keys('0'); browser.write('\r')
            browser.wait(lambda: 'Invalid length' in browser.view(), 'invalid generator length')
            browser.write('\x7f'); browser.pump(); browser.keys('8'); browser.write('s'); browser.pump()
            browser.write('\r')
            browser.wait(lambda: len(clipboard(env, busy_timeout=0)) == 8, 'actual generated native clipboard delivery')
            generated = clipboard(env)
            assert re.fullmatch(rb'[A-Za-z0-9]{8}', generated), 'symbol toggle ignored'
            assert generated not in browser.capture, 'generated password implicitly revealed'
            row['generated_length'] = 8
            row.update(browser.quit(clipboard_owned=True))
        elif case.startswith(('editor-', 'add-')):
            if case == 'editor-valid-and-expiry':
                browser.copy()
                copied = time.monotonic()
            if case.startswith('add-'):
                browser.write('a'); browser.pump(); browser.keys('delta/new'); browser.write('\r')
            else:
                updated_before = browser.updated()
                assert updated_before, 'details pane shows no Updated timestamp'
                browser.write('e')
                browser.wait(lambda: 'y/N' in browser.view(), 'edit confirmation')
                browser.write('y')
            browser.wait(ready.is_file, 'actual foreground editor opened real document')
            editor = json.loads(ready.read_bytes())
            assert editor['input_is_terminal'] and editor['output_is_terminal'] and editor['document_bytes'] > 0
            assert editor['environment_filtered'] is True, 'editor environment filtering weakened'
            assert editor['foreground_terminal_restored'] is (label == 'rust'), 'foreground terminal decision changed'
            if os.name != 'nt':
                assert editor['mode'] == 0o600, 'editor document permissions'
            row['editor'] = editor
            row['editor_terminal_restored'] = browser.editor_terminal_restored()
            if os.name != 'nt':
                assert row['editor_terminal_restored'] == (label == 'rust'), 'versioned foreground-terminal decision changed'
            if case == 'editor-valid-and-expiry':
                row['expiry_seconds'] = browser.expiry(copied)
                assert not release.exists() and browser.alive(), 'editor finished before expiry observation'
            release.write_text('release\n')
            # ADR 0040: the pane stays masked after an edit. An edit shows in the pane's Updated timestamp
            # (the copy's expiry status may replace the transient `Updated <path>` line); an add selects the
            # new entry; a refused document keeps its status.
            if mode == 'valid' and case.startswith('editor-'):
                browser.wait(lambda: PATHS[0] in browser.detail() and browser.updated() not in (None, updated_before),
                             'actual editor result returned to browser')
            elif mode == 'valid':
                browser.wait(lambda: 'delta/new' in browser.detail() and '/4]' in browser.view(),
                             'actual editor result returned to browser')
            else:
                expected = {'invalid': 'invalid JSON', 'empty': 'empty file', 'failure': 'editor failed'}[mode]
                browser.wait(lambda: expected in browser.view(), 'actual editor result returned to browser')
            assert 'public-tui-edited-user' not in browser.view(), 'ADR 0040: edited value shown without a reveal'
            assert CANARIES[-1] not in browser.view(), 'editor result was implicitly revealed'
            assert not list((home/'tmp').glob('symvault-edit-*')), 'plaintext editor document survived completion'
            row.update(browser.quit())
        elif case == 'delete-confirmation':
            browser.write('d'); browser.wait(lambda: 'y/N' in browser.view(), 'delete confirmation')
            browser.write('n'); browser.pump()
            assert snapshot(helper, root, home, env) == before, 'cancelled deletion mutated vault'
            browser.write('d'); browser.wait(lambda: 'y/N' in browser.view(), 'second delete confirmation')
            browser.write('y')
            browser.wait(browser.deletion_visible, 'confirmed deletion')
            row.update(browser.quit())
        elif case == 'zero-ttl-quit-cleanup':
            browser.copy()
            copied = time.monotonic()
            browser.pump(2.2)
            row['zero_ttl_observation_seconds'] = time.monotonic()-copied
            assert clipboard(env) == CANARIES[0].encode(), 'configured zero unexpectedly expired'
            row.update(browser.quit(observe_clipboard=True))
            row['clipboard_survived_console_exit'] = clipboard(env) == CANARIES[0].encode()
            assert row['clipboard_survived_quit'] == (label == 'go'), 'versioned zero-TTL cleanup decision changed'
            # Explicitly clear the disposable native clipboard after recording
            # Go's retained copy; never leave a fixture canary in the provider.
            if label == 'go':
                if platform.system() == 'Darwin':
                    subprocess.run(['/usr/bin/pbcopy'], input=b'', env=env, check=True, timeout=5)
                elif platform.system() == 'Windows':
                    import ctypes
                    user = ctypes.WinDLL('user32')
                    assert user.OpenClipboard(None)
                    try:
                        assert user.EmptyClipboard()
                    finally:
                        user.CloseClipboard()
                else:
                    subprocess.run([shutil.which('xclip', path=env['PATH']), '-selection', 'clipboard'],
                                   input=b'', env=env, check=True, timeout=5)
        elif case == 'ctrl-c-filter-cleanup':
            browser.copy()
            browser.write('/'); browser.pump()
            row.update(browser.quit('\x03', clipboard_owned=True))
        else:
            raise AssertionError('unhandled browser case '+case)
        after = snapshot(helper, root, home, env)
        row['after'] = after
        if case == 'delete-confirmation':
            assert after == before[1:], 'confirmed deletion changed other encrypted entries'
        elif case in {'editor-valid-and-expiry', 'add-valid'}:
            changed = PATHS[0] if case.startswith('editor-') else 'delta/new'
            before_map = {r['path']: r for r in before}
            after_map = {r['path']: r for r in after}
            assert set(after_map) == set(before_map) | {changed}
            assert all(after_map[p] == r for p, r in before_map.items() if p != changed)
            data = {'password': CANARIES[-1], 'username': 'public-tui-edited-user'}
            expected_hash = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            assert after_map[changed]['data_sha256'] == expected_hash, 'editor changes did not reach actual encrypted store'
        else:
            assert after == before, 'non-writing browser action mutated encrypted data'
        assert PHRASE.encode() not in browser.capture
        if case != 'browser-navigation-filter-sort-help':
            assert all(c.encode() not in browser.capture for c in CANARIES), 'implicit canary output'
        row.update(passed=True, canary_disclosure=False)
        return row
    except Exception as error:
        row.update(failure=scrub(type(error).__name__+': '+str(error)),
                   diagnostic=scrub(browser.capture.decode(errors='replace')),
                   capture_sha256=hashlib.sha256(browser.capture).hexdigest())
        raise CaseFailure(row) from error
    finally:
        if CAPTURE_OUTPUT is not None:
            CAPTURE_OUTPUT.mkdir(parents=True, exist_ok=True)
            artifact = CAPTURE_OUTPUT/(case+'-'+label+'.terminal')
            artifact.write_bytes(browser.capture)
            row.update(capture_artifact=str(artifact.relative_to(CAPTURE_OUTPUT.parent)),
                       capture_bytes=len(browser.capture), capture_sha256=digest(artifact))
        try:
            browser.close()
        except Exception as error:
            row['cleanup_failure'] = scrub(type(error).__name__+': '+str(error))
            if 'failure' not in row:
                row.update(passed=False, failure='cleanup failed: '+row['cleanup_failure'])
                raise CaseFailure(row) from error


class CaseFailure(AssertionError):
    def __init__(self, row):
        self.row = row
        super().__init__(row['failure'])


def source_inventory():
    names = checked(['git', 'ls-files', '--cached', '--others', '--exclude-standard']).decode().splitlines()
    names = sorted(x for x in names if x.startswith(('crates/', 'third_party/', 'testdata/', '.cargo/'))
                   or x in {'Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', '.gitattributes', 'deny.toml',
                            'scripts/rust-port/tui_contract.py', 'scripts/rust-port/tui_fixture.go.txt',
                            'scripts/rust-port/tui_driver.py', 'scripts/rust-port/go_observations_common.py',
                            'scripts/rust-port/tui_harness_test.py', 'scripts/rust-port/tui_mutation_test.py',
                            'scripts/rust-port/tui_delete_status_fixture.json',
                            'scripts/rust-port/tui-validation-requirements.txt',
                            '.github/workflows/rust-tui.yml', 'docs/adr/0029-native-vault-browser.md'})
    names += [x for x in checked(['git', 'ls-files', '--cached', '--others', '--exclude-standard']).decode().splitlines()
              if x.startswith('scripts/rust-port/fixtures/go-observations/tui-contract.')]
    names = sorted(set(names))
    assert all((ROOT/name).resolve().is_relative_to(ROOT) for name in names), 'source escaped checkout'
    return inventory(ROOT, names)


def clean_source():
    return not checked(['git', 'status', '--porcelain=v1', '--untracked-files=all']).strip()


def evidence_artifact(root, name, size, sha256):
    assert isinstance(name, str), 'invalid artifact path'
    name = Path(name)
    assert not name.is_absolute() and '..' not in name.parts, 'artifact path escaped evidence root'
    path = (root/name).resolve()
    assert path.is_relative_to(root.resolve()) and path.is_file(), 'artifact path escaped evidence root'
    raw = path.read_bytes()
    assert type(size) is int and len(raw) == size, 'artifact size mismatch'
    assert isinstance(sha256, str) and re.fullmatch(r'[0-9a-f]{64}', sha256), 'invalid artifact digest'
    assert hashlib.sha256(raw).hexdigest() == sha256, 'artifact digest mismatch'
    return raw


def build_source_bound_rust(rust, base, receipt):
    manifest = ROOT/'Cargo.toml'
    metadata = json.loads(checked(['cargo', 'metadata', '--manifest-path', manifest,
                                   '--no-deps', '--format-version', '1', '--locked']))
    assert Path(metadata['workspace_root']).resolve() == ROOT, 'wrong Cargo workspace'
    for package in metadata['packages']:
        assert Path(package['manifest_path']).resolve().is_relative_to(ROOT), 'dependency source escaped checkout'
        assert all(Path(t['src_path']).resolve().is_relative_to(ROOT) for t in package['targets'])
    # Cargo freshness alone does not prove an externally supplied binary's
    # contents. Rebuild into a new run-owned target and compare actual bytes.
    env = os.environ.copy()
    env.update(CARGO_INCREMENTAL='0', CARGO_PROFILE_DEV_DEBUG='0', CARGO_PROFILE_TEST_DEBUG='0')
    exe = rust_exe_name()
    build = ['cargo', 'build', '--manifest-path', manifest, '-p', 'symvault-cli', '--bin', 'symvault', '--locked']
    if platform.system() != 'Darwin':
        env['CARGO_TARGET_DIR'] = str(base/'rust-source-build')
        checked(build, env=env, timeout=900)
        rebuilt = base/'rust-source-build/debug'/exe
        record_rebuild(rebuilt, rust, receipt)
        return
    # Darwin's linker derives LC_UUID (and so one code-signature page hash)
    # from the absolute output path, so a rebuild in any other directory can
    # never be byte-identical. Keep exact equality by rebuilding from scratch
    # at the very same absolute target path: the whole original target tree is
    # moved aside (same-volume rename), rebuilt, and always moved back, so the
    # externally supplied binary is never replaced.
    target = rust.parent.parent
    assert rust.parent.name == 'debug' and rust.name == exe and target.is_dir(), \
        'Darwin source-bound rebuild requires a cargo <target>/debug/symvault binary'
    assert not target.is_symlink() and target.resolve() == target, 'target directory must be a real absolute path'
    aside = target.with_name(target.name+'.source-bound-original')
    assert not aside.exists(), 'stale source-bound original target directory'
    original_sha256 = digest(rust)
    target.rename(aside)
    try:
        env['CARGO_TARGET_DIR'] = str(target)
        checked(build, env=env, timeout=900)
        record_rebuild(target/'debug'/exe, aside/'debug'/exe, receipt)
    finally:
        # Restoring the original must not depend on deleting the rebuilt tree
        # (a deletion race left "Directory not empty"): rename both, then
        # discard the rebuilt tree on a best-effort basis.
        discarded = target.with_name(target.name+'.source-bound-rebuilt')
        shutil.rmtree(discarded, ignore_errors=True)
        if target.exists():
            target.rename(discarded)
        aside.rename(target)
        for _ in range(5):
            shutil.rmtree(discarded, ignore_errors=True)
            if not discarded.exists():
                break
            time.sleep(1)
    assert digest(rust) == original_sha256, 'binary under test changed during source rebuild'


def rust_exe_name():
    return 'symvault.exe' if os.name == 'nt' else 'symvault'


def record_rebuild(rebuilt, original, receipt):
    receipt['rebuilt_rust_executable_sha256'] = digest(rebuilt)
    if COMMAND_OUTPUT is not None:
        retained = COMMAND_OUTPUT/('source-rebuild.exe' if os.name == 'nt' else 'source-rebuild')
        shutil.copy2(rebuilt, retained)
        receipt['rebuilt_binary_artifact'] = str(retained.relative_to(COMMAND_OUTPUT.parent))
        receipt['rebuilt_binary_bytes'] = retained.stat().st_size
    assert receipt['rebuilt_rust_executable_sha256'] == digest(original), 'source/binary mismatch'
    receipt['binary_source_verified'] = True


def validate_receipt(receipt, candidate, native_os, architecture, sources, binary_sha256, evidence_root=None):
    assert isinstance(candidate, str) and re.fullmatch(r'[0-9a-f]{40}', candidate), 'invalid candidate commit'
    assert receipt['schema_version'] == 2 and type(receipt['schema_version']) is int
    assert receipt['candidate_commit'] == candidate, 'candidate identity mismatch'
    assert receipt['oracle_commit'] == ORACLE, 'oracle identity mismatch'
    assert receipt['native_os'] == native_os and receipt['architecture'] == architecture, 'native target mismatch'
    for key in ['passed', 'candidate_worktree_clean', 'candidate_worktree_clean_at_end', 'binary_source_verified']:
        assert receipt[key] is True, 'missing/false '+key
    assert receipt['candidate_sources'] == sources and receipt['candidate_sources_at_end'] == sources, 'source inventory mismatch'
    recorded = receipt['go_observation']
    assert recorded['oracle_commit'] == ORACLE and re.fullmatch(r'[0-9a-f]{64}', recorded['sha256']), 'recorded Go observation identity'
    assert set(receipt['seed_configs']) == {'0', '2'}, 'missing seed config observations'
    for ttl in [0, 2]:
        config = receipt['seed_configs'][str(ttl)]
        for key in ['requested_clipboard_seconds', 'effective_clipboard_seconds']:
            assert type(config[key]) is int and config[key] == ttl, 'fixture clipboard duration mismatch'
        assert type(config['initial_roundtrip_clipboard_seconds']) is int
        assert config['initial_roundtrip_clipboard_seconds'] == (30 if ttl == 0 else 2)
    for key in ['rust_executable_sha256', 'rebuilt_rust_executable_sha256']:
        value = receipt[key]
        assert isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value)
        assert value == binary_sha256, 'source/binary mismatch'
    if evidence_root is not None:
        evidence_artifact(evidence_root, receipt['rebuilt_binary_artifact'],
                          receipt['rebuilt_binary_bytes'], receipt['rebuilt_rust_executable_sha256'])
    for label in ['go', 'rust']:
        rows = receipt[label]
        assert [row['case'] for row in rows] == CASES, 'incomplete/duplicate case set'
        for row in rows:
            assert row['passed'] is True, 'missing/false case success'
            assert 'failure' not in row and 'cleanup_failure' not in row, 'failed case observations'
            replayed = row.get('replayed') is True
            assert replayed is (label == 'go'), 'only the Go side is a recorded observation'
            if row['case'] != 'public-keybinding-table':
                expected_ttl = 0 if row['case'] == 'zero-ttl-quit-cleanup' else 2
                assert all(type(row['before_config'][key]) is int and row['before_config'][key] == expected_ttl
                           for key in ['vault_clipboard_seconds', 'persisted_clipboard_seconds']), 'pre-runtime fixture duration changed'
            assert type(row['exit_code']) is int, 'invalid exit code type'
            expected_exit = EXIT_CLASSES.get(row['case'], {}).get(label, 0)
            assert row['exit_code'] == expected_exit, 'exit class mismatch'
            if row['case'] != CASES[-1]:
                for key in ['terminal_restored', 'input_restored', 'output_restored']:
                    assert row[key] is True, 'un-restored terminal modes'
                assert row['canary_disclosure'] is False, 'canary disclosure'
                console = row['console']
                assert type(console['exit_code']) is int and console['exit_code'] == expected_exit
                assert console['input_restored'] is True and console['output_restored'] is True, 'un-restored native console'
                if row['case'] == 'zero-ttl-quit-cleanup':
                    assert row['clipboard_survived_quit'] is (label == 'go'), 'versioned zero-TTL cleanup decision changed'
                    if replayed:
                        assert row['zero_timer_exercised'] is True, 'zero timer was not exercised'
                    else:
                        seconds = row['zero_ttl_observation_seconds']
                        assert type(seconds) is float and math.isfinite(seconds) and seconds >= 2.05, 'zero timer was not exercised'
                if replayed:
                    # Captured with the Go run: the terminal bytes were checked for the passphrase and canaries then.
                    assert row['capture_policy_checked_at_capture'] is True, 'recorded Go terminal capture was not checked'
                elif evidence_root is not None:
                    raw = evidence_artifact(evidence_root, row['capture_artifact'], row['capture_bytes'], row['capture_sha256'])
                    assert PHRASE.encode() not in raw, 'passphrase disclosure'
                    if row['case'] != CASES[0]:
                        assert all(c.encode() not in raw for c in CANARIES), 'canary disclosure'
                assert isinstance(row['before'], list) and isinstance(row['after'], list)
                for state in ['before', 'after']:
                    for entry in row[state]:
                        assert set(entry) == {'path', 'tags', 'version', 'data_sha256'}, 'incomplete snapshot fields'
                        assert isinstance(entry['path'], str) and entry['path'], 'invalid snapshot path'
                        assert type(entry['version']) is int and entry['version'] > 0, 'invalid snapshot version'
                        assert entry['tags'] is None or (isinstance(entry['tags'], list) and all(isinstance(t, str) for t in entry['tags'])), 'invalid snapshot tags'
                        assert isinstance(entry['data_sha256'], str) and re.fullmatch(r'[0-9a-f]{64}', entry['data_sha256']), 'invalid snapshot digest'
                if row['case'].startswith(('editor-', 'add-')):
                    editor = row['editor']
                    assert editor['environment_filtered'] is True, 'editor environment filtering weakened'
                    assert editor['input_is_terminal'] is True and editor['output_is_terminal'] is True
                    assert editor['foreground_terminal_restored'] is (label == 'rust')
                    if replayed:
                        assert editor['document_nonempty'] is True
                    else:
                        assert type(editor['document_bytes']) is int and editor['document_bytes'] > 0
    for go_row, rust_row in zip(receipt['go'], receipt['rust']):
        if go_row['case'] != CASES[-1]:
            for field in ['before', 'after']:
                assert json.dumps(go_row[field], sort_keys=True) == json.dumps(rust_row[field], sort_keys=True), 'encrypted-store differential mismatch'
        else:
            assert v1_keybinding_sha256(receipt['keybindings'], go_row['stdout_sha256']) == rust_row['stdout_sha256'], \
                'keybinding byte mismatch'
    declared = sorted((d['case'], d['field'], d['decision']) for d in receipt['declared_differences'])
    assert declared == sorted(expected_declared()), 'declared differences changed'


def expected_declared():
    """(case, field, decision) of every Go/Rust difference a passing receipt declares, no more, no fewer."""
    return ([(c, 'foreground_terminal_restored', 'ADR-0029') for c in CASES if c.startswith(('editor-', 'add-'))]
            + [('zero-ttl-quit-cleanup', 'clipboard_survived_quit', 'ADR-0029')]
            + [(CASES[0], d['field'], d['decision']) for d in V1_BROWSER_DIFFERENCES]
            + [(c, V1_EDITOR_DIFFERENCE['field'], V1_EDITOR_DIFFERENCE['decision'])
               for c in ['editor-valid-and-expiry', 'add-valid']]
            + [(CASES[-1], V1_KEYBINDING_DIFFERENCE['field'], V1_KEYBINDING_DIFFERENCE['decision'])])


ROW_KEYS = ['case', 'passed', 'exit_code', 'terminal_restored', 'input_restored', 'output_restored', 'console',
            'canary_disclosure', 'before', 'after', 'before_config', 'seeded_files', 'explicit_reveal_observed',
            'clipboard_survived_quit', 'clipboard_survived_console_exit', 'generated_length',
            'editor_terminal_restored', 'stdout_sha256']


def normalize_row(row):
    """The deterministic facts of one case row: no timings, terminal bytes or document sizes.

    Those are checked where they are observed (the Go run at capture time, the Rust run live);
    what is recorded and compared is the store, the exit class, the modes and the decisions.
    """
    out = {key: row[key] for key in ROW_KEYS if key in row}
    if 'editor' in row:
        out['editor'] = {k: v for k, v in row['editor'].items() if k != 'document_bytes'}
        out['editor']['document_nonempty'] = row['editor']['document_bytes'] > 0
    if 'zero_ttl_observation_seconds' in row:
        out['zero_timer_exercised'] = row['zero_ttl_observation_seconds'] >= 2.05
    return out


def build_driver(base):
    """The fixture driver for this run: a launcher that execs this interpreter on tui_driver.py.

    It is a launcher file (not the script) so that a copy of it, the fixture editor, still names
    the driver and finds its `<copy>.editor.json` sidecar next to the copy.
    """
    import shlex
    launcher = base/'fixture-driver'
    launcher.write_text('#!/bin/sh\nexec %s %s --self "$0" "$@"\n' % (shlex.quote(sys.executable), shlex.quote(str(DRIVER))))
    launcher.chmod(0o755)
    return launcher


def run_cases(labels, helper, binaries, seeds, base, provider, receipt):
    """The fourteen browser cases for each implementation in `labels`."""
    for case in CASES[:-1]:
        for label in labels:
            try:
                row = run_case(case, label, binaries[label], helper,
                               seeds[0 if case == 'zero-ttl-quit-cleanup' else 2], base, provider)
            except CaseFailure as error:
                receipt[label].append(error.row)
                raise
            receipt[label].append(row)
            print(json.dumps({'case': case, 'implementation': label, 'passed': True}), flush=True)


def print_keybindings(binary, home, provider):
    return checked([binary, 'ui', '--print-keybindings'], cwd=home, env=fixture_env(home, provider))


def keybinding_table(rows):
    """`ui --print-keybindings` bytes for `rows`: Key 14 and Action 38 columns, `…` truncation."""
    def cell(text, width):
        return (text if len(text) <= width else text[:width-1]+'\u2026').ljust(width)
    lines = [cell('Key', 14)+'  '+cell('Action', 38), '-'*14+'  '+'-'*38]
    lines += [cell(row['Key'], 14)+'  '+cell(row['Action'], 38) for row in rows]
    return ('\n'.join(lines)+'\n').encode()


def v1_keybinding_sha256(recorded_rows, go_sha256):
    """The table V1 must print: the recorded Go table, rebuilt byte-exactly, without the ADR 0056 rows."""
    assert hashlib.sha256(keybinding_table(recorded_rows)).hexdigest() == go_sha256, \
        'recorded Go keybinding rows do not rebuild the recorded Go table'
    kept = [row for row in recorded_rows if row['Key'] not in V1_REMOVED_KEYS]
    assert len(kept) == len(recorded_rows)-len(V1_REMOVED_KEYS), 'ADR 0056 keybinding rows not in the Go table'
    return hashlib.sha256(keybinding_table(kept)).hexdigest()


def load_observation(path):
    """An observation from an explicit file (negative controls); same identity checks as obs.load."""
    try:
        document = json.loads(Path(path).read_bytes())
    except (OSError, ValueError) as error:
        raise obs.MissingObservation(f'{path}: unreadable Go observation: {error}') from error
    need = (isinstance(document, dict) and document.get('schema') == obs.SCHEMA and document.get('contract') == OBS_NAME
            and document.get('goos') == obs.host_goos() and 'observations' in document and 'material' in document
            and document.get('oracle_commit') == ORACLE)
    if not need:
        raise obs.MissingObservation(f'{path}: not a schema-{obs.SCHEMA} observation of {OBS_NAME} on {obs.host_goos()}')
    return document


def execute(args, receipt):
    """Go-free replay: the Rust browser runs live, the Go side is the committed observation."""
    global SNAPSHOT_BIN
    rust = args.rust_cli.resolve()
    commit = checked(['git', 'rev-parse', 'HEAD']).decode().strip()
    clean = clean_source()
    receipt.update(candidate_commit=commit, candidate_worktree_clean=clean)
    assert clean or args.allow_dirty_for_development, 'native acceptance requires clean source'
    before = source_inventory()
    receipt.update(candidate_sources=before, rust_executable_sha256=digest(rust))
    assert sys.version_info[:2] == (3, 13), 'pinned Python 3.13 required'
    receipt['rustc'] = checked(['rustc', '--version']).decode().strip()
    receipt['rustflags'] = os.environ.get('RUSTFLAGS', '')
    receipt['cargo_profile_dev_opt_level'] = os.environ.get('CARGO_PROFILE_DEV_OPT_LEVEL', '0')
    assert receipt['rustc'].startswith('rustc 1.100.1 '), 'pinned Rust required'
    with tempfile.TemporaryDirectory(prefix='symvault-tui-native-') as raw:
        base = Path(raw)
        build_source_bound_rust(rust, base, receipt)
        assert source_inventory() == before, 'source changed during Rust build'
        if args.source_only:
            receipt['candidate_sources_at_end'] = source_inventory()
            receipt['candidate_worktree_clean_at_end'] = clean_source()
            assert receipt['candidate_sources_at_end'] == before
            assert receipt['candidate_worktree_clean_at_end'] == clean
            assert checked(['git', 'rev-parse', 'HEAD']).decode().strip() == commit
            assert digest(rust) == receipt['rust_executable_sha256']
            receipt['source_only_verified'] = True
            return
        document = obs.load(OBS_NAME, oracle_commit=ORACLE) if args.observation is None else load_observation(args.observation)
        recorded, material = document['observations'], document['material']
        assert [row['case'] for row in recorded['rows']] == CASES, 'recorded Go observation has the wrong case set'
        assert args.snapshot_bin and Path(args.snapshot_bin).is_file(), 'the Rust tui-snapshot example is required'
        SNAPSHOT_BIN = Path(args.snapshot_bin).resolve()
        receipt.update(go_observation={'goos': document['goos'], 'goarch': document['goarch'],
                                       'go_version': document['go_version'], 'oracle_commit': document['oracle_commit'],
                                       'sha256': hashlib.sha256(obs.canonical(document).encode()).hexdigest()},
                       snapshot_tool_sha256=digest(SNAPSHOT_BIN), fixture_driver_source_sha256=digest(DRIVER),
                       terminal_driver='controlling-Unix-PTY (Python pty/termios)')
        helper = build_driver(base)
        try:
            with private_provider(base, args.xvfb, args.xclip) as provider:
                seeds = {}
                receipt['seed_configs'] = recorded['seed_configs']
                receipt['keybindings'] = recorded['keybindings']
                for ttl in [2, 0]:
                    seeds[ttl] = base/('seed-'+str(ttl))
                    obs.unpack_tree(material['seeds'][str(ttl)], seeds[ttl], tree_root=SEED_TREE_ROOT)
                receipt['go'] = [dict(row, replayed=True) for row in recorded['rows']]
                run_cases(['rust'], helper, {'rust': rust}, seeds, base, provider, receipt)
                for case in CASES[:-1]:
                    go_row = next(r for r in receipt['go'] if r['case'] == case)
                    rust_row = next(r for r in receipt['rust'] if r['case'] == case)
                    if case.startswith(('editor-', 'add-')):
                        receipt['declared_differences'].append({'case': case, 'field': 'foreground_terminal_restored',
                                                              'go': False, 'rust': True, 'decision': 'ADR-0029'})
                    if case == CASES[0]:
                        receipt['declared_differences'].extend(dict(d, case=case) for d in V1_BROWSER_DIFFERENCES)
                    if case in {'editor-valid-and-expiry', 'add-valid'}:
                        receipt['declared_differences'].append(dict(V1_EDITOR_DIFFERENCE, case=case))
                    if case == 'zero-ttl-quit-cleanup':
                        receipt['declared_differences'].append({'case': case, 'field': 'clipboard_survived_quit',
                                                              'go': True, 'rust': False, 'decision': 'ADR-0029'})
                    if case in {'locked-wrong-passphrase', 'uninitialized'}:
                        assert go_row['exit_code'] == EXIT_CLASSES[case]['go'] and rust_row['exit_code'] == EXIT_CLASSES[case]['rust']
                        # Exit codes are at parity (#1241); no declared difference remains.
                        assert go_row['exit_code'] == rust_row['exit_code'], 'undeclared exit-code difference'
                output = print_keybindings(rust, base/'keybindings-rust', provider)
                receipt['rust'].append({'case': CASES[-1], 'exit_code': 0, 'passed': True,
                                        'stdout_sha256': hashlib.sha256(output).hexdigest()})
                go_keys = next(r for r in receipt['go'] if r['case'] == CASES[-1])['stdout_sha256']
                assert v1_keybinding_sha256(receipt['keybindings'], go_keys) == receipt['rust'][-1]['stdout_sha256'], \
                    'actual public keybinding table bytes differ from the Go table without the ADR 0056 rows'
                receipt['declared_differences'].append(dict(V1_KEYBINDING_DIFFERENCE, case=CASES[-1]))
            assert checked(['git', 'rev-parse', 'HEAD']).decode().strip() == commit
            receipt['candidate_sources_at_end'] = source_inventory()
            assert receipt['candidate_sources_at_end'] == before and digest(rust) == receipt['rust_executable_sha256']
            receipt['candidate_worktree_clean_at_end'] = clean_source()
            assert receipt['candidate_worktree_clean_at_end'] == clean
            assert all(len(receipt[label]) == len(CASES) for label in ['go', 'rust'])
            receipt['passed'] = clean
            if clean:
                validate_receipt(receipt, commit, platform.system(), platform.machine(), before, digest(rust), args.receipt.parent)
        except Exception as error:
            receipt['failure'] = scrub(type(error).__name__+': '+str(error))
            raise
    print(('PASS' if clean else 'DEVELOPMENT ONLY')+': fifteen Rust browser cases against the recorded Go observation on '+platform.system())


def main():
    global COMMAND_OUTPUT, CAPTURE_OUTPUT
    parser = argparse.ArgumentParser()
    parser.add_argument('--rust-cli', type=Path, required=True)
    parser.add_argument('--receipt', type=Path)
    parser.add_argument('--snapshot-bin', type=Path, help='the Rust tui-snapshot example (symvault-store)')
    parser.add_argument('--observation', type=Path, help='negative controls: replay this observation file instead')
    parser.add_argument('--xvfb', default=shutil.which('Xvfb'))
    parser.add_argument('--xclip', default=shutil.which('xclip'))
    parser.add_argument('--allow-dirty-for-development', action='store_true')
    parser.add_argument('--source-only', action='store_true', help='build/binary proof only; never uses clipboard')
    parser.add_argument('--validate-receipt', action='store_true')
    parser.add_argument('--candidate')
    parser.add_argument('--expected-receipt-sha256')
    args = parser.parse_args()
    assert args.receipt is not None, '--receipt is required'
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    if args.validate_receipt:
        COMMAND_OUTPUT = Path(tempfile.mkdtemp(prefix=args.receipt.stem+'-replay-commands-', dir=args.receipt.parent))
    else:
        assert not args.receipt.exists(), 'existing execution receipt must be preserved'
        COMMAND_OUTPUT = args.receipt.parent/(args.receipt.stem+'-commands')
        COMMAND_OUTPUT.mkdir(exist_ok=False)
    CAPTURE_OUTPUT = args.receipt.parent/(args.receipt.stem+'-captures')
    if args.validate_receipt:
        raw = args.receipt.read_bytes()
        expected = args.expected_receipt_sha256
        assert isinstance(expected, str) and re.fullmatch(r'[0-9a-f]{64}', expected), 'trusted receipt digest required'
        assert hashlib.sha256(raw).hexdigest() == expected, 'receipt integrity mismatch'
        assert clean_source(), 'native replay requires clean source'
        assert checked(['git', 'rev-parse', 'HEAD']).decode().strip() == args.candidate
        validate_receipt(json.loads(raw), args.candidate, platform.system(), platform.machine(),
                         source_inventory(), digest(args.rust_cli), args.receipt.parent)
        print('PASS: source-bound native receipt replay')
        return
    receipt = {'schema_version': 2, 'native_os': platform.system(), 'architecture': platform.machine(),
               'oracle_commit': ORACLE, 'go': [], 'rust': [], 'passed': False, 'declared_differences': []}
    try:
        execute(args, receipt)
    except Exception as error:
        receipt.update(passed=False, failure=scrub(type(error).__name__+': '+str(error)))
        raise
    finally:
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(json.dumps(receipt, indent=2)+'\n')


if __name__ == '__main__':
    main()
