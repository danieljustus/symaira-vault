//! Vault-browser composition. Store, credential and native side effects retain
//! their existing owners; terminal and clipboard cleanup are scoped here.
use crossterm::{
    cursor::{Hide, Show},
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Layout},
    style::{Color, Style},
    widgets::{Block, List, ListItem, ListState, Paragraph},
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::{self, IsTerminal, Write},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use symvault_core::gate::GateOperation;
use symvault_core::platform::Clipboard;
use symvault_crypto::Identity;
use symvault_store::{Entry, EntryMetadata, MetadataView, Store};

use crate::value_gate::{ApprovalRequest, ValueApproval};
use zeroize::{Zeroize, Zeroizing};

const KEYBINDINGS: &[(&str, &str)] = &[
    ("↑/↓ or k/j", "Move selection"),
    ("Enter", "Copy selected field to clipboard"),
    ("r", "Toggle reveal/redact sensitive fields"),
    ("e", "Edit selected entry in $EDITOR"),
    ("d", "Delete selected entry (confirm)"),
    ("g", "Generate new password for entry"),
    ("s", "Cycle sort mode (name/updated, asc/desc)"),
    ("t", "Filter by tag"),
    ("/", "Filter by name"),
    ("Esc", "Clear filter / cancel input"),
    ("?", "Toggle full keybinding help"),
    ("q or Ctrl+C", "Quit the TUI"),
];

pub fn print_keybindings(output: &mut impl Write) -> io::Result<()> {
    let terminal_width = if io::stderr().is_terminal() {
        terminal_size::terminal_size_of(io::stderr()).map_or(80, |(w, _)| usize::from(w.0))
    } else {
        80
    };
    let cap = (terminal_width.saturating_sub(3) / 2).max(8);
    let widths = [
        KEYBINDINGS
            .iter()
            .map(|(key, _)| key.len())
            .max()
            .unwrap_or(3)
            .min(cap),
        KEYBINDINGS
            .iter()
            .map(|(_, action)| action.len())
            .max()
            .unwrap_or(6)
            .min(cap),
    ];
    let mut row = |cells: [&str; 2]| -> io::Result<()> {
        for (index, cell) in cells.iter().enumerate() {
            let cell = if cell.len() > widths[index] {
                format!("{}…", &cell[..widths[index] - 1])
            } else {
                (*cell).to_owned()
            };
            write!(output, "{cell:width$}", width = widths[index])?;
            if index == 0 {
                write!(output, "  ")?;
            }
        }
        writeln!(output)
    };
    row(["Key", "Action"])?;
    row([&"-".repeat(widths[0]), &"-".repeat(widths[1])])?;
    for (key, action) in KEYBINDINGS {
        row([key, action])?;
    }
    Ok(())
}

struct TerminalMode(bool);
impl TerminalMode {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut mode = Self(true);
        if let Err(error) = execute!(io::stdout(), EnterAlternateScreen, Hide) {
            mode.leave();
            return Err(error);
        }
        Ok(mode)
    }
    fn leave(&mut self) {
        if self.0 {
            let _ = disable_raw_mode();
            let _ = execute!(io::stdout(), LeaveAlternateScreen, Show);
            self.0 = false;
        }
    }
}
impl Drop for TerminalMode {
    fn drop(&mut self) {
        self.leave();
    }
}

/// Go `TUIModel.autoClearSeconds`: the configured duration unless it is negative
/// (or there is no clipboard section), then the 30 second default. 0 keeps the
/// copy until quit.
pub(crate) fn auto_clear_seconds(configured: Option<i64>) -> u64 {
    configured
        .and_then(|seconds| u64::try_from(seconds).ok())
        .unwrap_or(30)
}

pub fn run(
    root: &Path,
    store: &Store,
    identity: &Identity,
    approval: &dyn ValueApproval,
) -> Result<(), String> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("ui requires an interactive terminal".into());
    }
    let config =
        symvault_core::config::Config::load(root.join("config.yaml")).map_err(|e| e.to_string())?;
    let ttl = auto_clear_seconds(config.clipboard.as_ref().map(|c| c.auto_clear_duration));
    let clipboard = symvault_platform::native_text_clipboard();
    let mut model = Model::new(
        store,
        identity,
        approval,
        clipboard,
        Duration::from_secs(ttl),
    )?;
    let stopping = Arc::new(AtomicBool::new(false));
    let interrupted = Arc::new(AtomicBool::new(false));
    install_signals(&stopping, &interrupted, model.clipboard.handle())?;
    let mut mode = TerminalMode::enter().map_err(|e| format!("enter UI terminal: {e}"))?;
    let mut terminal =
        Terminal::new(CrosstermBackend::new(io::stdout())).map_err(|e| e.to_string())?;
    let result = (|| {
        loop {
            model.tick();
            terminal
                .draw(|frame| model.draw(frame))
                .map_err(|e| e.to_string())?;
            if stopping.load(Ordering::Acquire) {
                break;
            }
            if !event::poll(Duration::from_millis(50)).map_err(|e| e.to_string())? {
                continue;
            }
            let Event::Key(key) = event::read().map_err(|e| e.to_string())? else {
                continue;
            };
            if key.kind == KeyEventKind::Release {
                continue;
            }
            match model.key(key) {
                Action::Quit => break,
                Action::None => {}
                Action::Edit { path, new_entry } => {
                    // The editor owns its foreground terminal until it returns.
                    terminal.clear().map_err(|e| e.to_string())?;
                    mode.leave();
                    let edited = if new_entry {
                        crate::edit_commands::add_from_editor(root, identity, &path)
                    } else {
                        crate::edit_commands::edit(
                            root,
                            identity,
                            approval,
                            &crate::edit_commands::EditOptions {
                                path: path.clone(),
                                editor: String::new(),
                            },
                        )
                    };
                    mode = TerminalMode::enter().map_err(|e| e.to_string())?;
                    terminal.clear().map_err(|e| e.to_string())?;
                    match edited {
                        Ok(_) => {
                            model.cache.remove(&path);
                            model.refresh(Some(&path))?;
                            model.status =
                                format!("{} {path}", if new_entry { "Added" } else { "Updated" });
                        }
                        Err(error) => {
                            model.status = format!(
                                "{} failed: {}",
                                if new_entry { "Add" } else { "Edit" },
                                terminal_text(&error)
                            )
                        }
                    }
                }
            }
        }
        model.clear_clipboard();
        // Overwrite the alternate screen before returning to the caller.
        terminal
            .draw(|frame| frame.render_widget(Paragraph::new(""), frame.area()))
            .map_err(|e| e.to_string())?;
        terminal.clear().map_err(|e| e.to_string())?;
        Ok(())
    })();
    model.clear_clipboard();
    mode.leave();
    if result.is_ok() && interrupted.load(Ordering::Acquire) {
        return Err(INTERRUPTED_MESSAGE.into());
    }
    result
}

/// Go's bubbletea program quits cleanly on SIGTERM, fails an external SIGINT
/// with `program was interrupted` (exit 1), and leaves SIGHUP/SIGQUIT to the
/// Go runtime (death by SIGHUP, exit 2) without restoring the terminal.
/// `process_signals` registers exactly that set (CLI-007). A copy that waits on
/// its auto-clear timer additionally behaves like Go's `StartAutoClear`
/// subscription: SIGHUP clears the clipboard and `ui` keeps running; SIGINT and
/// SIGTERM clear from the signal thread right after the stop request (Go clears
/// at receipt, so a main thread blocked in `$EDITOR` cannot hold the secret);
/// SIGQUIT clears before exiting (declared Rust-safer difference, Go has no
/// SIGQUIT clear).
fn install_signals(
    stopping: &Arc<AtomicBool>,
    interrupted: &Arc<AtomicBool>,
    clipboard: symvault_platform::OwnedClipboardHandle,
) -> Result<(), String> {
    let (stop_flag, interrupt_flag) = (stopping.clone(), interrupted.clone());
    let armed = clipboard.clone();
    crate::process_signals::install_with_signal(
        Box::new(move |signal| {
            if signal == INTERRUPT_SIGNAL {
                interrupt_flag.store(true, Ordering::Release);
            }
            stop_flag.store(true, Ordering::Release);
        }),
        crate::process_signals::SecretGuard {
            clear_if_armed: Box::new(move || armed.clear_if_armed()),
            clear_before_exit: Box::new(move || clipboard.clear_before_exit()),
        },
    )
    .map_err(|error| format!("install UI signal handler: {error}"))
}

/// SIGINT; the same number on every Unix and what `process_signals` reports
/// for the Windows console interrupt.
const INTERRUPT_SIGNAL: i32 = 2;

/// Go's `ui` failure for an external SIGINT: bubbletea's `ErrInterrupted`
/// wrapped as `ui failed: %w` (observed against the real oracle).
pub(crate) const INTERRUPTED_MESSAGE: &str =
    "ui failed: program was killed: program was interrupted";

#[derive(Clone, Copy, Eq, PartialEq)]
enum Mode {
    Normal,
    Name,
    Tag,
    Add,
    Generate,
    Delete,
    Edit,
}
enum Action {
    None,
    Quit,
    Edit { path: String, new_entry: bool },
}
struct SecretEntry(Entry);
impl Drop for SecretEntry {
    #[allow(
        clippy::disallowed_methods,
        reason = "wipe the temporary TUI entry, never display it here"
    )]
    fn drop(&mut self) {
        for value in self.0.data.values_mut() {
            erase(value.expose_secret_mut());
        }
    }
}
fn erase(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(erase),
        Value::Object(o) => o.values_mut().for_each(erase),
        _ => {}
    }
}

struct Model<'a> {
    store: &'a Store,
    identity: &'a Identity,
    entries: Vec<String>,
    filtered: Vec<String>,
    selected: usize,
    /// The value-free field list of the selected entry (design §7.3): the pane
    /// never holds a value until the person approves one.
    detail: Option<MetadataView>,
    /// The decrypted snapshot of a reveal that was approved with `tui_display`;
    /// dropped (and wiped) when the reveal is toggled off or the selection moves.
    values: Option<SecretEntry>,
    approval: &'a dyn ValueApproval,
    cache: BTreeMap<String, (EntryMetadata, String)>,
    mode: Mode,
    input: String,
    name_query: String,
    tag_query: String,
    sort: usize,
    revealed: bool,
    help: bool,
    symbols: bool,
    status: String,
    clipboard: symvault_platform::OwnedTextClipboard,
    clipboard_ttl: Duration,
}
impl<'a> Model<'a> {
    fn new(
        store: &'a Store,
        identity: &'a Identity,
        approval: &'a dyn ValueApproval,
        clipboard: Arc<dyn Clipboard>,
        clipboard_ttl: Duration,
    ) -> Result<Self, String> {
        let mut model = Self {
            store,
            identity,
            entries: vec![],
            filtered: vec![],
            selected: 0,
            detail: None,
            values: None,
            approval,
            cache: BTreeMap::new(),
            mode: Mode::Normal,
            input: String::new(),
            name_query: String::new(),
            tag_query: String::new(),
            sort: 0,
            revealed: false,
            help: false,
            symbols: true,
            status: String::new(),
            clipboard: symvault_platform::OwnedTextClipboard::new(clipboard)
                .map_err(|e| e.to_string())?,
            clipboard_ttl,
        };
        model.refresh(None)?;
        Ok(model)
    }
    fn path(&self) -> Option<&str> {
        self.filtered.get(self.selected).map(String::as_str)
    }
    fn refresh(&mut self, selected: Option<&str>) -> Result<(), String> {
        self.entries = self
            .store
            .read_session(self.identity)
            .list()
            .map_err(|e| e.to_string())?;
        self.entries.sort();
        self.apply_filter()?;
        if let Some(path) = selected {
            self.selected = self
                .filtered
                .iter()
                .position(|p| p == path)
                .unwrap_or(self.selected);
        }
        self.load();
        Ok(())
    }
    #[allow(
        clippy::disallowed_methods,
        reason = "legacy sort/filter uses entry metadata internally, without field output"
    )]
    fn ensure_metadata(&mut self) -> Result<(), String> {
        let mut used = self
            .cache
            .iter()
            .map(|(p, (m, t))| p.len() + t.len() + serde_json::to_vec(m).map_or(0, |v| v.len()))
            .sum::<usize>();
        let reader = self.store.read_session(self.identity);
        for path in &self.entries {
            if self.cache.contains_key(path) {
                continue;
            }
            let entry = match reader.get(path) {
                Ok(e) => SecretEntry(e),
                Err(e) if e.is_resource_failure() => return Err(e.to_string()),
                Err(_) => continue,
            };
            let meta = entry.0.metadata.clone();
            let kind = if entry.0.secret_metadata.secret_type.is_empty() {
                "custom".to_owned()
            } else {
                entry.0.secret_metadata.secret_type.clone()
            };
            used = used.saturating_add(
                path.len()
                    + kind.len()
                    + serde_json::to_vec(&meta).map_err(|e| e.to_string())?.len(),
            );
            if used > 16 * 1024 * 1024 {
                return Err("vault resource limit exceeded".into());
            }
            self.cache.insert(path.clone(), (meta, kind));
        }
        Ok(())
    }
    fn apply_filter(&mut self) -> Result<(), String> {
        if !self.tag_query.is_empty() || self.sort >= 2 {
            self.ensure_metadata()?;
        }
        self.filtered = self
            .entries
            .iter()
            .filter(|p| {
                fuzzy_match(&self.name_query, p)
                    && (self.tag_query.is_empty()
                        || self.cache.get(*p).is_some_and(|(m, _)| {
                            m.tags.iter().any(|t| {
                                t.to_lowercase().starts_with(&self.tag_query.to_lowercase())
                            })
                        }))
            })
            .cloned()
            .collect();
        let cache = &self.cache;
        let sort = self.sort;
        self.filtered.sort_by(|a, b| match sort {
            0 => a.cmp(b),
            1 => b.cmp(a),
            2 | 3 => {
                let order = cache
                    .get(a)
                    .and_then(|(m, _)| parsed_time(&m.updated))
                    .cmp(&cache.get(b).and_then(|(m, _)| parsed_time(&m.updated)));
                if sort == 2 { order } else { order.reverse() }
            }
            _ => {
                let order = type_rank(cache.get(a).map(|(_, t)| t.as_str()))
                    .cmp(&type_rank(cache.get(b).map(|(_, t)| t.as_str())));
                let order = if sort == 5 { order.reverse() } else { order };
                order.then_with(|| a.cmp(b))
            }
        });
        self.selected = self.selected.min(self.filtered.len().saturating_sub(1));
        self.load();
        Ok(())
    }
    fn load(&mut self) {
        self.detail = None;
        // Moving the selection drops (and wipes) any approved reveal: a reveal
        // is per entry and per approval, never a cached capability (§5.1).
        self.values = None;
        self.revealed = false;
        if let Some(path) = self.path() {
            match self.store.read_session(self.identity).metadata(path) {
                Ok(view) => self.detail = Some(view),
                Err(error) => {
                    self.status = format!(
                        "Could not read entry: {}",
                        terminal_text(&error.to_string())
                    )
                }
            }
        }
    }

    /// `r`: reveal the selected entry's fields, or mask them again.
    ///
    /// One `tui_display` approval per **entry** reveal, covering all of that
    /// entry's fields at once: §5.6's manifest class for a reveal is the entry
    /// `(path, token)`, so the design §7.3 wording "per field" is recorded as a
    /// deviation (ADR 0042 row 6, review S6-M1) rather than implemented as one
    /// prompt per field. The decrypted
    /// snapshot is wiped when the reveal ends, the selection moves or the model
    /// is dropped. The pane holds nothing to show before the grant.
    #[allow(
        clippy::disallowed_methods,
        reason = "release the selected entry only after a tui_display grant"
    )]
    fn toggle_reveal(&mut self) {
        if self.revealed {
            self.revealed = false;
            self.values = None;
            return;
        }
        let Some(path) = self.path().map(str::to_owned) else {
            return;
        };
        let request = ApprovalRequest::single(GateOperation::TuiDisplay, &path)
            .path(&path)
            .reason("details pane");
        let vault = self.store.root();
        let call = match self.approval.authorize(&request) {
            Ok(call) => call,
            Err(error) => {
                self.status = terminal_text(&crate::value_gate::refusal_message(error, vault));
                return;
            }
        };
        match self.store.read_session(self.identity).get(&path) {
            Ok(entry) => {
                // The entry is decrypted and still only in memory: the
                // fail-closed `released` row goes in before the pane shows a
                // value (design §6.5, review S5-I1).
                if let Err(error) = self.approval.released(&call) {
                    self.status = terminal_text(&crate::value_gate::refusal_message(error, vault));
                    return;
                }
                self.values = Some(SecretEntry(entry));
                self.revealed = true;
            }
            Err(error) => {
                self.status = format!(
                    "Could not read entry: {}",
                    terminal_text(&error.to_string())
                )
            }
        }
    }
    fn set_filter(&mut self) {
        if self.mode == Mode::Name {
            self.name_query = self.input.clone();
        } else if self.mode == Mode::Tag {
            self.tag_query = self.input.trim().to_owned();
        }
        if let Err(error) = self.apply_filter() {
            self.status = terminal_text(&error);
        }
    }
    fn key(&mut self, key: KeyEvent) -> Action {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Action::Quit;
        }
        if matches!(self.mode, Mode::Delete | Mode::Edit) {
            match key.code {
                KeyCode::Char('y' | 'Y') => {
                    let Some(path) = self.path().map(str::to_owned) else {
                        self.mode = Mode::Normal;
                        return Action::None;
                    };
                    let edit = self.mode == Mode::Edit;
                    self.mode = Mode::Normal;
                    if edit {
                        return Action::Edit {
                            path,
                            new_entry: false,
                        };
                    }
                    // The store is a shared read handle; deletes go through it.
                    match self.store.delete_entry_with_identity(&path, self.identity) {
                        Ok(()) => {
                            crate::write_commands::auto_commit(
                                self.store,
                                self.identity,
                                &path,
                                "Delete",
                            );
                            self.cache.remove(&path);
                            if let Err(error) = self.refresh(None) {
                                self.status = terminal_text(&error);
                            } else {
                                self.status = format!("Deleted {path}");
                            }
                        }
                        Err(error) => {
                            self.status =
                                format!("Delete failed: {}", terminal_text(&error.to_string()))
                        }
                    }
                }
                KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                    self.mode = Mode::Normal;
                    self.status = "Canceled".into();
                }
                _ => {}
            }
            return Action::None;
        }
        if self.mode != Mode::Normal {
            match key.code {
                KeyCode::Esc => {
                    if self.mode == Mode::Tag {
                        self.tag_query.clear();
                        self.input.clear();
                        self.set_filter();
                    }
                    self.mode = Mode::Normal;
                    self.load();
                }
                KeyCode::Enter => {
                    match self.mode {
                        Mode::Add => {
                            let path = self.input.trim().to_owned();
                            if path.is_empty() {
                                self.status = "Path cannot be empty".into();
                                return Action::None;
                            }
                            self.mode = Mode::Normal;
                            return Action::Edit {
                                path,
                                new_entry: true,
                            };
                        }
                        Mode::Generate => {
                            let length = if self.input.trim().is_empty() {
                                20
                            } else {
                                match self.input.trim().parse::<isize>() {
                                    Ok(n) if (1..=512).contains(&n) => n,
                                    _ => {
                                        self.status = "Invalid length (1-512)".into();
                                        return Action::None;
                                    }
                                }
                            };
                            match symvault_core::password::generate_password(length, self.symbols) {
                                Ok(password) => self.copy(
                                    password.as_str().as_bytes(),
                                    "Generated password copied to clipboard".into(),
                                ),
                                Err(_) => self.status = "Password generation failed".into(),
                            };
                        }
                        _ => self.set_filter(),
                    }
                    self.mode = Mode::Normal;
                    self.load();
                }
                KeyCode::Char('s') if self.mode == Mode::Generate => self.symbols = !self.symbols,
                KeyCode::Char(c)
                    if !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                {
                    let limit = if self.mode == Mode::Generate { 4 } else { 256 };
                    if self.input.chars().count() < limit {
                        self.input.push(c);
                        if matches!(self.mode, Mode::Name | Mode::Tag) {
                            self.set_filter();
                        }
                    }
                }
                KeyCode::Backspace => {
                    self.input.pop();
                    if matches!(self.mode, Mode::Name | Mode::Tag) {
                        self.set_filter();
                    }
                }
                _ => {}
            }
            return Action::None;
        }
        match key.code {
            KeyCode::Char('q') => return Action::Quit,
            KeyCode::Char('?') => self.help = !self.help,
            KeyCode::Char('r') => self.toggle_reveal(),
            KeyCode::Char('/') => {
                self.mode = Mode::Name;
                self.input = self.name_query.clone();
            }
            KeyCode::Char('t') => {
                self.mode = Mode::Tag;
                self.input = self.tag_query.clone();
                if let Err(e) = self.ensure_metadata() {
                    self.status = terminal_text(&e);
                }
            }
            KeyCode::Char('a') => {
                self.mode = Mode::Add;
                self.input.clear();
            }
            KeyCode::Char('g') => {
                self.mode = Mode::Generate;
                self.input.clear();
            }
            KeyCode::Char('d') if self.path().is_some() => self.mode = Mode::Delete,
            KeyCode::Char('e') if self.path().is_some() => self.mode = Mode::Edit,
            KeyCode::Char('s') => {
                self.sort = (self.sort + 1) % 6;
                if let Err(e) = self.apply_filter() {
                    self.status = terminal_text(&e);
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected = self.selected.saturating_sub(1);
                self.load();
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.selected = (self.selected + 1).min(self.filtered.len().saturating_sub(1));
                self.load();
            }
            KeyCode::Home => {
                self.selected = 0;
                self.load();
            }
            KeyCode::End => {
                self.selected = self.filtered.len().saturating_sub(1);
                self.load();
            }
            KeyCode::Enter => self.copy_selected(),
            _ => {}
        }
        Action::None
    }
    #[allow(
        clippy::disallowed_methods,
        reason = "copy only after a separate tui_copy grant"
    )]
    fn copy_selected(&mut self) {
        let Some(path) = self.path().map(str::to_owned) else {
            return;
        };
        // One `tui_copy` approval per copy, bound to the entry (§5.6); one
        // field leaves the pane per copy. A reveal that is already on screen
        // does not stand in for it (design §7.3).
        let request = ApprovalRequest::single(GateOperation::TuiCopy, &path)
            .path(&path)
            .reason("copy from details pane");
        let vault = self.store.root();
        let call = match self.approval.authorize(&request) {
            Ok(call) => call,
            Err(error) => {
                self.status = terminal_text(&crate::value_gate::refusal_message(error, vault));
                return;
            }
        };
        let entry = match self.store.read_session(self.identity).get(&path) {
            Ok(e) => SecretEntry(e),
            Err(_) => {
                self.status = "Could not read entry for copying".into();
                return;
            }
        };
        let Some((name, value)) = copy_field(&entry.0.data) else {
            self.status = "no fields found in entry".into();
            return;
        };
        // Fail closed before the value reaches the clipboard (design §6.5).
        if let Err(error) = self.approval.released(&call) {
            self.status = terminal_text(&crate::value_gate::refusal_message(error, vault));
            return;
        }
        let text = Zeroizing::new(crate::run_commands::format_go_value(value));
        self.copy(text.as_bytes(), format!("Copied {name} for {path}"));
    }
    fn copy(&mut self, text: &[u8], message: String) {
        match self.clipboard.copy(text, self.clipboard_ttl) {
            Ok(()) => self.status = message,
            // Go shows the error itself (`m.err`), never the `Copy failed` label.
            Err(error) => self.status = format!("copy to clipboard: {}", error.message),
        }
    }
    fn tick(&mut self) {
        if let Some(result) = self.clipboard.take_clear_result() {
            self.status = match result {
                Ok(()) => "Clipboard cleared".into(),
                // Go shows the bare clipboard error, not `Clipboard clear failed`.
                Err(error) => error.message,
            };
        }
    }
    fn clear_clipboard(&mut self) {
        if let Err(error) = self.clipboard.clear() {
            self.status = error.message;
        }
    }
    #[allow(
        clippy::disallowed_methods,
        reason = "show values solely from the approved, temporary reveal snapshot"
    )]
    fn draw(&self, frame: &mut Frame) {
        let vertical = Layout::vertical([
            Constraint::Min(4),
            Constraint::Length(if self.help { 15 } else { 3 }),
        ])
        .split(frame.area());
        let panes = Layout::horizontal([Constraint::Percentage(35), Constraint::Percentage(65)])
            .split(vertical[0]);
        let sort = ["name↑", "name↓", "updated↑", "updated↓", "type↑", "type↓"][self.sort];
        let query = match self.mode {
            Mode::Name => format!("/ {}", terminal_text(&self.input)),
            Mode::Tag => format!("t: {}", terminal_text(&self.input)),
            Mode::Add => format!("a: {}", terminal_text(&self.input)),
            Mode::Generate => format!(
                "length: {} s: symbols [{}]",
                terminal_text(&self.input),
                if self.symbols { "on" } else { "off" }
            ),
            _ => format!(
                "Filter: {} Tag: {}",
                terminal_text(&self.name_query),
                terminal_text(&self.tag_query)
            ),
        };
        let list = List::new(
            self.filtered
                .iter()
                .map(|p| ListItem::new(terminal_text(p))),
        )
        .block(Block::bordered().title(format!(
            "Entries [{}/{}] [sort: {sort}] {query}",
            if self.filtered.is_empty() {
                0
            } else {
                self.selected + 1
            },
            self.filtered.len()
        )))
        .highlight_style(Style::default().bg(Color::Blue))
        .highlight_symbol("> ");
        let mut state = ListState::default().with_selected(if self.filtered.is_empty() {
            None
        } else {
            Some(self.selected)
        });
        frame.render_stateful_widget(list, panes[0], &mut state);
        let mut details = Zeroizing::new(String::new());
        if let Some(view) = &self.detail {
            details.push_str(&format!("Updated: {}\n\n", terminal_text(view.updated())));
            let rows = usize::from(panes[1].height.saturating_sub(6).max(1));
            let revealed = self.values.as_ref().filter(|_| self.revealed);
            for (index, field) in view.fields().iter().enumerate() {
                if index >= rows {
                    details.push_str("...\n");
                    break;
                }
                let name = field.name();
                // Deny by default: every field is masked, whether its name
                // looks sensitive or not (design §7.3, D10 — `username` and
                // `url` are values too).
                let text = match revealed.and_then(|entry| {
                    entry.0.data.get(name).map(|value| {
                        Zeroizing::new(terminal_text(&crate::run_commands::format_go_value(
                            value.expose_secret(),
                        )))
                    })
                }) {
                    Some(text) => text,
                    None => Zeroizing::new("••••".into()),
                };
                details.push_str(&format!("{}: {}\n", terminal_text(name), *text));
            }
        } else {
            details.push_str(if self.filtered.is_empty() {
                "No entries"
            } else {
                "Could not read entry"
            });
        }
        frame.render_widget(
            Paragraph::new(details.as_str()).block(
                Block::bordered().title(self.path().map_or("Details".into(), terminal_text)),
            ),
            panes[1],
        );
        let footer = if self.help {
            format!(
                "Help\n{}\na: Add entry\nHome/End: First/last entry",
                KEYBINDINGS
                    .iter()
                    .map(|(k, a)| format!("{k}: {a}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        } else if matches!(self.mode, Mode::Edit | Mode::Delete) {
            format!(
                "{} {}? y/N",
                if self.mode == Mode::Delete {
                    "Delete"
                } else {
                    "Edit"
                },
                terminal_text(self.path().unwrap_or(""))
            )
        } else {
            format!(
                "↑/↓ select · Enter copy · r reveal · a add · e edit · d delete · g gen · s sort · t tag · / filter · ? help · q quit\n{}",
                terminal_text(&self.status)
            )
        };
        frame.render_widget(Paragraph::new(footer), vertical[1]);
    }
}
impl Drop for Model<'_> {
    fn drop(&mut self) {
        self.clear_clipboard();
    }
}
// Release site: the TUI copy action puts one value on the pasteboard.
#[allow(
    clippy::disallowed_methods,
    reason = "select an approved clipboard value; this helper performs no store read"
)]
fn copy_field(data: &symvault_store::EntryData) -> Option<(&str, &Value)> {
    for name in [
        "password",
        "secret",
        "token",
        "seed_phrase",
        "api_key",
        "private_key",
    ] {
        if let Some((key, value)) = data.iter().find(|(key, _)| key.as_str() == name) {
            return Some((key.as_str(), value.expose_secret()));
        }
    }
    data.iter()
        .next()
        .map(|(key, value)| (key.as_str(), value.expose_secret()))
}
fn fuzzy_match(query: &str, value: &str) -> bool {
    let query = query.trim().to_lowercase();
    let value = value.to_lowercase();
    let mut chars = query.chars();
    let mut wanted = chars.next();
    for c in value.chars() {
        if wanted == Some(c) {
            wanted = chars.next();
        }
    }
    wanted.is_none()
}
fn type_rank(kind: Option<&str>) -> usize {
    match kind.unwrap_or("custom") {
        "api_key" => 0,
        "bearer_token" => 1,
        "ssh_key" => 2,
        "password" => 3,
        "database_url" => 4,
        "certificate" => 5,
        "totp_seed" => 6,
        "basic_auth" => 7,
        "custom" => 8,
        _ => 0,
    }
}
fn parsed_time(value: &str) -> Option<time::OffsetDateTime> {
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).ok()
}
fn terminal_text(text: &str) -> String {
    let mut chars = text.chars().peekable();
    let mut output = String::new();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            match chars.peek() {
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\u{7}' {
                            break;
                        }
                        if c == '\u{1b}' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&c) {
                            break;
                        }
                    }
                }
                _ => {}
            }
        } else if !c.is_control() {
            output.push(c);
        } else if matches!(c, '\n' | '\r' | '\t') {
            output.push(' ');
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::value_gate::VaultApproval;
    use ratatui::backend::TestBackend;
    use std::{fs, sync::Mutex};
    #[derive(Default)]
    struct TestClipboard {
        values: Mutex<Vec<Vec<u8>>>,
        changed: std::sync::Condvar,
    }
    impl Clipboard for TestClipboard {
        fn set(&self, text: &[u8]) -> Result<(), symvault_core::platform::PlatformError> {
            self.values.lock().unwrap().push(text.to_vec());
            Ok(())
        }
        fn clear(&self) -> Result<(), symvault_core::platform::PlatformError> {
            self.values.lock().unwrap().push(vec![]);
            self.changed.notify_all();
            Ok(())
        }
    }
    /// The gate-off fixture switch (design §8.1): a vault whose own config sets
    /// `security.value_approval: off`. No test can reach a real LA sheet, and
    /// no feature flag exists.
    fn gate_off(root: &Path) {
        fs::write(
            root.join("config.yaml"),
            "vault:\n  format_version: 2\nsecurity:\n  value_approval: off\n",
        )
        .unwrap();
    }

    fn open_store(root: &Path, id: &Identity) -> Store {
        Store::open(
            symvault_store::data_safety::test_support_pre_marked(root),
            id,
        )
        .unwrap()
    }

    fn fixture() -> (tempfile::TempDir, Identity) {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("entries")).unwrap();
        fs::write(
            root.path().join("config.yaml"),
            "vault:\n  format_version: 2\n",
        )
        .unwrap();
        fs::write(root.path().join("identity.age"), b"private fixture marker").unwrap();
        let identity = symvault_crypto::generate_identity();
        let store = Store::open(
            symvault_store::data_safety::test_support_pre_marked(root.path()),
            &identity,
        )
        .unwrap();
        for path in ["alpha/login", "beta/api"] {
            let mut entry = Entry {
                path: path.into(),
                ..Entry::default()
            };
            entry
                .data
                .insert("password".into(), Value::String(format!("canary-{path}")));
            entry
                .data
                .insert("username".into(), Value::String("public-user".into()));
            entry.metadata.tags = vec![if path.starts_with("alpha") {
                "work".into()
            } else {
                "home".into()
            }];
            store.write_entry(path, &entry, &identity).unwrap();
        }
        (root, identity)
    }
    fn key(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)
    }
    fn screen(model: &Model<'_>) -> String {
        let mut terminal = Terminal::new(TestBackend::new(120, 32)).unwrap();
        terminal.draw(|frame| model.draw(frame)).unwrap();
        terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(|cell| cell.symbol())
            .collect()
    }
    #[test]
    fn encrypted_browser_masks_sensitive_values_until_explicit_reveal() {
        let (root, id) = fixture();
        gate_off(root.path());
        let store = open_store(root.path(), &id);
        let approval = VaultApproval::new(root.path(), &store, &id);
        let mut m = Model::new(
            &store,
            &id,
            &approval,
            Arc::new(TestClipboard::default()),
            Duration::from_secs(30),
        )
        .unwrap();
        let view = screen(&m);
        // Deny by default: even `username`, which used to be shown, is a value
        // (design §7.3, D10). The pane says which fields exist and nothing more.
        assert!(!view.contains("public-user"), "{view}");
        assert!(view.contains("••••"));
        assert!(!view.contains("canary-"));
        m.key(key('r'));
        assert!(screen(&m).contains("canary-alpha/login"));
        m.key(key('r'));
        assert!(!screen(&m).contains("canary-"));
    }
    #[test]
    fn browser_filters_navigation_and_canceled_delete_preserve_encrypted_entries() {
        let (root, id) = fixture();
        gate_off(root.path());
        let store = open_store(root.path(), &id);
        let approval = VaultApproval::new(root.path(), &store, &id);
        let mut m = Model::new(
            &store,
            &id,
            &approval,
            Arc::new(TestClipboard::default()),
            Duration::from_secs(30),
        )
        .unwrap();
        m.key(key('j'));
        assert_eq!(m.path(), Some("beta/api"));
        m.key(key('d'));
        m.key(key('n'));
        assert_eq!(m.entries.len(), 2);
        m.key(key('/'));
        for c in "alp".chars() {
            m.key(key(c));
        }
        m.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(m.filtered, ["alpha/login"]);
        m.key(key('d'));
        m.key(key('y'));
        assert!(m.store.get("alpha/login", &id).is_err());
        assert!(m.store.get("beta/api", &id).is_ok());
    }
    #[test]
    fn successful_copy_owns_ttl_and_quit_cleanup_even_with_disabled_timer() {
        let (root, id) = fixture();
        gate_off(root.path());
        let store = open_store(root.path(), &id);
        let approval = VaultApproval::new(root.path(), &store, &id);
        let clipboard = Arc::new(TestClipboard::default());
        {
            let mut m =
                Model::new(&store, &id, &approval, clipboard.clone(), Duration::ZERO).unwrap();
            m.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
            assert_eq!(clipboard.values.lock().unwrap()[0], b"canary-alpha/login");
            assert!(m.clipboard.take_clear_result().is_none());
            assert!(!screen(&m).contains("canary-"));
        }
        assert_eq!(
            clipboard.values.lock().unwrap().last().unwrap(),
            &Vec::<u8>::new()
        );
        let mut m = Model::new(
            &store,
            &id,
            &approval,
            clipboard.clone(),
            Duration::from_millis(5),
        )
        .unwrap();
        m.copy_selected();
        let lock = clipboard.values.lock().unwrap();
        let (rows, _) = clipboard
            .changed
            // Setup bound, not the behavior under test: generous so load and coverage
            // instrumentation cannot win the race (#1564-#1567).
            .wait_timeout_while(lock, Duration::from_secs(30), |rows| {
                rows.last().is_none_or(|v| !v.is_empty())
            })
            .unwrap();
        assert!(
            rows.last().unwrap().is_empty(),
            "expiry must proceed without UI event pumping"
        );
        drop(rows);
        m.tick();
        assert_eq!(m.status, "Clipboard cleared");
    }
    /// A clipboard whose `set` and/or `clear` fail with Go's error text.
    struct FailingClipboard {
        set_error: Option<String>,
        clear_error: Option<String>,
    }
    impl Clipboard for FailingClipboard {
        fn set(&self, _text: &[u8]) -> Result<(), symvault_core::platform::PlatformError> {
            self.set_error.as_ref().map_or(Ok(()), |message| {
                Err(symvault_core::platform::PlatformError {
                    kind: symvault_core::platform::PlatformErrorKind::Failed,
                    message: message.clone(),
                })
            })
        }
        fn clear(&self) -> Result<(), symvault_core::platform::PlatformError> {
            self.clear_error.as_ref().map_or(Ok(()), |message| {
                Err(symvault_core::platform::PlatformError {
                    kind: symvault_core::platform::PlatformErrorKind::Failed,
                    message: message.clone(),
                })
            })
        }
    }
    /// PLATFORM-001-FIDELITY: the Go TUI shows `copy to clipboard: <cause>` for a
    /// failed copy and the bare cause for a failed clear (the error replaces the
    /// `Copy failed` / `Clipboard clear failed` labels), and clamps a negative
    /// auto-clear to 30 s. Recorded by `internal/ui/tui_clipboard_fixture_generator_test.go`.
    #[test]
    fn go_recorded_clipboard_failure_text_and_auto_clear_seconds() {
        let recorded: Value = serde_json::from_str(include_str!(
            "../../../testdata/port/platform/tui_clipboard.json"
        ))
        .unwrap();
        let failures = recorded["failures"].as_array().unwrap();
        assert_eq!(failures.len(), 18);
        let (root, id) = fixture();
        gate_off(root.path());
        let store = open_store(root.path(), &id);
        let approval = VaultApproval::new(root.path(), &store, &id);
        let mut kinds = [0, 0, 0];
        for case in failures {
            let name = case["name"].as_str().unwrap();
            let cause = case["cause"].as_str().unwrap().to_owned();
            let expected = case["status_line"].as_str().unwrap();
            match case["kind"].as_str().unwrap() {
                "copy" => {
                    let clipboard = Arc::new(FailingClipboard {
                        set_error: Some(cause),
                        clear_error: None,
                    });
                    let mut m =
                        Model::new(&store, &id, &approval, clipboard, Duration::from_secs(30))
                            .unwrap();
                    m.copy_selected();
                    assert_eq!(m.status, expected, "{name}");
                    kinds[0] += 1;
                }
                "clear" => {
                    let clipboard = Arc::new(FailingClipboard {
                        set_error: None,
                        clear_error: Some(cause),
                    });
                    let mut m =
                        Model::new(&store, &id, &approval, clipboard, Duration::from_millis(5))
                            .unwrap();
                    m.copy_selected();
                    let deadline = std::time::Instant::now() + Duration::from_secs(30);
                    while m.status != expected && std::time::Instant::now() < deadline {
                        m.tick();
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    assert_eq!(m.status, expected, "{name}");
                    kinds[1] += 1;
                }
                "quit_clear" => {
                    let clipboard = Arc::new(FailingClipboard {
                        set_error: None,
                        clear_error: Some(cause),
                    });
                    let mut m =
                        Model::new(&store, &id, &approval, clipboard, Duration::ZERO).unwrap();
                    m.copy_selected();
                    m.clear_clipboard();
                    assert_eq!(m.status, expected, "{name}");
                    kinds[2] += 1;
                }
                other => panic!("unknown kind {other}"),
            }
        }
        assert_eq!(kinds, [6, 6, 6]);
        let cases = recorded["auto_clear_seconds"].as_array().unwrap();
        assert_eq!(cases.len(), 8);
        for case in cases {
            let configured = match case["config"].as_str().unwrap() {
                "value" => Some(case["duration"].as_i64().unwrap_or(0)),
                _ => None,
            };
            assert_eq!(
                auto_clear_seconds(configured),
                case["seconds"].as_u64().unwrap(),
                "{}",
                case["name"]
            );
        }
    }
    #[test]
    fn terminal_escape_surfaces_remain_stripped_and_copy_prefers_the_password() {
        assert_eq!(
            terminal_text("a\x1b[2Jb\x1b]8;;https://bad\x07c\x1b]8;;\x1b\\\x00"),
            "abc"
        );
        let data = BTreeMap::from([
            ("z".into(), Value::Null),
            ("token".into(), Value::String("fixture".into())),
            ("password".into(), Value::String("preferred".into())),
        ]);
        assert_eq!(copy_field(&data.into()).unwrap().0, "password");
    }

    /// T-A7 (design §7.3, D10): every details-pane value is masked by default —
    /// `username` and `url` included — and only an approved reveal shows one.
    #[test]
    fn every_field_is_masked_until_an_approved_reveal() {
        let (root, id) = fixture();
        gate_off(root.path());
        let store = open_store(root.path(), &id);
        let approval = VaultApproval::new(root.path(), &store, &id);
        let mut m = Model::new(
            &store,
            &id,
            &approval,
            Arc::new(TestClipboard::default()),
            Duration::from_secs(30),
        )
        .unwrap();
        let view = screen(&m);
        assert!(!view.contains("public-user"), "{view}");
        assert!(!view.contains("canary-"), "{view}");
        assert!(view.contains("username"));
        assert!(view.contains("password"));
        // One approved reveal shows the fields; toggling again masks them.
        m.key(key('r'));
        assert!(screen(&m).contains("canary-alpha/login"));
        assert!(screen(&m).contains("public-user"));
        m.key(key('r'));
        assert!(!screen(&m).contains("canary-"));
    }

    /// A `required` gate with no usable approver refuses the reveal and keeps
    /// the pane masked; nothing is decrypted into the model.
    #[test]
    fn a_required_gate_refuses_the_reveal_without_a_sheet() {
        let (root, id) = fixture();
        fs::write(
            root.path().join("config.yaml"),
            "vault:\n  format_version: 2\nsecurity:\n  value_approval: required\n",
        )
        .unwrap();
        let store = open_store(root.path(), &id);
        let approval = VaultApproval::new(root.path(), &store, &id);
        let clipboard = Arc::new(TestClipboard::default());
        let mut m = Model::new(
            &store,
            &id,
            &approval,
            clipboard.clone(),
            Duration::from_secs(30),
        )
        .unwrap();
        m.key(key('r'));
        assert!(m.values.is_none());
        assert!(m.status.contains("needs approval"), "{}", m.status);
        assert!(!screen(&m).contains("canary-"));
        m.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert!(m.status.contains("needs approval"), "{}", m.status);
        assert!(clipboard.values.lock().unwrap().is_empty());
        assert!(!screen(&m).contains("canary-"));
    }
    #[test]
    fn updated_sort_compares_instants_and_generator_does_not_write_entry() {
        assert!(parsed_time("2026-10-04T10:00:00+02:00") < parsed_time("2026-10-04T09:00:00Z"));
        let (root, id) = fixture();
        gate_off(root.path());
        let store = open_store(root.path(), &id);
        let approval = VaultApproval::new(root.path(), &store, &id);
        let clipboard = Arc::new(TestClipboard::default());
        let mut m = Model::new(&store, &id, &approval, clipboard.clone(), Duration::ZERO).unwrap();
        let before = m.store.get("alpha/login", &id).unwrap();
        m.key(key('g'));
        m.key(key('8'));
        m.key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        assert_eq!(clipboard.values.lock().unwrap()[0].len(), 8);
        assert_eq!(m.store.get("alpha/login", &id).unwrap(), before);
    }
    /// Appends `secret` / `clear` to a file, standing in for the pasteboard tool
    /// (the real macOS pasteboard is never touched by these tests).
    struct EventClipboard(std::path::PathBuf);
    impl EventClipboard {
        fn record(&self, event: &str) {
            use std::io::Write;
            let mut file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.0)
                .unwrap();
            writeln!(file, "{event}").unwrap();
        }
    }
    impl Clipboard for EventClipboard {
        fn set(&self, _text: &[u8]) -> Result<(), symvault_core::platform::PlatformError> {
            self.record("secret");
            Ok(())
        }
        fn clear(&self) -> Result<(), symvault_core::platform::PlatformError> {
            self.record("clear");
            Ok(())
        }
    }
    /// Go `StartAutoClear` semantics seen by the UI model: a copy waiting on its
    /// timer is armed (SIGHUP clears it once and the UI keeps running); a copy
    /// kept until quit is not armed but is still cleared before a signal death.
    #[test]
    fn armed_signal_clear_follows_the_copy_lifetime() {
        let (root, id) = fixture();
        gate_off(root.path());
        let store = open_store(root.path(), &id);
        let approval = VaultApproval::new(root.path(), &store, &id);
        let clipboard = Arc::new(TestClipboard::default());
        let mut m = Model::new(
            &store,
            &id,
            &approval,
            clipboard.clone(),
            Duration::from_secs(30),
        )
        .unwrap();
        let handle = m.clipboard.handle();
        assert!(!handle.clear_if_armed(), "nothing copied yet");
        m.copy_selected();
        assert!(handle.clear_if_armed());
        assert_eq!(
            clipboard.values.lock().unwrap().last().unwrap(),
            &Vec::<u8>::new()
        );
        m.tick();
        assert_eq!(m.status, "Clipboard cleared");
        assert!(
            !handle.clear_if_armed(),
            "the subscription ended with the clear"
        );
        let before = clipboard.values.lock().unwrap().len();
        handle.clear_before_exit();
        assert_eq!(
            clipboard.values.lock().unwrap().len(),
            before,
            "nothing held"
        );

        let mut kept =
            Model::new(&store, &id, &approval, clipboard.clone(), Duration::ZERO).unwrap();
        let handle = kept.clipboard.handle();
        kept.copy_selected();
        assert!(!handle.clear_if_armed(), "no timer, no Go subscription");
        handle.clear_before_exit();
        assert_eq!(
            clipboard.values.lock().unwrap().last().unwrap(),
            &Vec::<u8>::new()
        );
    }
    /// Real-signal contract for `ui` with a copy held, using an injected
    /// clipboard that records events in a file. Go oracle (`ui-clipboard-*`
    /// cases of signal_process_contract.py): SIGHUP with an armed copy clears and
    /// keeps running, the next SIGHUP kills by the signal; SIGQUIT exits 2
    /// (Rust-safer: clears first); SIGINT/SIGTERM stop the loop and the signal
    /// thread clears at receipt (Go `StartAutoClear`), even while the main thread
    /// is blocked.
    #[cfg(unix)]
    #[test]
    fn ui_signal_with_held_copy_process_contract() {
        use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
        use std::{env, os::unix::process::ExitStatusExt, process::Command};

        if let Ok(spec) = env::var("SYMVAULT_UI_SIGNAL_CHILD") {
            let (name, ttl) = spec.split_once(':').expect("signal:ttl");
            let signal = match name {
                "SIGINT" => SIGINT,
                "SIGTERM" => SIGTERM,
                "SIGQUIT" => SIGQUIT,
                _ => SIGHUP,
            };
            let events = std::path::PathBuf::from(env::var("SYMVAULT_UI_SIGNAL_EVENTS").unwrap());
            let (root, id) = fixture();
            gate_off(root.path());
            let store = open_store(root.path(), &id);
            let approval = VaultApproval::new(root.path(), &store, &id);
            let ttl = Duration::from_secs(ttl.parse().unwrap());
            let mut m = Model::new(
                &store,
                &id,
                &approval,
                Arc::new(EventClipboard(events.clone())),
                ttl,
            )
            .unwrap();
            if !name.ends_with("nocopy") {
                m.copy_selected();
            }
            let (stopping, interrupted) = (
                Arc::new(AtomicBool::new(false)),
                Arc::new(AtomicBool::new(false)),
            );
            install_signals(&stopping, &interrupted, m.clipboard.handle()).unwrap();
            signal_hook::low_level::raise(signal).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(30);
            let settled = || {
                let log = fs::read_to_string(&events).unwrap_or_default();
                matches!(signal, SIGINT | SIGTERM) && stopping.load(Ordering::Acquire)
                    || signal == SIGHUP && log.lines().count() == 2
            };
            while !settled() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            // A wrongly cleared SIGINT/SIGTERM or a duplicate would land here.
            std::thread::sleep(Duration::from_millis(300));
            m.tick();
            println!(
                "UI_SIGNAL_RECEIPT {spec} alive=1 stopping={} interrupted={} status={:?} events={}",
                stopping.load(Ordering::Acquire),
                interrupted.load(Ordering::Acquire),
                m.status,
                fs::read_to_string(&events)
                    .unwrap_or_default()
                    .replace('\n', ",")
            );
            // The first SIGHUP was swallowed by the armed subscription; a second
            // one finds nothing armed and dies by the signal.
            if signal == SIGHUP
                && fs::read_to_string(&events)
                    .unwrap_or_default()
                    .lines()
                    .count()
                    == 2
            {
                signal_hook::low_level::raise(SIGHUP).unwrap();
                std::thread::sleep(Duration::from_secs(30));
            }
            return;
        }

        // (spec, how it ends, events, alive receipt substring)
        struct Case(
            &'static str,
            Option<i32>,
            Option<i32>,
            &'static str,
            &'static str,
        );
        let cases = [
            // armed SIGHUP: cleared, keeps running, second SIGHUP kills (Go).
            Case(
                "SIGHUP:30",
                Some(SIGHUP),
                None,
                "secret,clear,",
                "Clipboard cleared",
            ),
            // SIGHUP with a kept (untimed) copy: Go dies leaving the secret; Rust clears first.
            Case("SIGHUP:0", Some(SIGHUP), None, "secret,clear,", ""),
            // SIGQUIT: Go exits 2 without clearing; Rust clears first.
            Case("SIGQUIT:30", None, Some(2), "secret,clear,", ""),
            // SIGINT/SIGTERM: stop callback, then the signal thread clears at receipt.
            Case("SIGINT:30", None, Some(0), "secret,clear,", ""),
            Case("SIGTERM:30", None, Some(0), "secret,clear,", ""),
        ];
        for Case(spec, killed_by, exit_code, events, status) in cases {
            let dir = tempfile::tempdir().unwrap();
            let log = dir.path().join("events");
            let output = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tui::tests::ui_signal_with_held_copy_process_contract",
                    "--nocapture",
                ])
                .env("SYMVAULT_UI_SIGNAL_CHILD", spec)
                .env("SYMVAULT_UI_SIGNAL_EVENTS", &log)
                .output()
                .expect("run ui signal child");
            assert_eq!(output.status.signal(), killed_by, "{spec}: {output:?}");
            if killed_by.is_none() {
                assert_eq!(output.status.code(), exit_code, "{spec}: {output:?}");
            }
            let stdout = String::from_utf8_lossy(&output.stdout);
            let final_log = fs::read_to_string(&log)
                .unwrap_or_default()
                .replace('\n', ",");
            match spec.split_once(':').unwrap().0 {
                // The receipt line proves the SIGHUP was survived once.
                "SIGHUP" if spec == "SIGHUP:30" => {
                    assert!(
                        stdout.contains(&format!(
                            "UI_SIGNAL_RECEIPT {spec} alive=1 stopping=false interrupted=false status={status:?} events={events}\n"
                        )),
                        "{spec}: {output:?}"
                    );
                    assert_eq!(final_log, events, "second SIGHUP must not clear twice");
                }
                "SIGINT" | "SIGTERM" => {
                    assert!(
                        stdout.contains(&format!(
                            "UI_SIGNAL_RECEIPT {spec} alive=1 stopping=true interrupted={} status=",
                            spec.starts_with("SIGINT")
                        )) && stdout.contains(&format!("events={events}\n")),
                        "{spec}: {output:?}"
                    );
                    // The clear happened in the signal thread (the receipt above
                    // already shows it, before any exit path ran) and the exit
                    // path found nothing left to clear.
                    assert_eq!(final_log, events, "{spec}: cleared once, at receipt");
                }
                _ => assert_eq!(final_log, events, "{spec}: {output:?}"),
            }
        }
        // Control: SIGHUP with nothing copied dies by the signal and clears nothing.
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("events");
        let output = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "tui::tests::ui_signal_with_held_copy_process_contract",
                "--nocapture",
            ])
            .env("SYMVAULT_UI_SIGNAL_CHILD", "SIGHUP-nocopy:30")
            .env("SYMVAULT_UI_SIGNAL_EVENTS", &log)
            .output()
            .expect("run ui signal control child");
        assert_eq!(output.status.signal(), Some(SIGHUP), "{output:?}");
        assert!(fs::read_to_string(&log).unwrap_or_default().is_empty());
    }
}
