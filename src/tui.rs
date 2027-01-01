//! The CRY terminal interface. Rendering and event handling are independent of the
//! terminal backend so the complete UI can be exercised with Ratatui's test backend.

use crossterm::event::{Event, KeyCode, KeyModifiers, MouseEvent, MouseEventKind};
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Padding, Paragraph, Wrap};
use ratatui::Frame;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use zeroize::{Zeroize, Zeroizing};

const BACKGROUND: Color = Color::Rgb(0x14, 0x13, 0x16);
const SURFACE_LOW: Color = Color::Rgb(0x1c, 0x1b, 0x1e);
const SURFACE: Color = Color::Rgb(0x20, 0x1f, 0x22);
const SURFACE_HIGH: Color = Color::Rgb(0x2b, 0x29, 0x2d);
const PRIMARY: Color = Color::Rgb(0xf8, 0xac, 0xff);
const PRIMARY_CONTAINER: Color = Color::Rgb(0xe8, 0x79, 0xf9);
const ON_PRIMARY_CONTAINER: Color = Color::Rgb(0x68, 0x00, 0x7b);
const ON_SURFACE: Color = Color::Rgb(0xe6, 0xe1, 0xe5);
const ON_SURFACE_VARIANT: Color = Color::Rgb(0xd4, 0xc1, 0xd2);
const OUTLINE: Color = Color::Rgb(0x9d, 0x8b, 0x9b);
const OUTLINE_VARIANT: Color = Color::Rgb(0x50, 0x42, 0x50);
const SUCCESS: Color = Color::Rgb(0x4a, 0xde, 0x80);
const SUCCESS_CONTAINER: Color = Color::Rgb(0x14, 0x53, 0x2d);
const ERROR: Color = Color::Rgb(0xff, 0xb4, 0xab);
const ERROR_CONTAINER: Color = Color::Rgb(0x93, 0x00, 0x0a);
const ON_ERROR_CONTAINER: Color = Color::Rgb(0xff, 0xda, 0xd6);

const MAX_PATH_BYTES: usize = 4096;
const MAX_PASSPHRASE_BYTES: usize = 1024;
const MAX_STDOUT_BYTES: usize = 1024 * 1024;
const MAX_STDERR_BYTES: usize = 64 * 1024;
const MAX_DISPLAY_CHARS: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Menu,
    Keygen,
    Embed,
    Extract,
    Inspect,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ProfileChoice {
    #[default]
    Invisible,
    Strong,
    Whatsapp,
}

impl ProfileChoice {
    fn next(self) -> Self {
        match self {
            Self::Invisible => Self::Strong,
            Self::Strong => Self::Whatsapp,
            Self::Whatsapp => Self::Invisible,
        }
    }

    fn previous(self) -> Self {
        match self {
            Self::Invisible => Self::Whatsapp,
            Self::Strong => Self::Invisible,
            Self::Whatsapp => Self::Strong,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Invisible => "invisible",
            Self::Strong => "strong",
            Self::Whatsapp => "whatsapp",
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum FormatChoice {
    #[default]
    Png,
    Jpg,
}

impl FormatChoice {
    fn name(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpg => "jpg",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Ready,
    Running,
    Success,
    Error,
}

/// A real CLI operation. Passphrases are deliberately excluded from Debug.
pub enum Operation {
    Keygen {
        out: String,
        force: bool,
    },
    Embed {
        input: String,
        output: String,
        sender: String,
        receiver: String,
        message: String,
        profile: ProfileChoice,
        format: FormatChoice,
        force: bool,
        passphrase: Zeroizing<String>,
    },
    Extract {
        input: String,
        key: String,
        out: Option<String>,
        force: bool,
        passphrase: Zeroizing<String>,
    },
    Inspect {
        input: String,
    },
}

pub struct OperationResult {
    pub success: bool,
    pub output: Zeroizing<String>,
}

impl OperationResult {
    pub fn success(output: impl Into<String>) -> Self {
        Self {
            success: true,
            output: Zeroizing::new(output.into()),
        }
    }

    pub fn failure(output: impl Into<String>) -> Self {
        Self {
            success: false,
            output: Zeroizing::new(output.into()),
        }
    }
}

#[derive(Default, Clone)]
struct TextField {
    value: String,
    cursor: usize,
}

impl TextField {
    fn insert(&mut self, text: &str, max_bytes: usize) {
        for ch in text.chars() {
            if ch.is_control() || self.value.len() + ch.len_utf8() > max_bytes {
                continue;
            }
            self.value.insert(self.cursor, ch);
            self.cursor += ch.len_utf8();
        }
    }

    fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let previous = self.value[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i);
        self.value.replace_range(previous..self.cursor, "");
        self.cursor = previous;
    }

    fn delete(&mut self) {
        if self.cursor >= self.value.len() {
            return;
        }
        let next = self.value[self.cursor..]
            .char_indices()
            .nth(1)
            .map_or(self.value.len(), |(i, _)| self.cursor + i);
        self.value.replace_range(self.cursor..next, "");
    }

    fn left(&mut self) {
        self.cursor = self.value[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i);
    }

    fn right(&mut self) {
        if self.cursor < self.value.len() {
            self.cursor += self.value[self.cursor..]
                .chars()
                .next()
                .map_or(1, char::len_utf8);
        }
    }

    fn clear(&mut self) {
        self.value.zeroize();
        self.value = String::new();
        self.cursor = 0;
    }

    fn render(&self, width: u16, secret: bool) -> String {
        let cursor_char = self.value[..self.cursor].chars().count();
        let raw = if secret {
            "•".repeat(self.value.chars().count())
        } else {
            self.value.clone()
        };
        let mut chars: Vec<char> = raw.chars().collect();
        chars.insert(cursor_char, '│');
        let width = width.max(1) as usize;
        if chars.len() <= width {
            return chars.into_iter().collect();
        }
        let visible = width.saturating_sub(2).max(1);
        let end = (cursor_char + 1 + visible / 2).min(chars.len());
        let start = end
            .saturating_sub(visible)
            .min(chars.len().saturating_sub(visible));
        let end = (start + visible).min(chars.len());
        let mut result = String::new();
        if start > 0 {
            result.push('…');
        }
        result.extend(chars[start..end].iter());
        if end < chars.len() {
            result.push('…');
        }
        result
    }
}

#[derive(Default)]
struct SecretField(TextField);

impl SecretField {
    fn value(&self) -> &str {
        &self.0.value
    }

    fn clear(&mut self) {
        self.0.clear();
    }
}

impl Drop for SecretField {
    fn drop(&mut self) {
        self.0.clear();
    }
}

#[derive(Default)]
struct Form {
    fields: Vec<TextField>,
    passphrase: SecretField,
    confirm: SecretField,
    profile: ProfileChoice,
    format: FormatChoice,
    force: bool,
}

pub struct App {
    view: View,
    menu_selected: usize,
    menu_input: TextField,
    menu_error: Option<String>,
    focus: usize,
    keygen: Form,
    embed: Form,
    extract: Form,
    inspect: Form,
    status: Status,
    output: Zeroizing<String>,
    result_ready: bool,
    running: bool,
    should_quit: bool,
    pending: Option<Operation>,
    menu_hits: [Option<Rect>; 4],
    field_hits: Vec<(usize, Rect)>,
    run_hit: Option<Rect>,
    return_hit: Option<Rect>,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    pub fn new() -> Self {
        Self {
            view: View::Menu,
            menu_selected: 0,
            menu_input: TextField::default(),
            menu_error: None,
            focus: 0,
            keygen: Form {
                fields: vec![TextField::default()],
                ..Form::default()
            },
            embed: Form {
                fields: vec![TextField::default(); 5],
                profile: ProfileChoice::Invisible,
                format: FormatChoice::Png,
                ..Form::default()
            },
            extract: Form {
                fields: vec![TextField::default(); 3],
                ..Form::default()
            },
            inspect: Form {
                fields: vec![TextField::default()],
                ..Form::default()
            },
            status: Status::Ready,
            output: Zeroizing::new(String::new()),
            result_ready: false,
            running: false,
            should_quit: false,
            pending: None,
            menu_hits: [None; 4],
            field_hits: Vec::new(),
            run_hit: None,
            return_hit: None,
        }
    }

    pub fn view(&self) -> View {
        self.view
    }

    pub fn is_running(&self) -> bool {
        self.running
    }

    pub fn should_quit(&self) -> bool {
        self.should_quit
    }

    pub fn output(&self) -> &str {
        &self.output
    }

    pub fn take_operation(&mut self) -> Option<Operation> {
        self.pending.take()
    }

    pub fn complete(&mut self, result: OperationResult) {
        self.running = false;
        self.status = if result.success {
            Status::Success
        } else {
            Status::Error
        };
        self.output = result.output;
        self.result_ready = true;
    }

    fn enter(&mut self, view: View) {
        if view == View::Menu {
            self.clear_secrets();
        }
        self.view = view;
        self.focus = 0;
        self.status = Status::Ready;
        self.output = Zeroizing::new(String::new());
        self.result_ready = false;
        self.menu_error = None;
    }

    fn clear_secrets(&mut self) {
        self.embed.passphrase.clear();
        self.embed.confirm.clear();
        self.extract.passphrase.clear();
    }

    fn focus_len(&self) -> usize {
        match self.view {
            View::Menu => 1,
            View::Keygen => 2,
            View::Embed => 10,
            View::Extract => 5,
            View::Inspect => 1,
        }
    }

    fn field_mut(&mut self, index: usize) -> Option<&mut TextField> {
        match self.view {
            View::Keygen => self.keygen.fields.get_mut(index),
            View::Embed => match index {
                0..=4 => self.embed.fields.get_mut(index),
                5 => Some(&mut self.embed.passphrase.0),
                6 => Some(&mut self.embed.confirm.0),
                _ => None,
            },
            View::Extract => match index {
                0..=2 => self.extract.fields.get_mut(index),
                3 => Some(&mut self.extract.passphrase.0),
                _ => None,
            },
            View::Inspect => self.inspect.fields.get_mut(index),
            View::Menu => None,
        }
    }

    fn secret_field(&self, index: usize) -> bool {
        matches!(
            (self.view, index),
            (View::Embed, 5) | (View::Embed, 6) | (View::Extract, 3)
        )
    }

    pub fn handle_key(&mut self, code: KeyCode, modifiers: KeyModifiers) {
        if code == KeyCode::Char('c') && modifiers.contains(KeyModifiers::CONTROL) {
            if self.running {
                self.status = Status::Running;
                self.output = Zeroizing::new(
                    "Operation still running; please wait for cry to finish.".into(),
                );
            } else {
                self.should_quit = true;
            }
            return;
        }
        if code == KeyCode::Esc {
            if !self.running && self.view != View::Menu {
                self.enter(View::Menu);
            }
            return;
        }
        if self.running {
            return;
        }
        if self.view == View::Menu {
            self.menu_key(code, modifiers);
            return;
        }
        if self.result_ready && code == KeyCode::Enter {
            self.enter(View::Menu);
            return;
        }
        match code {
            KeyCode::Tab => {
                self.result_ready = false;
                self.focus = (self.focus + 1) % self.focus_len();
            }
            KeyCode::BackTab => {
                self.result_ready = false;
                self.focus = (self.focus + self.focus_len().saturating_sub(1)) % self.focus_len();
            }
            KeyCode::Up => {
                self.result_ready = false;
                self.focus = (self.focus + self.focus_len().saturating_sub(1)) % self.focus_len();
            }
            KeyCode::Down => {
                self.result_ready = false;
                self.focus = (self.focus + 1) % self.focus_len();
            }
            KeyCode::Enter => self.submit(),
            KeyCode::Left | KeyCode::Right => {
                self.result_ready = false;
                let forward = code == KeyCode::Right;
                match (self.view, self.focus) {
                    (View::Embed, 7) => {
                        self.embed.profile = if forward {
                            self.embed.profile.next()
                        } else {
                            self.embed.profile.previous()
                        }
                    }
                    (View::Embed, 8) => {
                        self.embed.format = if self.embed.format == FormatChoice::Png {
                            FormatChoice::Jpg
                        } else {
                            FormatChoice::Png
                        }
                    }
                    (View::Keygen, 1) => self.keygen.force = !self.keygen.force,
                    (View::Embed, 9) => self.embed.force = !self.embed.force,
                    (View::Extract, 4) => self.extract.force = !self.extract.force,
                    _ => {
                        if let Some(field) = self.field_mut(self.focus) {
                            if forward {
                                field.right();
                            } else {
                                field.left();
                            }
                        }
                    }
                }
            }
            KeyCode::Home => {
                if let Some(field) = self.field_mut(self.focus) {
                    field.cursor = 0;
                }
            }
            KeyCode::End => {
                if let Some(field) = self.field_mut(self.focus) {
                    field.cursor = field.value.len();
                }
            }
            KeyCode::Backspace => {
                self.result_ready = false;
                if let Some(field) = self.field_mut(self.focus) {
                    field.backspace();
                }
            }
            KeyCode::Delete => {
                self.result_ready = false;
                if let Some(field) = self.field_mut(self.focus) {
                    field.delete();
                }
            }
            KeyCode::Char('u') if modifiers.contains(KeyModifiers::CONTROL) => {
                if let Some(field) = self.field_mut(self.focus) {
                    field.clear();
                }
            }
            KeyCode::Char(' ') => {
                self.result_ready = false;
                match (self.view, self.focus) {
                    (View::Keygen, 1) => self.keygen.force = !self.keygen.force,
                    (View::Embed, 9) => self.embed.force = !self.embed.force,
                    (View::Extract, 4) => self.extract.force = !self.extract.force,
                    _ => self.insert_text(" "),
                }
            }
            KeyCode::Char(ch) if modifiers.is_empty() || modifiers == KeyModifiers::SHIFT => {
                self.result_ready = false;
                let max = if self.secret_field(self.focus) {
                    MAX_PASSPHRASE_BYTES
                } else {
                    MAX_PATH_BYTES
                };
                if let Some(field) = self.field_mut(self.focus) {
                    let mut buffer = [0; 4];
                    field.insert(ch.encode_utf8(&mut buffer), max);
                }
            }
            _ => {}
        }
    }

    fn insert_text(&mut self, text: &str) {
        self.result_ready = false;
        let max = if self.secret_field(self.focus) {
            MAX_PASSPHRASE_BYTES
        } else {
            MAX_PATH_BYTES
        };
        if let Some(field) = self.field_mut(self.focus) {
            field.insert(text, max);
        }
    }

    pub fn handle_paste(&mut self, text: &str) {
        if !self.running && self.view != View::Menu {
            self.insert_text(text);
        }
    }

    fn menu_key(&mut self, code: KeyCode, modifiers: KeyModifiers) {
        match code {
            KeyCode::Char('q') | KeyCode::Char('Q') if modifiers.is_empty() => {
                self.should_quit = true
            }
            KeyCode::Char('5') if modifiers.is_empty() => self.should_quit = true,
            KeyCode::Char(ch @ ('1'..='4')) if modifiers.is_empty() => {
                self.enter(match ch {
                    '1' => View::Keygen,
                    '2' => View::Embed,
                    '3' => View::Extract,
                    _ => View::Inspect,
                });
            }
            KeyCode::Char(ch) if modifiers.is_empty() || modifiers == KeyModifiers::SHIFT => {
                self.menu_error = None;
                self.menu_input.insert(&ch.to_string(), 4);
            }
            KeyCode::Backspace => {
                self.menu_error = None;
                self.menu_input.backspace();
            }
            KeyCode::Enter => {
                let value = self.menu_input.value.trim().to_ascii_lowercase();
                match value.as_str() {
                    "" => {
                        self.enter(
                            [View::Keygen, View::Extract, View::Embed, View::Inspect]
                                [self.menu_selected],
                        );
                    }
                    "1" => self.enter(View::Keygen),
                    "2" => self.enter(View::Embed),
                    "3" => self.enter(View::Extract),
                    "4" => self.enter(View::Inspect),
                    "5" | "q" => self.should_quit = true,
                    _ => {
                        self.menu_error = Some("Invalid selection. Use 1–5 or q.".into());
                        self.menu_input.clear();
                    }
                }
            }
            KeyCode::Left | KeyCode::Right => {
                if self.menu_selected % 2 == 0 {
                    self.menu_selected += 1;
                } else {
                    self.menu_selected -= 1;
                }
            }
            KeyCode::Up | KeyCode::Down => {
                if self.menu_selected < 2 {
                    self.menu_selected += 2;
                } else {
                    self.menu_selected -= 2;
                }
            }
            _ => {}
        }
    }

    fn submit(&mut self) {
        if self.running {
            return;
        }
        self.result_ready = false;
        let operation = match self.view {
            View::Menu => return,
            View::Keygen => required(&self.keygen.fields[0], "Key name").and_then(|name| {
                if name == "." || name == ".." || name.contains('/') || name.contains('\\') {
                    return Err("Key name must be a simple name without a directory path.".into());
                }
                Ok(Operation::Keygen {
                    out: format!("{name}.key"),
                    force: self.keygen.force,
                })
            }),
            View::Embed => self.prepare_embed(),
            View::Extract => self.prepare_extract(),
            View::Inspect => required(&self.inspect.fields[0], "Image path")
                .map(|input| Operation::Inspect { input }),
        };
        match operation {
            Ok(operation) => {
                self.pending = Some(operation);
                self.running = true;
                self.status = Status::Running;
                self.output = Zeroizing::new(
                    "Running cry; the interface will return when the operation finishes.".into(),
                );
                self.clear_secrets();
            }
            Err(message) => {
                self.status = Status::Error;
                self.output = Zeroizing::new(message);
            }
        }
    }

    fn prepare_embed(&mut self) -> Result<Operation, String> {
        let input = required(&self.embed.fields[0], "Source image")?;
        let output = required(&self.embed.fields[1], "Output image")?;
        let sender = required(&self.embed.fields[2], "Sender private key")?;
        let receiver = required(&self.embed.fields[3], "Receiver public key")?;
        let message = required(&self.embed.fields[4], "Message text file")?;
        if self.embed.passphrase.value().is_empty() {
            return Err("Passphrase is required.".into());
        }
        if self.embed.passphrase.value() != self.embed.confirm.value() {
            return Err("Passphrases do not match.".into());
        }
        Ok(Operation::Embed {
            input,
            output,
            sender,
            receiver,
            message,
            profile: self.embed.profile,
            format: self.embed.format,
            force: self.embed.force,
            passphrase: Zeroizing::new(self.embed.passphrase.value().to_owned()),
        })
    }

    fn prepare_extract(&mut self) -> Result<Operation, String> {
        let input = required(&self.extract.fields[0], "Carrier image")?;
        let key = required(&self.extract.fields[1], "Private key")?;
        let out = optional(&self.extract.fields[2])?;
        if self.extract.passphrase.value().is_empty() {
            return Err("Passphrase is required.".into());
        }
        Ok(Operation::Extract {
            input,
            key,
            out,
            force: self.extract.force,
            passphrase: Zeroizing::new(self.extract.passphrase.value().to_owned()),
        })
    }

    pub fn handle_mouse(&mut self, event: MouseEvent) {
        if self.running || event.kind != MouseEventKind::Down(crossterm::event::MouseButton::Left) {
            return;
        }
        let point = (event.column, event.row).into();
        if self.view == View::Menu {
            if let Some(index) = self
                .menu_hits
                .iter()
                .position(|rect| rect.is_some_and(|r| r.contains(point)))
            {
                self.menu_selected = index;
                self.enter([View::Keygen, View::Extract, View::Embed, View::Inspect][index]);
            }
            return;
        }
        if self.return_hit.is_some_and(|r| r.contains(point)) {
            self.enter(View::Menu);
        } else if self.run_hit.is_some_and(|r| r.contains(point)) {
            self.result_ready = false;
            self.submit();
        } else if let Some((index, _)) = self
            .field_hits
            .iter()
            .find(|(_, rect)| rect.contains(point))
        {
            self.focus = *index;
            self.result_ready = false;
        }
    }
}

fn required(field: &TextField, label: &str) -> Result<String, String> {
    let value = field.value.trim();
    if value.is_empty() {
        return Err(format!("{label} is required."));
    }
    if value.contains(['\0', '\r', '\n']) {
        return Err(format!(
            "{label} contains an unsupported control character."
        ));
    }
    Ok(value.to_owned())
}

fn optional(field: &TextField) -> Result<Option<String>, String> {
    if field.value.trim().is_empty() {
        Ok(None)
    } else {
        required(field, "Output text file").map(Some)
    }
}

fn cry_path() -> PathBuf {
    let name = if cfg!(windows) { "cry.exe" } else { "cry" };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let local = dir.join(name);
            if local.is_file() {
                return local;
            }
            // Cargo integration tests run from target/debug/deps; the real binary is one level up.
            if let Some(parent) = dir.parent() {
                let sibling = parent.join(name);
                if sibling.is_file() {
                    return sibling;
                }
            }
        }
    }
    PathBuf::from("cry")
}

fn read_limited(reader: impl Read, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    reader.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "CLI output exceeded the UI safety limit",
        ));
    }
    Ok(bytes)
}

fn run_cry(args: &[String], passphrase: Option<&str>) -> io::Result<OperationResult> {
    #[cfg(unix)]
    use std::os::unix::net::UnixStream;

    let mut command = Command::new(cry_path());
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    let mut writer = None;
    #[cfg(unix)]
    if let Some(_) = passphrase {
        let (reader, stream_writer) = UnixStream::pair()?;
        let reader = std::os::unix::io::OwnedFd::from(reader);
        // Stdio owns the only reader. The CLI reads fd 0; referencing a second copy of
        // the descriptor can fail because Rust closes extra inherited handles in the child.
        command
            .arg("--passphrase-fd")
            .arg("0")
            .stdin(Stdio::from(reader));
        writer = Some(stream_writer);
    }
    #[cfg(not(unix))]
    if passphrase.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "passphrase descriptors require a Unix-compatible host",
        ));
    }

    let mut child = command.spawn()?;
    #[cfg(unix)]
    if let Some(mut stream) = writer {
        let result = stream
            .write_all(passphrase.unwrap_or_default().as_bytes())
            .and_then(|_| stream.write_all(b"\n"))
            .and_then(|_| stream.flush())
            .and_then(|_| stream.shutdown(std::net::Shutdown::Write));
        drop(stream);
        if let Err(error) = result {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    }

    let mut stdout = Zeroizing::new(Vec::new());
    if let Some(mut pipe) = child.stdout.take() {
        stdout = match read_limited(&mut pipe, MAX_STDOUT_BYTES) {
            Ok(bytes) => bytes,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
    }
    let mut stderr = Zeroizing::new(Vec::new());
    if let Some(mut pipe) = child.stderr.take() {
        stderr = match read_limited(&mut pipe, MAX_STDERR_BYTES) {
            Ok(bytes) => bytes,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };
    }
    let status = child.wait()?;
    let mut output = String::from_utf8_lossy(&stdout).into_owned();
    if !stderr.is_empty() {
        if !output.is_empty() {
            output.push('\n');
        }
        output.push_str(&String::from_utf8_lossy(&stderr));
    }
    output = clip_output(&output);
    Ok(OperationResult {
        success: status.success(),
        output: Zeroizing::new(output),
    })
}

fn clip_output(output: &str) -> String {
    if output.chars().count() <= MAX_DISPLAY_CHARS {
        return output.to_owned();
    }
    let mut clipped = String::new();
    for (index, ch) in output.char_indices() {
        if index >= MAX_DISPLAY_CHARS {
            break;
        }
        clipped.push(ch);
    }
    clipped.push_str("\n[output truncated; write recovered messages to a file]");
    clipped
}

/// Execute an operation without a shell. Passphrases travel only through a pipe.
pub fn execute(operation: Operation) -> OperationResult {
    let mut args = Vec::new();
    let mut passphrase = None;
    match operation {
        Operation::Keygen { out, force } => {
            args.push("keygen".into());
            args.push("--out".into());
            args.push(out);
            if force {
                args.push("--force".into());
            }
        }
        Operation::Embed {
            input,
            output,
            sender,
            receiver,
            message,
            profile,
            format,
            force,
            passphrase: secret,
        } => {
            args.extend([
                "embed".into(),
                "--input".into(),
                input,
                "--output".into(),
                output,
                "--sender-key".into(),
                sender,
                "--receiver-pub".into(),
                receiver,
                "--message-file".into(),
                message,
                "--profile".into(),
                profile.name().into(),
                "--format".into(),
                format.name().into(),
            ]);
            if force {
                args.push("--force".into());
            }
            passphrase = Some(secret);
        }
        Operation::Extract {
            input,
            key,
            out,
            force,
            passphrase: secret,
        } => {
            args.extend([
                "extract".into(),
                "--input".into(),
                input,
                "--key".into(),
                key,
            ]);
            if let Some(out) = out {
                args.push("--out".into());
                args.push(out);
                if force {
                    args.push("--force".into());
                }
            }
            passphrase = Some(secret);
        }
        Operation::Inspect { input } => {
            args.extend(["inspect".into(), "--input".into(), input]);
        }
    }
    let secret_ref = passphrase.as_ref().map(|secret| secret.as_str());
    match run_cry(&args, secret_ref) {
        Ok(result) => result,
        Err(error) => OperationResult::failure(format!("Could not run cry: {error}")),
    }
}

pub fn draw(app: &mut App, frame: &mut Frame<'_>) {
    let area = centered(frame.area(), 96, 0);
    app.menu_hits = [None; 4];
    app.field_hits.clear();
    app.run_hit = None;
    app.return_hit = None;
    if area.width < 12 || area.height < 6 {
        return;
    }
    let outer = Block::default()
        .style(Style::default().bg(BACKGROUND))
        .borders(Borders::ALL)
        .border_style(OUTLINE_VARIANT)
        .border_type(BorderType::Rounded);
    let inner = outer.inner(area);
    frame.render_widget(outer, area);
    let compact = inner.height < 23;
    let top_len = if compact { 1 } else { 3 };
    let header_len = if compact { 1 } else { 3 };
    let footer_len = if compact { 1 } else { 2 };
    let rows = Layout::vertical([
        Constraint::Length(top_len),
        Constraint::Length(header_len),
        Constraint::Min(1),
        Constraint::Length(footer_len),
    ])
    .split(inner);
    draw_chrome(frame, app, rows[0], compact);
    draw_header(frame, app, rows[1], compact);
    if app.view == View::Menu {
        draw_menu(app, frame, rows[2]);
    } else {
        draw_action(app, frame, rows[2], compact);
    }
    draw_footer(frame, rows[3], compact);
}

fn centered(area: Rect, max_width: u16, max_height: u16) -> Rect {
    let width = area.width.min(max_width);
    let height = if max_height == 0 {
        area.height
    } else {
        area.height.min(max_height)
    };
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

fn draw_chrome(frame: &mut Frame, app: &App, area: Rect, compact: bool) {
    let style = Style::default().bg(SURFACE_LOW).fg(OUTLINE);
    let left = if compact {
        "● ● ● crytui"
    } else {
        "● ● ●  crytui — src/bin/crytui.rs"
    };
    let badge = match app.view {
        View::Menu => "[MENU]",
        View::Keygen => "[1 · KEYGEN]",
        View::Embed => "[2 · EMBED]",
        View::Extract => "[3 · EXTRACT]",
        View::Inspect => "[4 · INSPECT]",
    };
    let parts = Layout::horizontal([
        Constraint::Min(0),
        Constraint::Length(if compact { 15 } else { 20 }),
    ])
    .split(area);
    frame.render_widget(Paragraph::new(left).style(style), parts[0]);
    frame.render_widget(
        Paragraph::new(format!("{badge} UTF-8"))
            .style(style.fg(PRIMARY))
            .alignment(Alignment::Right),
        parts[1],
    );
    if !compact {
        frame.render_widget(
            Block::default()
                .borders(Borders::BOTTOM)
                .border_style(OUTLINE_VARIANT)
                .bg(BACKGROUND),
            area,
        );
    }
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect, compact: bool) {
    let subtitle = if compact {
        ""
    } else {
        "  Encrypted image messaging"
    };
    let text = Line::from(vec![
        Span::styled(
            "CRY",
            Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD),
        ),
        Span::styled(subtitle, Style::default().fg(ON_SURFACE_VARIANT)),
    ]);
    let parts = Layout::horizontal([Constraint::Min(0), Constraint::Length(9)]).split(area);
    frame.render_widget(
        Paragraph::new(text).style(Style::default().bg(BACKGROUND)),
        parts[0],
    );
    frame.render_widget(
        Paragraph::new("v1.0.0")
            .style(Style::default().fg(OUTLINE).bg(BACKGROUND))
            .alignment(Alignment::Right),
        parts[1],
    );
    if !compact {
        frame.render_widget(
            Block::default()
                .borders(Borders::BOTTOM)
                .border_style(OUTLINE_VARIANT)
                .bg(BACKGROUND),
            area,
        );
    }
    let _ = app;
}

fn draw_menu(app: &mut App, frame: &mut Frame, area: Rect) {
    let columns = Layout::horizontal([
        Constraint::Min(0),
        Constraint::Length(2),
        Constraint::Min(0),
    ])
    .split(area);
    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(3),
        Constraint::Length(1),
        Constraint::Length(3),
        Constraint::Min(2),
    ])
    .split(area);
    let heading = Line::from(vec![
        Span::styled(
            "MENU",
            Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD),
        ),
        Span::raw("   "),
        Span::styled(
            "Use keys [1-5 / q] or click an action",
            Style::default().fg(OUTLINE),
        ),
    ]);
    frame.render_widget(Paragraph::new(heading), rows[0]);
    let cards = [
        (0, "1", "Generate key pair", View::Keygen),
        (1, "3", "Extract message", View::Extract),
        (2, "2", "Encrypt and embed", View::Embed),
        (3, "4", "Inspect carrier", View::Inspect),
    ];
    for (index, number, title, _) in cards {
        let selected = app.menu_selected == index;
        let rect = if index < 2 {
            Rect {
                x: if index == 0 {
                    columns[0].x
                } else {
                    columns[2].x
                },
                y: rows[1].y,
                width: if index == 0 {
                    columns[0].width
                } else {
                    columns[2].width
                },
                height: 3,
            }
        } else {
            Rect {
                x: if index == 2 {
                    columns[0].x
                } else {
                    columns[2].x
                },
                y: rows[3].y,
                width: if index == 2 {
                    columns[0].width
                } else {
                    columns[2].width
                },
                height: 3,
            }
        };
        app.menu_hits[index] = Some(rect);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .padding(Padding::horizontal(1))
            .style(Style::default().bg(if selected { SURFACE_HIGH } else { SURFACE_LOW }))
            .border_style(if selected { PRIMARY } else { OUTLINE_VARIANT });
        let indicator = if selected { "▸" } else { " " };
        let badge = if selected && rect.width > 36 {
            " [selected]"
        } else {
            ""
        };
        let text = Line::from(vec![
            Span::styled(
                format!("{indicator} [{number}] "),
                Style::default()
                    .fg(if selected { PRIMARY } else { OUTLINE })
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                title,
                Style::default().fg(ON_SURFACE).add_modifier(Modifier::BOLD),
            ),
            Span::styled(badge, Style::default().fg(PRIMARY)),
        ]);
        frame.render_widget(Paragraph::new(text).block(block), rect);
    }
    let prompt = rows[4];
    frame.render_widget(
        Paragraph::new("Choose an action: [1-5 / q]")
            .style(Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD)),
        Rect {
            height: 1,
            ..prompt
        },
    );
    if prompt.height > 1 {
        let input_rect = Rect {
            y: prompt.y + 1,
            height: 1,
            ..prompt
        };
        let value = app
            .menu_input
            .render(prompt.width.saturating_sub(4).max(1), false);
        let text = Line::from(vec![
            Span::styled("▸ ", Style::default().fg(PRIMARY)),
            Span::raw(value),
            Span::styled("  Enter", Style::default().fg(OUTLINE)),
        ]);
        frame.render_widget(
            Paragraph::new(text).block(
                Block::default()
                    .borders(Borders::LEFT | Borders::RIGHT)
                    .border_style(PRIMARY)
                    .style(Style::default().bg(SURFACE_HIGH))
                    .padding(Padding::horizontal(1)),
            ),
            input_rect,
        );
    }
    if let Some(error) = &app.menu_error {
        let error_rect = Rect {
            y: prompt.y + 2,
            height: 1,
            ..prompt
        };
        if error_rect.y < area.bottom() {
            frame.render_widget(
                Paragraph::new(Span::styled(
                    format!("[ERROR] {error}"),
                    Style::default().fg(ERROR).bg(ERROR_CONTAINER),
                )),
                error_rect,
            );
        }
    }
}

fn draw_action(app: &mut App, frame: &mut Frame, area: Rect, compact: bool) {
    let output_height = match app.status {
        Status::Running => 3,
        Status::Ready => {
            if compact {
                3
            } else {
                4
            }
        }
        _ => {
            if compact {
                5
            } else {
                10
            }
        }
    }
    .min(area.height.saturating_sub(7) as u16);
    let rows = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(output_height),
        Constraint::Length(2),
    ])
    .split(area);
    let title = match app.view {
        View::Keygen => "Generate a key pair",
        View::Embed => "Encrypt and embed a message",
        View::Extract => "Extract a message",
        _ => "Inspect a carrier",
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                title,
                Style::default().fg(PRIMARY).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                if compact { "" } else { "   Action x of 4" },
                Style::default().fg(OUTLINE),
            ),
        ])),
        rows[0],
    );
    let mut hits = Vec::new();
    match app.view {
        View::Keygen => draw_keygen(frame, app, rows[1], &mut hits),
        View::Embed => draw_embed(frame, app, rows[1], &mut hits),
        View::Extract => draw_extract(frame, app, rows[1], &mut hits),
        View::Inspect => draw_inspect(frame, app, rows[1], &mut hits),
        View::Menu => unreachable!(),
    }
    app.field_hits = hits;
    draw_run(frame, app, rows[2]);
    draw_output(frame, app, rows[3]);
    let return_style = Style::default().fg(ON_SURFACE_VARIANT);
    frame.render_widget(
        Paragraph::new("Esc / Enter after a result: return to menu").style(return_style),
        Rect {
            height: 1,
            ..rows[4]
        },
    );
    if rows[4].height > 1 {
        let button = Rect {
            y: rows[4].y + 1,
            height: 1,
            ..rows[4]
        };
        frame.render_widget(
            Paragraph::new("[Enter to return]")
                .style(Style::default().fg(PRIMARY))
                .alignment(Alignment::Right),
            button,
        );
        app.return_hit = Some(button);
    }
}

fn field_block(focused: bool) -> Block<'static> {
    // One-cell inputs keep horizontal borders out of the content area; vertical borders
    // preserve the design while leaving a real row in which to render the value and cursor.
    Block::default()
        .borders(Borders::LEFT | Borders::RIGHT)
        .border_type(BorderType::Rounded)
        .padding(Padding::horizontal(1))
        .style(Style::default().bg(if focused { SURFACE_HIGH } else { SURFACE }))
        .border_style(if focused { PRIMARY } else { OUTLINE_VARIANT })
}

fn draw_field(
    frame: &mut Frame,
    field: &TextField,
    label: &str,
    area: Rect,
    focused: bool,
    secret: bool,
    index: usize,
    hits: &mut Vec<(usize, Rect)>,
) {
    frame.render_widget(
        Paragraph::new(Span::styled(
            label,
            Style::default()
                .fg(if focused { PRIMARY } else { ON_SURFACE_VARIANT })
                .add_modifier(Modifier::BOLD),
        )),
        Rect { height: 1, ..area },
    );
    if area.height > 1 {
        let input = Rect {
            y: area.y + 1,
            height: 1,
            ..area
        };
        let value = field.render(input.width.saturating_sub(4).max(1), secret);
        frame.render_widget(Paragraph::new(value).block(field_block(focused)), input);
        hits.push((index, input));
    }
}

fn draw_special(
    frame: &mut Frame,
    label: &str,
    value: &str,
    area: Rect,
    focused: bool,
    index: usize,
    hits: &mut Vec<(usize, Rect)>,
) {
    frame.render_widget(
        Paragraph::new(Span::styled(
            label,
            Style::default()
                .fg(if focused { PRIMARY } else { ON_SURFACE_VARIANT })
                .add_modifier(Modifier::BOLD),
        )),
        Rect { height: 1, ..area },
    );
    if area.height > 1 {
        let input = Rect {
            y: area.y + 1,
            height: 1,
            ..area
        };
        frame.render_widget(Paragraph::new(value).block(field_block(focused)), input);
        hits.push((index, input));
    }
}

fn draw_run(frame: &mut Frame, app: &mut App, area: Rect) {
    if area.height > 0 {
        let text = if app.running {
            "[RUNNING] Working..."
        } else {
            "▸ Run action (Enter)"
        };
        frame.render_widget(
            Paragraph::new(text)
                .style(
                    Style::default()
                        .fg(ON_PRIMARY_CONTAINER)
                        .bg(PRIMARY_CONTAINER)
                        .add_modifier(Modifier::BOLD),
                )
                .alignment(Alignment::Center),
            area,
        );
        app.run_hit = Some(area);
    }
}

fn draw_keygen(frame: &mut Frame, app: &App, area: Rect, hits: &mut Vec<(usize, Rect)>) {
    let rows = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Length(2),
        Constraint::Min(0),
    ])
    .split(area);
    draw_field(
        frame,
        &app.keygen.fields[0],
        "Key name",
        rows[0],
        app.focus == 0,
        false,
        0,
        hits,
    );
    let name = app.keygen.fields[0].value.trim();
    let hint = if name.is_empty() {
        "Output: ./<name>.key and ./<name>.key.pub (current directory)".to_owned()
    } else {
        format!("Output: ./{name}.key and ./{name}.key.pub (current directory)")
    };
    frame.render_widget(
        Paragraph::new(hint).style(Style::default().fg(ON_SURFACE_VARIANT)),
        rows[1],
    );
    draw_special(
        frame,
        "Overwrite existing key files (deliberately enable)",
        if app.keygen.force {
            "[x] enabled"
        } else {
            "[ ] disabled"
        },
        rows[2],
        app.focus == 1,
        1,
        hits,
    );
    if rows[3].height > 0 {
        frame.render_widget(
            Paragraph::new("Keys stay private. Share only the .pub key.")
                .style(Style::default().fg(ON_SURFACE_VARIANT)),
            rows[3],
        );
    }
}

fn render_embed_field(
    frame: &mut Frame,
    app: &App,
    index: usize,
    area: Rect,
    hits: &mut Vec<(usize, Rect)>,
) {
    let focused = app.focus == index;
    match index {
        0 => draw_field(
            frame,
            &app.embed.fields[0],
            "Source image",
            area,
            focused,
            false,
            index,
            hits,
        ),
        1 => draw_field(
            frame,
            &app.embed.fields[1],
            "Output image",
            area,
            focused,
            false,
            index,
            hits,
        ),
        2 => draw_field(
            frame,
            &app.embed.fields[2],
            "Sender private key",
            area,
            focused,
            false,
            index,
            hits,
        ),
        3 => draw_field(
            frame,
            &app.embed.fields[3],
            "Receiver public key (.pub)",
            area,
            focused,
            false,
            index,
            hits,
        ),
        4 => draw_field(
            frame,
            &app.embed.fields[4],
            "Message text file (UTF-8)",
            area,
            focused,
            false,
            index,
            hits,
        ),
        5 => draw_field(
            frame,
            &app.embed.passphrase.0,
            "Passphrase",
            area,
            focused,
            true,
            index,
            hits,
        ),
        6 => draw_field(
            frame,
            &app.embed.confirm.0,
            "Confirm passphrase",
            area,
            focused,
            true,
            index,
            hits,
        ),
        7 => draw_special(
            frame,
            "Profile ◂ ▸",
            app.embed.profile.name(),
            area,
            focused,
            index,
            hits,
        ),
        8 => {
            let format = app.embed.format.name().to_uppercase();
            draw_special(
                frame,
                "Output format ◂ ▸",
                &format,
                area,
                focused,
                index,
                hits,
            )
        }
        _ => draw_special(
            frame,
            "Overwrite output",
            if app.embed.force {
                "[x] enabled"
            } else {
                "[ ] disabled"
            },
            area,
            focused,
            index,
            hits,
        ),
    }
}

fn draw_embed(frame: &mut Frame, app: &App, area: Rect, hits: &mut Vec<(usize, Rect)>) {
    if area.width < 66 {
        // Narrow terminals scroll the active form field into view instead of overlapping fields.
        let visible = (area.height / 2).max(1).min(10) as usize;
        let first = app.focus.saturating_sub(visible - 1).min(10 - visible);
        for (row, index) in (first..10).take(visible).enumerate() {
            render_embed_field(
                frame,
                app,
                index,
                Rect {
                    y: area.y + row as u16 * 2,
                    height: 2,
                    ..area
                },
                hits,
            );
        }
        return;
    }
    let columns = Layout::horizontal([
        Constraint::Min(0),
        Constraint::Length(2),
        Constraint::Min(0),
    ])
    .split(area);
    let rows_for = |area: Rect| {
        Layout::vertical([
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(2),
        ])
        .split(area)
    };
    let left = rows_for(columns[0]);
    let right = rows_for(columns[2]);
    for (row, index) in [0, 2, 4, 7, 8].into_iter().enumerate() {
        render_embed_field(frame, app, index, left[row], hits);
    }
    for (row, index) in [1, 3, 5, 6, 9].into_iter().enumerate() {
        render_embed_field(frame, app, index, right[row], hits);
    }
}

fn draw_extract(frame: &mut Frame, app: &App, area: Rect, hits: &mut Vec<(usize, Rect)>) {
    let rows = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(2),
        Constraint::Length(2),
        Constraint::Length(2),
        Constraint::Length(2),
    ])
    .split(area);
    draw_field(
        frame,
        &app.extract.fields[0],
        "Carrier image",
        rows[0],
        app.focus == 0,
        false,
        0,
        hits,
    );
    draw_field(
        frame,
        &app.extract.fields[1],
        "Your private key",
        rows[1],
        app.focus == 1,
        false,
        1,
        hits,
    );
    draw_field(
        frame,
        &app.extract.fields[2],
        "Output text file (blank displays below)",
        rows[2],
        app.focus == 2,
        false,
        2,
        hits,
    );
    draw_field(
        frame,
        &app.extract.passphrase.0,
        "Passphrase",
        rows[3],
        app.focus == 3,
        true,
        3,
        hits,
    );
    draw_special(
        frame,
        "Overwrite output text",
        if app.extract.force {
            "[x] enabled"
        } else {
            "[ ] disabled"
        },
        rows[4],
        app.focus == 4,
        4,
        hits,
    );
}

fn draw_inspect(frame: &mut Frame, app: &App, area: Rect, hits: &mut Vec<(usize, Rect)>) {
    let rows = Layout::vertical([Constraint::Length(2), Constraint::Min(0)]).split(area);
    draw_field(
        frame,
        &app.inspect.fields[0],
        "Image path (JPEG, PNG or WebP)",
        rows[0],
        app.focus == 0,
        false,
        0,
        hits,
    );
    if rows[1].height > 0 {
        frame.render_widget(
            Paragraph::new("Inspection reports dimensions and capacity without decrypting.")
                .style(Style::default().fg(ON_SURFACE_VARIANT)),
            rows[1],
        );
    }
}

fn draw_output(frame: &mut Frame, app: &App, area: Rect) {
    let (prefix, fg, bg, border) = match app.status {
        Status::Ready => ("[INFO]", ON_SURFACE, SURFACE_LOW, OUTLINE_VARIANT),
        Status::Running => ("[RUNNING]", PRIMARY, SURFACE_HIGH, PRIMARY),
        Status::Success => ("[OK]", SUCCESS, SUCCESS_CONTAINER, SUCCESS),
        Status::Error => ("[ERROR]", ERROR, ERROR_CONTAINER, ERROR),
    };
    let title = Line::from(vec![
        Span::styled(prefix, Style::default().fg(fg).add_modifier(Modifier::BOLD)),
        Span::styled("  CLI OUTPUT", Style::default().fg(fg)),
    ]);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(title)
        .style(Style::default().bg(bg))
        .border_style(border)
        .padding(Padding::new(1, 1, 0, 0));
    let text = if app.output.is_empty() {
        "Ready."
    } else {
        app.output.as_str()
    };
    let text_style = if app.status == Status::Error {
        Style::default().fg(ON_ERROR_CONTAINER)
    } else {
        Style::default().fg(ON_SURFACE)
    };
    frame.render_widget(
        Paragraph::new(text)
            .style(text_style)
            .block(block)
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn draw_footer(frame: &mut Frame, area: Rect, compact: bool) {
    let text = if compact {
        "Keys stay private. Share only .pub     [5 / q] Exit"
    } else {
        "Keys stay private. Share only the .pub key.                                      [5 / q] Exit CRY TUI"
    };
    frame.render_widget(
        Paragraph::new(text).style(Style::default().fg(ON_SURFACE_VARIANT).bg(BACKGROUND)),
        area,
    );
}

pub fn handle_event(app: &mut App, event: Event) {
    match event {
        Event::Key(key) => app.handle_key(key.code, key.modifiers),
        Event::Mouse(mouse) => app.handle_mouse(mouse),
        Event::Paste(text) => app.handle_paste(&text),
        _ => {}
    }
}

pub fn spawn_worker(sender: mpsc::Sender<OperationResult>, operation: Operation) {
    std::thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| execute(operation)))
            .unwrap_or_else(|_| {
                OperationResult::failure(
                    "The operation panicked; no plaintext output was retained.",
                )
            });
        let _ = sender.send(result);
    });
}
