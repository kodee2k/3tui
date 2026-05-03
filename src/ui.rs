use std::{
    io::{self, Stdout, Write as _},
    process::Command,
    time::Duration,
};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap},
};
use tokio::sync::mpsc;

use crate::{
    app::{
        AppData, ChatMessage, Contact, GroupChat, MessageDirection, MessageStatus,
        MultiDeviceSettings, now_message,
    },
    consumer_transport, identity_backup, md_transport, storage,
};

const SYSTEM_CONTACT: &str = "__system__";
const HELP_LINES: &[&str] = &[
    "Commands:",
    "/help - show this command list",
    "/import - import a Threema Direct ID export",
    "/contact THREEMAID Optional Name - add or rename a 1:1 chat",
    "/group GROUPIDHEX CREATORID Optional Name - add or select a local group",
    "/group-member THREEMAID Optional Name - add a member to the selected group",
    "/file PATH - send a file to the selected 1:1 chat",
    "/server-group HEX - store the CSP server group",
    "/discover-server-group - discover the CSP server group",
    "/read - mark the selected 1:1 chat read and send read receipts",
    "/md-import DGKHEX DEVICEIDHEX Optional Label - enable Multi-Device sync",
    "/md-devices - refresh the Multi-Device device list",
    "/md-status - show Multi-Device status",
    "/md-clear - disable Multi-Device sync",
    "/quit - exit",
    "Keys: Enter sends, Up/Down select chats, Esc exits.",
];

#[derive(Clone)]
enum ChatTarget {
    Contact(Contact),
    Group(GroupChat),
}

impl ChatTarget {
    fn id(&self) -> &str {
        match self {
            ChatTarget::Contact(contact) => &contact.threema_id,
            ChatTarget::Group(group) => &group.id,
        }
    }

    fn display_name(&self) -> &str {
        match self {
            ChatTarget::Contact(contact) => contact.display_name(),
            ChatTarget::Group(group) => group.display_name(),
        }
    }

    fn subtitle(&self) -> String {
        match self {
            ChatTarget::Contact(contact) => contact.threema_id.clone(),
            ChatTarget::Group(group) => format!("group {}", group.group_id_hex),
        }
    }
}

enum Mode {
    Normal,
    Import,
}

#[derive(Clone, Copy)]
enum ImportField {
    ExportString,
    Password,
}

struct ImportDraft {
    export_string: String,
    password: String,
    field: ImportField,
}

impl ImportDraft {
    fn new() -> Self {
        Self {
            export_string: String::new(),
            password: String::new(),
            field: ImportField::ExportString,
        }
    }

    fn active_mut(&mut self) -> &mut String {
        match self.field {
            ImportField::ExportString => &mut self.export_string,
            ImportField::Password => &mut self.password,
        }
    }

    fn next_field(&mut self) {
        self.field = match self.field {
            ImportField::ExportString => ImportField::Password,
            ImportField::Password => ImportField::ExportString,
        };
    }
}

struct App {
    paths: storage::Paths,
    data: AppData,
    events_tx: mpsc::UnboundedSender<AppEvent>,
    events_rx: mpsc::UnboundedReceiver<AppEvent>,
    transport_cmd_tx: Option<mpsc::UnboundedSender<consumer_transport::TransportCommand>>,
    multi_device_cmd_tx: Option<mpsc::UnboundedSender<md_transport::MultiDeviceCommand>>,
    mode: Mode,
    import: ImportDraft,
    input: String,
    selected_contact: usize,
    status: String,
    next_message_id: u64,
    should_quit: bool,
}

enum AppEvent {
    Transport(consumer_transport::TransportEvent),
    MultiDevice(md_transport::MultiDeviceEvent),
    ServerGroupDiscovered { result: Result<String, String> },
}

pub async fn run(paths: storage::Paths, mut data: AppData) -> Result<()> {
    ensure_system_contact(&mut data);
    let next_message_id = data
        .messages
        .iter()
        .map(|message| message.local_id)
        .max()
        .unwrap_or(0)
        + 1;

    let mode = if data.identity.is_some() {
        Mode::Normal
    } else {
        Mode::Import
    };
    let status = if data.identity.is_some() {
        "Type /help for commands".to_string()
    } else {
        "Import your Threema ID export to start".to_string()
    };

    let (events_tx, events_rx) = mpsc::unbounded_channel();
    let mut app = App {
        paths,
        data,
        events_tx,
        events_rx,
        transport_cmd_tx: None,
        multi_device_cmd_tx: None,
        mode,
        import: ImportDraft::new(),
        input: String::new(),
        selected_contact: 0,
        status,
        next_message_id,
        should_quit: false,
    };
    app.ensure_transport_started();
    app.ensure_multi_device_started();

    let mut terminal = TerminalGuard::enter()?;
    while !app.should_quit {
        app.handle_events()?;
        terminal.terminal.draw(|frame| render(frame, &app))?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                app.handle_key(key)?;
            }
        }
    }

    if let Some(transport_cmd_tx) = app.transport_cmd_tx.take() {
        let _ = transport_cmd_tx.send(consumer_transport::TransportCommand::Shutdown);
    }
    if let Some(multi_device_cmd_tx) = app.multi_device_cmd_tx.take() {
        let _ = multi_device_cmd_tx.send(md_transport::MultiDeviceCommand::Shutdown);
    }
    storage::save(&app.paths, &app.data)?;
    Ok(())
}

impl App {
    fn ensure_transport_started(&mut self) {
        if self.transport_cmd_tx.is_some() {
            return;
        }
        let Some(identity) = self.data.identity.clone() else {
            return;
        };

        let (transport_events_tx, mut transport_events_rx) = mpsc::unbounded_channel();
        let events_tx = self.events_tx.clone();
        tokio::spawn(async move {
            while let Some(event) = transport_events_rx.recv().await {
                if events_tx.send(AppEvent::Transport(event)).is_err() {
                    break;
                }
            }
        });
        self.transport_cmd_tx = Some(consumer_transport::start_session(
            identity,
            self.paths.downloads_dir.clone(),
            transport_events_tx,
        ));
        self.status = "Connecting to Threema".to_string();
    }

    fn restart_transport(&mut self) {
        if let Some(transport_cmd_tx) = self.transport_cmd_tx.take() {
            let _ = transport_cmd_tx.send(consumer_transport::TransportCommand::Shutdown);
        }
        self.ensure_transport_started();
    }

    fn ensure_multi_device_started(&mut self) {
        if self.multi_device_cmd_tx.is_some() {
            return;
        }
        let Some(identity) = self.data.identity.clone() else {
            return;
        };
        let Some(settings) = self.data.multi_device.clone() else {
            return;
        };

        let (multi_device_events_tx, mut multi_device_events_rx) = mpsc::unbounded_channel();
        let events_tx = self.events_tx.clone();
        tokio::spawn(async move {
            while let Some(event) = multi_device_events_rx.recv().await {
                if events_tx.send(AppEvent::MultiDevice(event)).is_err() {
                    break;
                }
            }
        });
        self.multi_device_cmd_tx = Some(md_transport::start_session(
            identity,
            settings,
            multi_device_events_tx,
        ));
        self.status = "Connecting to Threema Multi-Device".to_string();
    }

    fn restart_multi_device(&mut self) {
        if let Some(multi_device_cmd_tx) = self.multi_device_cmd_tx.take() {
            let _ = multi_device_cmd_tx.send(md_transport::MultiDeviceCommand::Shutdown);
        }
        self.ensure_multi_device_started();
    }

    fn handle_events(&mut self) -> Result<()> {
        while let Ok(event) = self.events_rx.try_recv() {
            match event {
                AppEvent::Transport(event) => self.handle_transport_event(event)?,
                AppEvent::MultiDevice(event) => self.handle_multi_device_event(event)?,
                AppEvent::ServerGroupDiscovered { result } => {
                    self.finish_server_group_discovery(result)?
                }
            }
        }
        Ok(())
    }

    fn handle_transport_event(&mut self, event: consumer_transport::TransportEvent) -> Result<()> {
        match event {
            consumer_transport::TransportEvent::Connected { csp_server_group } => {
                if let Some(identity) = self.data.identity.as_mut() {
                    identity.csp_server_group = Some(csp_server_group.clone());
                }
                self.status = format!("Connected to Threema via CSP group {csp_server_group}");
                storage::save(&self.paths, &self.data)?;
            }
            consumer_transport::TransportEvent::Disconnected { reason } => {
                self.transport_cmd_tx = None;
                self.status = format!("Threema connection closed: {reason}");
            }
            consumer_transport::TransportEvent::SendFinished {
                local_id,
                contact_id,
                result,
            } => self.finish_send(local_id, &contact_id, result)?,
            consumer_transport::TransportEvent::IncomingText {
                sender_id,
                sender_public_key_hex,
                message_id,
                text,
                created_at_millis,
            } => {
                let ack_sender_id = sender_id.clone();
                let ack_message_id = message_id.clone();
                let receipt_sender_id = sender_id.clone();
                let receipt_sender_key = Some(sender_public_key_hex.clone());
                self.store_incoming_text(
                    sender_id,
                    sender_public_key_hex,
                    message_id.clone(),
                    text.clone(),
                    created_at_millis,
                )?;
                self.notify_incoming("Threema message", &text);
                self.send_delivery_receipt(
                    receipt_sender_id.clone(),
                    receipt_sender_key.clone(),
                    consumer_transport::ReceiptKind::Received,
                    vec![message_id.clone()],
                );
                self.ack_incoming_message(ack_sender_id, ack_message_id);
            }
            consumer_transport::TransportEvent::IncomingFile {
                sender_id,
                sender_public_key_hex,
                message_id,
                text,
                path: _path,
                created_at_millis,
            } => {
                let ack_sender_id = sender_id.clone();
                let ack_message_id = message_id.clone();
                let receipt_sender_id = sender_id.clone();
                let receipt_sender_key = Some(sender_public_key_hex.clone());
                self.store_incoming_text(
                    sender_id,
                    sender_public_key_hex,
                    message_id.clone(),
                    text.clone(),
                    created_at_millis,
                )?;
                self.notify_incoming("Threema file", &text);
                self.send_delivery_receipt(
                    receipt_sender_id.clone(),
                    receipt_sender_key.clone(),
                    consumer_transport::ReceiptKind::Received,
                    vec![message_id.clone()],
                );
                self.ack_incoming_message(ack_sender_id, ack_message_id);
            }
            consumer_transport::TransportEvent::IncomingReceipt {
                sender_id,
                message_id,
                receipt_type,
                message_ids,
            } => {
                self.apply_incoming_receipt(&sender_id, receipt_type, &message_ids)?;
                self.ack_incoming_message(sender_id, message_id);
            }
            consumer_transport::TransportEvent::IncomingGroupText {
                group_id,
                group_creator_id,
                sender_id,
                sender_public_key_hex,
                message_id,
                text,
                created_at_millis,
            } => {
                let ack_sender_id = sender_id.clone();
                let ack_message_id = message_id.clone();
                self.store_incoming_group_text(
                    group_id,
                    group_creator_id,
                    sender_id,
                    sender_public_key_hex,
                    message_id,
                    text.clone(),
                    created_at_millis,
                )?;
                self.notify_incoming("Threema group message", &text);
                self.ack_incoming_message(ack_sender_id, ack_message_id);
            }
            consumer_transport::TransportEvent::IncomingUnsupported {
                sender_id,
                sender_public_key_hex,
                message_id,
                description,
                created_at_millis,
            } => {
                let ack_sender_id = sender_id.clone();
                let ack_message_id = message_id.clone();
                self.store_incoming_unsupported(
                    sender_id,
                    sender_public_key_hex,
                    message_id,
                    description.clone(),
                    created_at_millis,
                )?;
                self.notify_incoming("Threema message", &description);
                self.ack_incoming_message(ack_sender_id, ack_message_id);
            }
            consumer_transport::TransportEvent::Status(status) => {
                self.status = status;
            }
        }
        Ok(())
    }

    fn handle_multi_device_event(&mut self, event: md_transport::MultiDeviceEvent) -> Result<()> {
        match event {
            md_transport::MultiDeviceEvent::Connected {
                device_id,
                slot_state,
            } => {
                self.status =
                    format!("Connected to Threema Multi-Device as {device_id} ({slot_state})");
            }
            md_transport::MultiDeviceEvent::Disconnected { reason } => {
                self.multi_device_cmd_tx = None;
                self.status = format!("Multi-Device connection closed: {reason}");
            }
            md_transport::MultiDeviceEvent::DevicesInfo { devices } => {
                let text = if devices.is_empty() {
                    "Multi-Device has no other registered devices".to_string()
                } else {
                    format!("Multi-Device devices: {}", devices.join(", "))
                };
                self.status = text.clone();
                self.push_system_message(text);
                storage::save(&self.paths, &self.data)?;
            }
            md_transport::MultiDeviceEvent::ReflectionQueueDry => {
                self.status = "Multi-Device sync is caught up".to_string();
            }
            md_transport::MultiDeviceEvent::RolePromotedToLeader => {
                self.status = "Multi-Device role promoted to leader".to_string();
            }
            md_transport::MultiDeviceEvent::ReflectedMessage(message) => {
                self.store_reflected_message(message)?;
            }
            md_transport::MultiDeviceEvent::ReflectedUpdate(update) => {
                self.apply_reflected_update(update)?;
            }
            md_transport::MultiDeviceEvent::ReflectedInfo { reflect_id, text } => {
                let text = format!("Multi-Device reflected #{reflect_id}: {text}");
                self.status = text.clone();
                self.push_system_message(text);
                storage::save(&self.paths, &self.data)?;
            }
            md_transport::MultiDeviceEvent::Status(status) => {
                self.status = format!("Multi-Device: {status}");
            }
        }
        Ok(())
    }

    fn handle_key(&mut self, key: KeyEvent) -> Result<()> {
        if key.kind != KeyEventKind::Press {
            return Ok(());
        }

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return Ok(());
        }

        match self.mode {
            Mode::Normal => self.handle_normal_key(key),
            Mode::Import => self.handle_import_key(key),
        }
    }

    fn handle_normal_key(&mut self, key: KeyEvent) -> Result<()> {
        match key.code {
            KeyCode::Esc => self.should_quit = true,
            KeyCode::Up => self.select_previous_contact()?,
            KeyCode::Down => self.select_next_contact()?,
            KeyCode::Enter => self.submit_input()?,
            KeyCode::Backspace => {
                self.input.pop();
            }
            KeyCode::Char(ch) => self.input.push(ch),
            _ => {}
        }
        Ok(())
    }

    fn handle_import_key(&mut self, key: KeyEvent) -> Result<()> {
        match key.code {
            KeyCode::Esc => {
                if self.data.identity.is_some() {
                    self.mode = Mode::Normal;
                    self.status = "Import cancelled".to_string();
                }
            }
            KeyCode::Tab | KeyCode::Down => self.import.next_field(),
            KeyCode::Enter => self.save_import()?,
            KeyCode::Backspace => {
                self.import.active_mut().pop();
            }
            KeyCode::Char(ch) => self.import.active_mut().push(ch),
            _ => {}
        }
        Ok(())
    }

    fn submit_input(&mut self) -> Result<()> {
        let input = self.input.trim().to_string();
        self.input.clear();

        if input.is_empty() {
            return Ok(());
        }

        if let Some(command) = input.strip_prefix('/') {
            return self.run_command(command);
        }

        self.queue_local_message(input)
    }

    fn run_command(&mut self, command: &str) -> Result<()> {
        let mut parts = command.split_whitespace();
        let Some(name) = parts.next() else {
            return Ok(());
        };

        match name {
            "import" => {
                self.import = ImportDraft::new();
                self.mode = Mode::Import;
                self.status = "Paste your ID export and password".to_string();
            }
            "contact" => {
                let Some(id) = parts.next() else {
                    self.status = "Usage: /contact THREEMAID Optional Name".to_string();
                    return Ok(());
                };
                let name = parts.collect::<Vec<_>>().join(" ");
                self.upsert_contact(id, name)?;
            }
            "group" => {
                let Some(group_id_hex) = parts.next() else {
                    self.status = "Usage: /group GROUPIDHEX CREATORID Optional Name".to_string();
                    return Ok(());
                };
                let Some(creator_id) = parts.next() else {
                    self.status = "Usage: /group GROUPIDHEX CREATORID Optional Name".to_string();
                    return Ok(());
                };
                let name = parts.collect::<Vec<_>>().join(" ");
                self.upsert_group(group_id_hex, creator_id, name)?;
            }
            "group-member" | "gm" => {
                let Some(id) = parts.next() else {
                    self.status = "Usage: /group-member THREEMAID Optional Name".to_string();
                    return Ok(());
                };
                let name = parts.collect::<Vec<_>>().join(" ");
                self.add_member_to_selected_group(id, name)?;
            }
            "file" | "send-file" => {
                let path = parts.collect::<Vec<_>>().join(" ");
                if path.is_empty() {
                    self.status = "Usage: /file C:\\path\\to\\file".to_string();
                    return Ok(());
                }
                self.queue_local_file(path)?;
            }
            "server-group" => {
                let Some(server_group) = parts.next() else {
                    self.status = "Usage: /server-group HEX".to_string();
                    return Ok(());
                };
                self.set_server_group(server_group)?;
            }
            "discover" | "discover-server-group" => self.discover_server_group()?,
            "help" => self.push_help()?,
            "read" | "mark-read" => self.mark_selected_chat_read_and_send_receipts()?,
            "md-import" | "multi-device-import" => {
                let Some(device_group_key_hex) = parts.next() else {
                    self.status = "Usage: /md-import DGKHEX DEVICEIDHEX Optional Label".to_string();
                    return Ok(());
                };
                let Some(device_id_hex) = parts.next() else {
                    self.status = "Usage: /md-import DGKHEX DEVICEIDHEX Optional Label".to_string();
                    return Ok(());
                };
                let label = parts.collect::<Vec<_>>().join(" ");
                self.import_multi_device_settings(device_group_key_hex, device_id_hex, label)?;
            }
            "md-devices" | "multi-device-devices" => self.request_multi_device_devices(),
            "md-status" | "multi-device-status" => self.show_multi_device_status()?,
            "md-clear" | "multi-device-clear" => self.clear_multi_device_settings()?,
            "quit" | "q" => self.should_quit = true,
            _ => self.status = format!("Unknown command: /{name}"),
        }
        Ok(())
    }

    fn save_import(&mut self) -> Result<()> {
        if self.import.export_string.trim().is_empty() || self.import.password.is_empty() {
            self.status = "ID export and password are required".to_string();
            return Ok(());
        }

        match identity_backup::import_identity_backup(
            &self.import.password,
            &self.import.export_string,
        ) {
            Ok(identity) => {
                let status = format!(
                    "Imported Threema ID {} ({:?})",
                    identity.threema_id, identity.backup_version
                );
                self.data.identity = Some(identity);
                self.mode = Mode::Normal;
                self.import = ImportDraft::new();
                self.push_system_message(status.clone());
                self.status = status;
                storage::save(&self.paths, &self.data)?;
                self.restart_transport();
                self.restart_multi_device();
            }
            Err(error) => {
                self.status = format!("Import failed: {error:#}");
            }
        }
        Ok(())
    }

    fn upsert_contact(&mut self, id: &str, name: String) -> Result<()> {
        let id = id.to_uppercase();
        if !is_threema_id(&id) {
            self.status =
                "Threema IDs are 8 chars: first * / digit / A-Z, rest digit / A-Z".to_string();
            return Ok(());
        }

        if let Some(index) = self
            .data
            .contacts
            .iter()
            .position(|contact| contact.threema_id.eq_ignore_ascii_case(&id))
        {
            self.data.contacts[index].name = name;
            self.selected_contact = index;
            self.status = format!("Updated contact {id}");
        } else {
            self.data.contacts.push(Contact {
                threema_id: id.clone(),
                name,
                public_key_hex: None,
            });
            self.selected_contact = self.data.contacts.len().saturating_sub(1);
            self.status = format!("Added contact {id}");
        }

        storage::save(&self.paths, &self.data)
    }

    fn upsert_group(&mut self, group_id_hex: &str, creator_id: &str, name: String) -> Result<()> {
        let creator_id = creator_id.to_uppercase();
        if !is_threema_id(&creator_id) {
            self.status = "Group creator must be a valid 8-character Threema ID".to_string();
            return Ok(());
        }
        let Some(group_id_hex) = normalize_group_id_hex(group_id_hex) else {
            self.status = "Group ID must be 1-16 hex characters".to_string();
            return Ok(());
        };
        let id = group_conversation_id(&creator_id, &group_id_hex);

        if let Some(index) = self.data.groups.iter().position(|group| group.id == id) {
            if !name.trim().is_empty() {
                self.data.groups[index].name = name;
            }
            self.selected_contact = self.data.contacts.len() + index;
            self.status = format!("Updated group {group_id_hex}");
        } else {
            self.data.groups.push(GroupChat {
                id: id.clone(),
                name,
                creator_id,
                group_id_hex: group_id_hex.clone(),
                members: Vec::new(),
            });
            self.selected_contact = self.data.contacts.len() + self.data.groups.len() - 1;
            self.status = format!("Added group {group_id_hex}");
        }

        storage::save(&self.paths, &self.data)
    }

    fn add_member_to_selected_group(&mut self, id: &str, name: String) -> Result<()> {
        let Some(group_index) = self.selected_group_index() else {
            self.status = "Select a group first, then use /group-member THREEMAID".to_string();
            return Ok(());
        };
        let id = id.to_uppercase();
        if !is_threema_id(&id) {
            self.status =
                "Threema IDs are 8 chars: first * / digit / A-Z, rest digit / A-Z".to_string();
            return Ok(());
        }
        self.upsert_contact(&id, name)?;
        let group = &mut self.data.groups[group_index];
        if !group
            .members
            .iter()
            .any(|member| member.eq_ignore_ascii_case(&id))
        {
            group.members.push(id.clone());
        }
        self.selected_contact = self.data.contacts.len() + group_index;
        self.status = format!("Added {id} to {}", group.display_name());
        storage::save(&self.paths, &self.data)
    }

    fn queue_local_message(&mut self, text: String) -> Result<()> {
        if self.data.identity.is_none() {
            self.status = "Import your ID export first".to_string();
            self.mode = Mode::Import;
            return Ok(());
        }

        if self.chat_count() == 0 {
            self.status = "Add a contact with /contact THREEMAID Name".to_string();
            return Ok(());
        }

        let Some(target) = self.selected_chat() else {
            self.status = "Select a real chat first".to_string();
            return Ok(());
        };
        self.ensure_transport_started();

        let local_id = self.allocate_message_id();
        let conversation_id = target.id().to_string();
        self.data.messages.push(now_message(
            local_id,
            conversation_id.clone(),
            MessageDirection::Outbound,
            text.clone(),
            MessageStatus::Sending,
        ));
        let status_target = target.display_name().to_string();
        let command = match target {
            ChatTarget::Contact(contact) => {
                if contact.threema_id == SYSTEM_CONTACT {
                    self.status = "Select a real contact first".to_string();
                    return Ok(());
                }
                consumer_transport::TransportCommand::SendText(consumer_transport::OutgoingText {
                    local_id,
                    recipient_id: contact.threema_id,
                    recipient_public_key_hex: contact.public_key_hex,
                    text,
                })
            }
            ChatTarget::Group(group) => consumer_transport::TransportCommand::SendGroupText(
                consumer_transport::OutgoingGroupText {
                    local_id,
                    group_conversation_id: group.id,
                    creator_id: group.creator_id,
                    group_id_hex: group.group_id_hex,
                    member_ids: group.members,
                    text,
                },
            ),
        };
        if let Some(transport_cmd_tx) = &self.transport_cmd_tx {
            if transport_cmd_tx.send(command).is_ok() {
                self.status = format!("Queued message to {status_target}");
            } else {
                self.mark_message_failed(local_id, "Threema transport is not running".to_string());
            }
        } else {
            self.mark_message_failed(local_id, "Threema transport is not connected".to_string());
        }
        storage::save(&self.paths, &self.data)
    }

    fn queue_local_file(&mut self, path: String) -> Result<()> {
        if self.data.identity.is_none() {
            self.status = "Import your ID export first".to_string();
            self.mode = Mode::Import;
            return Ok(());
        }

        if self.chat_count() == 0 {
            self.status = "Add a contact with /contact THREEMAID Name".to_string();
            return Ok(());
        }

        let path = std::path::PathBuf::from(path.trim_matches('"'));
        if !path.is_file() {
            self.status = format!("File does not exist: {}", path.display());
            return Ok(());
        }

        let Some(ChatTarget::Contact(contact)) = self.selected_chat() else {
            self.status = "File sending currently supports 1:1 chats only".to_string();
            return Ok(());
        };
        if contact.threema_id == SYSTEM_CONTACT {
            self.status = "Select a real contact first".to_string();
            return Ok(());
        }
        self.ensure_transport_started();

        let local_id = self.allocate_message_id();
        let shown_path = path.display().to_string();
        self.data.messages.push(now_message(
            local_id,
            contact.threema_id.clone(),
            MessageDirection::Outbound,
            format!("Sending file: {shown_path}"),
            MessageStatus::Sending,
        ));
        let command =
            consumer_transport::TransportCommand::SendFile(consumer_transport::OutgoingFile {
                local_id,
                recipient_id: contact.threema_id.clone(),
                recipient_public_key_hex: contact.public_key_hex,
                path,
            });
        if let Some(transport_cmd_tx) = &self.transport_cmd_tx {
            if transport_cmd_tx.send(command).is_ok() {
                self.status = format!("Queued file to {}", contact.threema_id);
            } else {
                self.mark_message_failed(local_id, "Threema transport is not running".to_string());
            }
        } else {
            self.mark_message_failed(local_id, "Threema transport is not connected".to_string());
        }
        storage::save(&self.paths, &self.data)
    }

    fn push_help(&mut self) -> Result<()> {
        let conversation_id = self.selected_conversation_id();
        for line in HELP_LINES {
            self.push_info_message(conversation_id.clone(), *line);
        }
        storage::save(&self.paths, &self.data)
    }

    fn set_server_group(&mut self, server_group: &str) -> Result<()> {
        let normalized = match consumer_transport::normalize_server_group(server_group) {
            Ok(normalized) => normalized,
            Err(error) => {
                self.status = format!("Invalid server group: {error:#}");
                return Ok(());
            }
        };
        let Some(identity) = self.data.identity.as_mut() else {
            self.status = "Import your ID export first".to_string();
            self.mode = Mode::Import;
            return Ok(());
        };
        identity.csp_server_group = Some(normalized.clone());
        self.status = format!("Set CSP server group {normalized}");
        self.push_system_message(format!("Set CSP server group {normalized}"));
        storage::save(&self.paths, &self.data)?;
        self.restart_transport();
        self.restart_multi_device();
        Ok(())
    }

    fn discover_server_group(&mut self) -> Result<()> {
        let Some(identity) = self.data.identity.clone() else {
            self.status = "Import your ID export first".to_string();
            self.mode = Mode::Import;
            return Ok(());
        };
        self.status = "Discovering CSP server group".to_string();
        let events_tx = self.events_tx.clone();
        tokio::spawn(async move {
            let result = consumer_transport::discover_server_group(identity)
                .await
                .map_err(|error| format!("{error:#}"));
            let _ = events_tx.send(AppEvent::ServerGroupDiscovered { result });
        });
        Ok(())
    }

    fn import_multi_device_settings(
        &mut self,
        device_group_key_hex: &str,
        device_id_hex: &str,
        label: String,
    ) -> Result<()> {
        if self.data.identity.is_none() {
            self.status = "Import your ID export first".to_string();
            self.mode = Mode::Import;
            return Ok(());
        }
        let settings = MultiDeviceSettings {
            device_group_key_hex: device_group_key_hex.to_string(),
            device_id_hex: device_id_hex.to_string(),
            label: (!label.trim().is_empty()).then_some(label),
        };
        if let Err(error) = md_transport::validate_settings(&settings) {
            self.status = format!("Invalid Multi-Device settings: {error:#}");
            return Ok(());
        }

        self.data.multi_device = Some(settings);
        self.status = "Stored Multi-Device settings".to_string();
        self.push_system_message("Stored Multi-Device settings");
        storage::save(&self.paths, &self.data)?;
        self.restart_multi_device();
        Ok(())
    }

    fn request_multi_device_devices(&mut self) {
        self.ensure_multi_device_started();
        let Some(multi_device_cmd_tx) = &self.multi_device_cmd_tx else {
            self.status = "Multi-Device is not configured. Use /md-import first".to_string();
            return;
        };
        if multi_device_cmd_tx
            .send(md_transport::MultiDeviceCommand::GetDevicesInfo)
            .is_ok()
        {
            self.status = "Requested Multi-Device device list".to_string();
        } else {
            self.multi_device_cmd_tx = None;
            self.status = "Could not request Multi-Device device list".to_string();
        }
    }

    fn show_multi_device_status(&mut self) -> Result<()> {
        let configured = match &self.data.multi_device {
            Some(settings) => {
                let label = settings.label.as_deref().unwrap_or("3tui");
                format!("configured as {label} ({})", settings.device_id_hex)
            }
            None => "not configured".to_string(),
        };
        let connection = if self.multi_device_cmd_tx.is_some() {
            "running"
        } else {
            "stopped"
        };
        let text = format!("Multi-Device is {configured}; connection is {connection}");
        self.status = text.clone();
        self.push_system_message(text);
        storage::save(&self.paths, &self.data)
    }

    fn clear_multi_device_settings(&mut self) -> Result<()> {
        if let Some(multi_device_cmd_tx) = self.multi_device_cmd_tx.take() {
            let _ = multi_device_cmd_tx.send(md_transport::MultiDeviceCommand::Shutdown);
        }
        self.data.multi_device = None;
        self.status = "Disabled Multi-Device sync".to_string();
        self.push_system_message("Disabled Multi-Device sync");
        storage::save(&self.paths, &self.data)
    }

    fn finish_send(
        &mut self,
        local_id: u64,
        contact_id: &str,
        result: Result<consumer_transport::SendTextOutcome, String>,
    ) -> Result<()> {
        match result {
            Ok(outcome) => {
                if let Some(message) = self
                    .data
                    .messages
                    .iter_mut()
                    .find(|message| message.local_id == local_id)
                {
                    message.status = MessageStatus::Sent;
                    message.transport_message_id = Some(outcome.message_id.clone());
                }
                if let Some(identity) = self.data.identity.as_mut() {
                    identity.csp_server_group = Some(outcome.csp_server_group.clone());
                }
                if let Some(contact) = self
                    .data
                    .contacts
                    .iter_mut()
                    .find(|contact| contact.threema_id == contact_id)
                {
                    contact.public_key_hex = Some(outcome.recipient_public_key_hex);
                }
                self.status = format!(
                    "Sent {} via CSP group {}",
                    outcome.message_id, outcome.csp_server_group
                );
            }
            Err(error) => {
                if let Some(message) = self
                    .data
                    .messages
                    .iter_mut()
                    .find(|message| message.local_id == local_id)
                {
                    message.status = MessageStatus::Failed(error.clone());
                }
                self.status = format!("Send failed: {error}");
            }
        }
        storage::save(&self.paths, &self.data)
    }

    fn mark_message_failed(&mut self, local_id: u64, reason: String) {
        if let Some(message) = self
            .data
            .messages
            .iter_mut()
            .find(|message| message.local_id == local_id)
        {
            message.status = MessageStatus::Failed(reason.clone());
        }
        self.status = format!("Send failed: {reason}");
    }

    fn store_reflected_message(
        &mut self,
        message: md_transport::ReflectedChatMessage,
    ) -> Result<()> {
        if self.data.messages.iter().any(|stored| {
            stored
                .transport_message_id
                .as_ref()
                .is_some_and(|message_id| message_id.eq_ignore_ascii_case(&message.message_id))
                && stored
                    .contact_id
                    .eq_ignore_ascii_case(&message.conversation_id)
        }) {
            self.status = format!(
                "Ignored duplicate Multi-Device message {}",
                message.message_id
            );
            return Ok(());
        }

        let is_group = message.group_creator_id.is_some()
            || message.group_id_hex.is_some()
            || message.conversation_id.starts_with("group:");
        let text = format_chat_message_text(&message.text);
        let (direction, status, text) = match message.direction {
            md_transport::ReflectedDirection::Incoming => {
                if let Some(sender_id) = message.sender_id.as_deref() {
                    self.upsert_reflected_contact(sender_id);
                }
                let text = if is_group {
                    match message.sender_id.as_deref() {
                        Some(sender_id) => format!("{}: {text}", sender_id.to_uppercase()),
                        None => text,
                    }
                } else {
                    text
                };
                (MessageDirection::Inbound, MessageStatus::Received, text)
            }
            md_transport::ReflectedDirection::Outgoing => {
                if !is_group {
                    self.upsert_reflected_contact(&message.conversation_id);
                }
                (MessageDirection::Outbound, MessageStatus::Sent, text)
            }
        };

        if is_group {
            let (creator_id, group_id_hex) = message
                .group_creator_id
                .clone()
                .zip(message.group_id_hex.clone())
                .unwrap_or_else(|| {
                    split_group_conversation_id(&message.conversation_id)
                        .unwrap_or_else(|| ("UNKNOWN".to_string(), "0000000000000000".to_string()))
                });
            self.upsert_reflected_group(
                message.conversation_id.clone(),
                creator_id,
                group_id_hex,
                message.sender_id.clone(),
            );
        } else {
            self.upsert_reflected_contact(&message.conversation_id);
        }

        let local_id = self.allocate_message_id();
        self.data.messages.push(ChatMessage {
            local_id,
            contact_id: message.conversation_id.clone(),
            direction,
            text,
            timestamp: timestamp_from_millis(message.created_at_millis),
            status,
            transport_message_id: Some(message.message_id.clone()),
        });
        self.status = format!("Synced Multi-Device message {}", message.message_id);
        storage::save(&self.paths, &self.data)
    }

    fn apply_reflected_update(
        &mut self,
        update: md_transport::ReflectedMessageUpdate,
    ) -> Result<()> {
        let direction = match update.direction {
            md_transport::ReflectedDirection::Incoming => MessageDirection::Inbound,
            md_transport::ReflectedDirection::Outgoing => MessageDirection::Outbound,
        };
        let status = match update.status {
            md_transport::ReflectedMessageStatus::Sent => MessageStatus::Sent,
            md_transport::ReflectedMessageStatus::Read => MessageStatus::Read,
        };
        let mut updated = 0;
        for message in &mut self.data.messages {
            if message.direction == direction
                && message
                    .contact_id
                    .eq_ignore_ascii_case(&update.conversation_id)
                && message
                    .transport_message_id
                    .as_ref()
                    .is_some_and(|message_id| {
                        update
                            .message_ids
                            .iter()
                            .any(|reflected_id| reflected_id.eq_ignore_ascii_case(message_id))
                    })
            {
                message.status = status.clone();
                updated += 1;
            }
        }
        if updated > 0 {
            self.status = format!("Applied {updated} Multi-Device message update(s)");
        }
        storage::save(&self.paths, &self.data)
    }

    fn store_incoming_text(
        &mut self,
        sender_id: String,
        sender_public_key_hex: String,
        message_id: String,
        text: String,
        created_at_millis: u64,
    ) -> Result<()> {
        if self.data.messages.iter().any(|message| {
            message.contact_id.eq_ignore_ascii_case(&sender_id)
                && message.transport_message_id.as_deref() == Some(message_id.as_str())
        }) {
            self.status = format!("Ignored duplicate incoming message {message_id}");
            return Ok(());
        }

        let contact_id = self.upsert_incoming_contact(sender_id, sender_public_key_hex);
        let local_id = self.allocate_message_id();
        let text = format_chat_message_text(&text);
        self.data.messages.push(ChatMessage {
            local_id,
            contact_id: contact_id.clone(),
            direction: MessageDirection::Inbound,
            text,
            timestamp: timestamp_from_millis(created_at_millis),
            status: MessageStatus::Received,
            transport_message_id: Some(message_id),
        });
        self.status = format!("Received message from {contact_id}");
        storage::save(&self.paths, &self.data)
    }

    fn store_incoming_group_text(
        &mut self,
        group_id: String,
        group_creator_id: String,
        sender_id: String,
        sender_public_key_hex: String,
        message_id: String,
        text: String,
        created_at_millis: u64,
    ) -> Result<()> {
        if self.data.messages.iter().any(|message| {
            message.contact_id == group_id
                && message.transport_message_id.as_deref() == Some(message_id.as_str())
        }) {
            self.status = format!("Ignored duplicate incoming group message {message_id}");
            return Ok(());
        }

        let sender_id = self.upsert_incoming_contact(sender_id, sender_public_key_hex);
        let (creator_id, group_id_hex) =
            split_group_conversation_id(&group_id).unwrap_or_else(|| {
                (
                    group_creator_id.to_uppercase(),
                    "0000000000000000".to_string(),
                )
            });
        self.upsert_incoming_group(
            group_id.clone(),
            creator_id,
            group_id_hex,
            sender_id.clone(),
        );
        let local_id = self.allocate_message_id();
        let text = format_chat_message_text(&text);
        self.data.messages.push(ChatMessage {
            local_id,
            contact_id: group_id.clone(),
            direction: MessageDirection::Inbound,
            text: format!("{sender_id}: {text}"),
            timestamp: timestamp_from_millis(created_at_millis),
            status: MessageStatus::Received,
            transport_message_id: Some(message_id),
        });
        self.status = format!("Received group message from {sender_id}");
        storage::save(&self.paths, &self.data)
    }

    fn store_incoming_unsupported(
        &mut self,
        sender_id: String,
        sender_public_key_hex: String,
        message_id: String,
        description: String,
        created_at_millis: u64,
    ) -> Result<()> {
        if self.data.messages.iter().any(|message| {
            message.contact_id.eq_ignore_ascii_case(&sender_id)
                && message.transport_message_id.as_deref() == Some(message_id.as_str())
        }) {
            self.status = format!("Ignored duplicate incoming message {message_id}");
            return Ok(());
        }

        let contact_id = self.upsert_incoming_contact(sender_id, sender_public_key_hex);
        let local_id = self.allocate_message_id();
        self.data.messages.push(ChatMessage {
            local_id,
            contact_id: contact_id.clone(),
            direction: MessageDirection::Inbound,
            text: format!("Received a message this client cannot display yet: {description}"),
            timestamp: timestamp_from_millis(created_at_millis),
            status: MessageStatus::Received,
            transport_message_id: Some(message_id),
        });
        self.status = format!("Received unsupported message from {contact_id}");
        storage::save(&self.paths, &self.data)
    }

    fn apply_incoming_receipt(
        &mut self,
        sender_id: &str,
        receipt_type: consumer_transport::ReceiptKind,
        message_ids: &[String],
    ) -> Result<()> {
        let new_status = match receipt_type {
            consumer_transport::ReceiptKind::Received => MessageStatus::Delivered,
            consumer_transport::ReceiptKind::Read => MessageStatus::Read,
        };
        let mut updated = 0;
        for message in &mut self.data.messages {
            if message.direction == MessageDirection::Outbound
                && message.contact_id.eq_ignore_ascii_case(sender_id)
                && message
                    .transport_message_id
                    .as_ref()
                    .is_some_and(|message_id| {
                        message_ids
                            .iter()
                            .any(|receipt_id| receipt_id.eq_ignore_ascii_case(message_id))
                    })
            {
                message.status = new_status.clone();
                updated += 1;
            }
        }
        if updated > 0 {
            self.status = format!("Updated {updated} message receipt(s) from {sender_id}");
        }
        storage::save(&self.paths, &self.data)
    }

    fn mark_incoming_read(&mut self, sender_id: &str, message_ids: &[String]) -> Result<()> {
        for message in &mut self.data.messages {
            if message.direction == MessageDirection::Inbound
                && message.contact_id.eq_ignore_ascii_case(sender_id)
                && message
                    .transport_message_id
                    .as_ref()
                    .is_some_and(|message_id| {
                        message_ids
                            .iter()
                            .any(|receipt_id| receipt_id.eq_ignore_ascii_case(message_id))
                    })
            {
                message.status = MessageStatus::Read;
            }
        }
        storage::save(&self.paths, &self.data)
    }

    fn upsert_reflected_contact(&mut self, id: &str) -> String {
        let id = id.to_uppercase();
        if id == "UNKNOWN" || !is_threema_id(&id) {
            return id;
        }
        if let Some(contact) = self
            .data
            .contacts
            .iter()
            .find(|contact| contact.threema_id.eq_ignore_ascii_case(&id))
        {
            return contact.threema_id.clone();
        }

        self.data.contacts.push(Contact {
            threema_id: id.clone(),
            name: String::new(),
            public_key_hex: None,
        });
        id
    }

    fn upsert_reflected_group(
        &mut self,
        id: String,
        creator_id: String,
        group_id_hex: String,
        member_id: Option<String>,
    ) {
        let creator_id = creator_id.to_uppercase();
        let member_id = member_id
            .map(|member| member.to_uppercase())
            .filter(|member| is_threema_id(member));
        if let Some(group) = self.data.groups.iter_mut().find(|group| group.id == id) {
            if let Some(member_id) = member_id {
                if !group
                    .members
                    .iter()
                    .any(|member| member.eq_ignore_ascii_case(&member_id))
                {
                    group.members.push(member_id);
                }
            }
            return;
        }

        self.data.groups.push(GroupChat {
            id,
            name: format!("Group {group_id_hex}"),
            creator_id,
            group_id_hex,
            members: member_id.into_iter().collect(),
        });
    }

    fn upsert_incoming_contact(
        &mut self,
        sender_id: String,
        sender_public_key_hex: String,
    ) -> String {
        let sender_id = sender_id.to_uppercase();
        if let Some(contact) = self
            .data
            .contacts
            .iter_mut()
            .find(|contact| contact.threema_id.eq_ignore_ascii_case(&sender_id))
        {
            contact.public_key_hex = Some(sender_public_key_hex);
            return contact.threema_id.clone();
        }

        self.data.contacts.push(Contact {
            threema_id: sender_id.clone(),
            name: String::new(),
            public_key_hex: Some(sender_public_key_hex),
        });
        sender_id
    }

    fn upsert_incoming_group(
        &mut self,
        id: String,
        creator_id: String,
        group_id_hex: String,
        sender_id: String,
    ) {
        let creator_id = creator_id.to_uppercase();
        let sender_id = sender_id.to_uppercase();
        if let Some(group) = self.data.groups.iter_mut().find(|group| group.id == id) {
            if !group
                .members
                .iter()
                .any(|member| member.eq_ignore_ascii_case(&sender_id))
            {
                group.members.push(sender_id);
            }
            return;
        }

        self.data.groups.push(GroupChat {
            id,
            name: format!("Group {group_id_hex}"),
            creator_id,
            group_id_hex,
            members: vec![sender_id],
        });
    }

    fn send_delivery_receipt(
        &mut self,
        recipient_id: String,
        recipient_public_key_hex: Option<String>,
        receipt_type: consumer_transport::ReceiptKind,
        message_ids: Vec<String>,
    ) {
        let Some(transport_cmd_tx) = &self.transport_cmd_tx else {
            return;
        };
        let _ = transport_cmd_tx.send(consumer_transport::TransportCommand::SendDeliveryReceipt {
            recipient_id,
            recipient_public_key_hex,
            receipt_type,
            message_ids,
        });
    }

    fn ack_incoming_message(&mut self, sender_id: String, message_id: String) {
        let Some(transport_cmd_tx) = &self.transport_cmd_tx else {
            self.status =
                format!("Stored {message_id}, but the Threema transport is not connected");
            return;
        };
        if transport_cmd_tx
            .send(consumer_transport::TransportCommand::AcknowledgeIncoming {
                sender_id,
                message_id: message_id.clone(),
            })
            .is_err()
        {
            self.status = format!("Stored {message_id}, but could not queue acknowledgement");
        }
    }

    fn notify_incoming(&mut self, title: &str, body: &str) {
        let _ = write!(io::stdout(), "\x07");
        let _ = io::stdout().flush();
        spawn_native_notification(title, body);
    }

    fn selected_chat(&self) -> Option<ChatTarget> {
        if let Some(contact) = self.data.contacts.get(self.selected_contact) {
            return Some(ChatTarget::Contact(contact.clone()));
        }
        let group_index = self
            .selected_contact
            .checked_sub(self.data.contacts.len())?;
        self.data
            .groups
            .get(group_index)
            .cloned()
            .map(ChatTarget::Group)
    }

    fn selected_group_index(&self) -> Option<usize> {
        let group_index = self
            .selected_contact
            .checked_sub(self.data.contacts.len())?;
        (group_index < self.data.groups.len()).then_some(group_index)
    }

    fn chat_count(&self) -> usize {
        self.data.contacts.len() + self.data.groups.len()
    }

    fn selected_conversation_id(&self) -> String {
        self.selected_chat()
            .map(|target| target.id().to_string())
            .unwrap_or_else(|| SYSTEM_CONTACT.to_string())
    }

    fn finish_server_group_discovery(&mut self, result: Result<String, String>) -> Result<()> {
        match result {
            Ok(server_group) => {
                if let Some(identity) = self.data.identity.as_mut() {
                    identity.csp_server_group = Some(server_group.clone());
                }
                self.status = format!("Discovered CSP server group {server_group}");
                self.push_system_message(format!("Discovered CSP server group {server_group}"));
                self.restart_transport();
                self.restart_multi_device();
            }
            Err(error) => {
                self.status = format!("Server group discovery failed: {error}");
                self.push_system_message(format!("Server group discovery failed: {error}"));
            }
        }
        storage::save(&self.paths, &self.data)
    }

    fn push_system_message(&mut self, text: impl Into<String>) {
        self.push_info_message(SYSTEM_CONTACT.to_string(), text);
    }

    fn push_info_message(&mut self, contact_id: String, text: impl Into<String>) {
        let local_id = self.allocate_message_id();
        self.data.messages.push(now_message(
            local_id,
            contact_id,
            MessageDirection::System,
            text,
            MessageStatus::Info,
        ));
    }

    fn allocate_message_id(&mut self) -> u64 {
        let id = self.next_message_id;
        self.next_message_id += 1;
        id
    }

    fn mark_selected_chat_read_and_send_receipts(&mut self) -> Result<()> {
        let Some(ChatTarget::Contact(contact)) = self.selected_chat() else {
            return Ok(());
        };
        if contact.threema_id == SYSTEM_CONTACT {
            return Ok(());
        }

        let message_ids = self
            .data
            .messages
            .iter()
            .filter(|message| {
                message.direction == MessageDirection::Inbound
                    && message.contact_id.eq_ignore_ascii_case(&contact.threema_id)
                    && message.status == MessageStatus::Received
            })
            .filter_map(|message| message.transport_message_id.clone())
            .collect::<Vec<_>>();
        if message_ids.is_empty() {
            return Ok(());
        }

        self.mark_incoming_read(&contact.threema_id, &message_ids)?;
        self.send_delivery_receipt(
            contact.threema_id,
            contact.public_key_hex,
            consumer_transport::ReceiptKind::Read,
            message_ids,
        );
        Ok(())
    }

    fn select_previous_contact(&mut self) -> Result<()> {
        if self.chat_count() == 0 {
            return Ok(());
        }
        self.selected_contact = self.selected_contact.saturating_sub(1);
        self.mark_selected_chat_read_and_send_receipts()
    }

    fn select_next_contact(&mut self) -> Result<()> {
        if self.chat_count() == 0 {
            return Ok(());
        }
        self.selected_contact = (self.selected_contact + 1).min(self.chat_count() - 1);
        self.mark_selected_chat_read_and_send_receipts()
    }
}

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode().context("Could not enable terminal raw mode")?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen).context("Could not enter alternate screen")?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend).context("Could not initialize terminal")?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

fn render(frame: &mut Frame<'_>, app: &App) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(8),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .split(frame.area());

    let main = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(30), Constraint::Min(20)])
        .split(outer[0]);

    render_contacts(frame, main[0], app);
    render_chat(frame, main[1], app);
    render_input(frame, outer[1], app);
    render_status(frame, outer[2], app);

    if matches!(app.mode, Mode::Import) {
        render_import(frame, centered_rect(78, 12, frame.area()), app);
    }
}

fn render_contacts(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let items = chat_targets(app)
        .into_iter()
        .enumerate()
        .map(|(index, target)| {
            let selected = index == app.selected_contact;
            let name_style = if selected {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Cyan)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            let id_style = if selected {
                Style::default().fg(Color::Black).bg(Color::Cyan)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            ListItem::new(Line::from(vec![
                Span::styled(target.display_name().to_string(), name_style),
                Span::raw(" "),
                Span::styled(target.subtitle(), id_style),
            ]))
        })
        .collect::<Vec<_>>();

    let title = match &app.data.identity {
        Some(identity) => match identity.csp_server_group.as_deref() {
            Some(server_group) => format!("Contacts {} g{}", identity.threema_id, server_group),
            None => format!("Contacts {}", identity.threema_id),
        },
        None => "Contacts".to_string(),
    };
    let list = List::new(items).block(Block::default().title(title).borders(Borders::ALL));
    frame.render_widget(list, area);
}

fn render_chat(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let selected = app.selected_chat();
    let selected_id = selected
        .as_ref()
        .map(ChatTarget::id)
        .unwrap_or(SYSTEM_CONTACT);

    let mut lines = Vec::new();
    for message in app
        .data
        .messages
        .iter()
        .filter(|message| message.contact_id == selected_id)
    {
        lines.push(message_line(message));
    }

    if lines.is_empty() {
        lines.push(Line::styled(
            "No messages yet. Use /contact ECHOECHO Echo or /import.",
            Style::default().fg(Color::DarkGray),
        ));
    }
    let visible_rows = area.height.saturating_sub(2) as usize;
    if visible_rows > 0 && lines.len() > visible_rows {
        lines = lines.split_off(lines.len() - visible_rows);
    }

    let title = app
        .selected_chat()
        .map(|target| target.display_name().to_string())
        .unwrap_or_else(|| "Chat".to_string());
    let paragraph = Paragraph::new(Text::from(lines))
        .block(Block::default().title(title).borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, area);
}

fn message_line(message: &ChatMessage) -> Line<'static> {
    let time = message.timestamp.format("%H:%M").to_string();
    let (prefix, style) = match message.direction {
        MessageDirection::Inbound => ("<", Style::default().fg(Color::Green)),
        MessageDirection::Outbound => (">", Style::default().fg(Color::Cyan)),
        MessageDirection::System => ("*", Style::default().fg(Color::Yellow)),
    };

    Line::from(vec![
        Span::styled(format!("{time} {prefix} "), style),
        Span::raw(format_chat_message_text(&message.text)),
        Span::styled(
            format!(" [{}]", message.status.label()),
            Style::default().fg(Color::DarkGray),
        ),
    ])
}

fn format_chat_message_text(text: &str) -> String {
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    if let Some(formatted) = format_control_quoted_text(&normalized) {
        return formatted;
    }
    if let Some(formatted) = format_plain_quoted_text(&normalized) {
        return formatted;
    }
    compact_display_text(&normalized)
}

fn format_control_quoted_text(text: &str) -> Option<String> {
    if !text.chars().any(is_quote_separator) {
        return None;
    }

    let parts = text
        .split(is_quote_separator)
        .map(compact_display_text)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if parts.len() < 2 {
        return Some(compact_display_text(text));
    }

    let body = parts.last()?.clone();
    let quote = parts
        .iter()
        .take(parts.len().saturating_sub(1))
        .find(|part| !looks_like_message_id(part))
        .unwrap_or(&parts[0]);
    Some(format!(
        "quote: {} | {}",
        preview_text(quote, 80),
        preview_text(&body, 600)
    ))
}

fn format_plain_quoted_text(text: &str) -> Option<String> {
    let mut quote_lines = Vec::new();
    let mut body_lines = Vec::new();
    let mut in_quote = true;

    for line in text.lines() {
        let trimmed = line.trim();
        if in_quote && trimmed.starts_with('>') {
            quote_lines.push(trimmed.trim_start_matches('>').trim());
        } else {
            in_quote = false;
            if !trimmed.is_empty() {
                body_lines.push(trimmed);
            }
        }
    }

    if quote_lines.is_empty() || body_lines.is_empty() {
        return None;
    }

    Some(format!(
        "quote: {} | {}",
        preview_text(&compact_display_text(&quote_lines.join(" ")), 80),
        compact_display_text(&body_lines.join(" "))
    ))
}

fn compact_display_text(text: &str) -> String {
    text.chars()
        .map(|character| {
            if is_quote_separator(character)
                || (character.is_control() && character != '\t')
                || character == '\n'
            {
                ' '
            } else {
                character
            }
        })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_quote_separator(character: char) -> bool {
    matches!(
        character,
        '\0' | '\u{001c}' | '\u{001d}' | '\u{001e}' | '\u{001f}'
    )
}

fn looks_like_message_id(text: &str) -> bool {
    matches!(text.len(), 16 | 32) && text.chars().all(|character| character.is_ascii_hexdigit())
}

fn preview_text(text: &str, max_chars: usize) -> String {
    let mut preview = String::new();
    for (index, character) in text.chars().enumerate() {
        if index >= max_chars {
            preview.push_str("...");
            break;
        }
        preview.push(character);
    }
    preview
}

fn render_input(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let title = if matches!(app.mode, Mode::Normal) {
        "Message"
    } else {
        "Message (import open)"
    };
    let input = Paragraph::new(app.input.as_str())
        .block(Block::default().title(title).borders(Borders::ALL));
    frame.render_widget(input, area);
}

fn render_status(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let status = Paragraph::new(app.status.as_str())
        .style(Style::default().fg(Color::DarkGray))
        .alignment(Alignment::Left);
    frame.render_widget(status, area);
}

fn chat_targets(app: &App) -> Vec<ChatTarget> {
    app.data
        .contacts
        .iter()
        .cloned()
        .map(ChatTarget::Contact)
        .chain(app.data.groups.iter().cloned().map(ChatTarget::Group))
        .collect()
}

fn render_import(frame: &mut Frame<'_>, area: Rect, app: &App) {
    frame.render_widget(Clear, area);
    frame.render_widget(
        Block::default()
            .title("Import Threema ID Export")
            .borders(Borders::ALL)
            .style(Style::default().bg(Color::Black)),
        area,
    );

    let inner = Rect {
        x: area.x + 2,
        y: area.y + 2,
        width: area.width.saturating_sub(4),
        height: area.height.saturating_sub(4),
    };
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(3),
            Constraint::Length(2),
            Constraint::Length(1),
        ])
        .split(inner);

    frame.render_widget(
        Paragraph::new("Paste the 80-character ID export, then Tab to password. Enter imports.")
            .style(Style::default().fg(Color::DarkGray)),
        rows[0],
    );
    render_import_field(
        frame,
        rows[1],
        "ID export",
        &app.import.export_string,
        matches!(app.import.field, ImportField::ExportString),
        false,
    );
    render_import_field(
        frame,
        rows[2],
        "Password",
        &app.import.password,
        matches!(app.import.field, ImportField::Password),
        true,
    );
}

fn render_import_field(
    frame: &mut Frame<'_>,
    area: Rect,
    label: &'static str,
    value: &str,
    selected: bool,
    masked: bool,
) {
    let style = if selected {
        Style::default().fg(Color::Black).bg(Color::Cyan)
    } else {
        Style::default().fg(Color::White)
    };
    let shown = if masked && !value.is_empty() {
        "*".repeat(value.chars().count().min(24))
    } else if value.len() > area.width.saturating_sub(14) as usize {
        format!(
            "...{}",
            &value[value
                .len()
                .saturating_sub(area.width.saturating_sub(17) as usize)..]
        )
    } else {
        value.to_string()
    };
    frame.render_widget(
        Paragraph::new(format!("{label}: {shown}")).style(style),
        area,
    );
}

fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let width = width.min(area.width.saturating_sub(2));
    let height = height.min(area.height.saturating_sub(2));
    Rect {
        x: area.x + (area.width.saturating_sub(width)) / 2,
        y: area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    }
}

fn timestamp_from_millis(timestamp_millis: u64) -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp_millis(timestamp_millis.min(i64::MAX as u64) as i64)
        .unwrap_or_else(Utc::now)
}

#[cfg(test)]
mod tests {
    use super::format_chat_message_text;

    #[test]
    fn formats_control_quoted_message_inline() {
        let text = "0123456789abcdef\u{001e}quoted text\u{001e}reply text";
        assert_eq!(
            format_chat_message_text(text),
            "quote: quoted text | reply text"
        );
    }

    #[test]
    fn formats_plain_quoted_message_inline() {
        let text = "> quoted text\nreply text";
        assert_eq!(
            format_chat_message_text(text),
            "quote: quoted text | reply text"
        );
    }
}

fn normalize_group_id_hex(group_id_hex: &str) -> Option<String> {
    let group_id_hex = group_id_hex
        .trim()
        .trim_start_matches("0x")
        .to_ascii_lowercase();
    if group_id_hex.is_empty()
        || group_id_hex.len() > 16
        || !group_id_hex.as_bytes().iter().all(u8::is_ascii_hexdigit)
    {
        return None;
    }
    Some(format!("{:0>16}", group_id_hex))
}

fn group_conversation_id(creator_id: &str, group_id_hex: &str) -> String {
    format!("group:{}:{}", creator_id.to_uppercase(), group_id_hex)
}

fn split_group_conversation_id(id: &str) -> Option<(String, String)> {
    let mut parts = id.split(':');
    if parts.next()? != "group" {
        return None;
    }
    Some((parts.next()?.to_uppercase(), parts.next()?.to_string()))
}

fn spawn_native_notification(title: &str, body: &str) {
    #[cfg(target_os = "windows")]
    {
        let title = powershell_quote(title);
        let body = powershell_quote(body);
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing; $n=New-Object System.Windows.Forms.NotifyIcon; $n.Icon=[System.Drawing.SystemIcons]::Information; $n.BalloonTipTitle={title}; $n.BalloonTipText={body}; $n.Visible=$true; $n.ShowBalloonTip(5000); Start-Sleep -Milliseconds 5500; $n.Dispose()"
        );
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
            .spawn();
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = Command::new("notify-send").args([title, body]).spawn();
    }
}

#[cfg(target_os = "windows")]
fn powershell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn ensure_system_contact(data: &mut AppData) {
    if data
        .contacts
        .iter()
        .any(|contact| contact.threema_id == SYSTEM_CONTACT)
    {
        return;
    }
    data.contacts.insert(
        0,
        Contact {
            threema_id: SYSTEM_CONTACT.to_string(),
            name: "System".to_string(),
            public_key_hex: None,
        },
    );
}

fn is_threema_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.len() != 8 {
        return false;
    }
    let valid_first =
        bytes[0] == b'*' || bytes[0].is_ascii_digit() || bytes[0].is_ascii_uppercase();
    let valid_rest = bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase());
    valid_first && valid_rest
}
