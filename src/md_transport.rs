use std::str;

use anyhow::{Context, Result, anyhow, bail};
use data_encoding::HEXLOWER;
use futures_util::{SinkExt as _, TryStreamExt as _};
use libthreema::{
    common::{
        ChatServerGroup, ClientInfo, D2xDeviceId, MessageId, ThreemaId,
        config::{Config, ConfigEnvironment},
        keys::DeviceGroupKey,
    },
    d2m::{
        D2mContext, D2mProtocol, D2mStateUpdate,
        payload::{IncomingPayload, OutgoingPayload, ReflectedAck},
    },
    protobuf::{self, common::CspE2eMessageType},
};
use prost::Message as _;
use serde_json::Value;
use tokio::{
    net::TcpStream,
    sync::mpsc,
    time::{Duration, sleep},
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::protocol::{CloseFrame, Message, frame::coding::CloseCode},
};

use crate::{app::MultiDeviceSettings, identity_backup::ImportedIdentity};

const RECONNECT_DELAY: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub enum MultiDeviceCommand {
    GetDevicesInfo,
    Shutdown,
}

#[derive(Debug, Clone, Copy)]
pub enum ReflectedDirection {
    Incoming,
    Outgoing,
}

#[derive(Debug, Clone)]
pub struct ReflectedChatMessage {
    pub direction: ReflectedDirection,
    pub conversation_id: String,
    pub sender_id: Option<String>,
    pub group_creator_id: Option<String>,
    pub group_id_hex: Option<String>,
    pub message_id: String,
    pub text: String,
    pub created_at_millis: u64,
}

#[derive(Debug, Clone)]
pub struct ReflectedMessageUpdate {
    pub direction: ReflectedDirection,
    pub conversation_id: String,
    pub message_ids: Vec<String>,
    pub status: ReflectedMessageStatus,
}

#[derive(Debug, Clone, Copy)]
pub enum ReflectedMessageStatus {
    Sent,
    Read,
}

#[derive(Debug, Clone)]
pub enum MultiDeviceEvent {
    Connected {
        device_id: String,
        slot_state: String,
    },
    Disconnected {
        reason: String,
    },
    DevicesInfo {
        devices: Vec<String>,
    },
    ReflectionQueueDry,
    RolePromotedToLeader,
    ReflectedMessage(ReflectedChatMessage),
    ReflectedUpdate(ReflectedMessageUpdate),
    ReflectedInfo {
        reflect_id: u32,
        text: String,
    },
    Status(String),
}

pub fn start_session(
    identity: ImportedIdentity,
    settings: MultiDeviceSettings,
    events_tx: mpsc::UnboundedSender<MultiDeviceEvent>,
) -> mpsc::UnboundedSender<MultiDeviceCommand> {
    let (commands_tx, commands_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        run_reconnecting_session(identity, settings, commands_rx, events_tx).await;
    });
    commands_tx
}

pub fn validate_settings(settings: &MultiDeviceSettings) -> Result<()> {
    decode_fixed_hex::<32>(&settings.device_group_key_hex, "device group key")?;
    parse_device_id(&settings.device_id_hex)?;
    Ok(())
}

async fn run_reconnecting_session(
    identity: ImportedIdentity,
    settings: MultiDeviceSettings,
    mut commands_rx: mpsc::UnboundedReceiver<MultiDeviceCommand>,
    events_tx: mpsc::UnboundedSender<MultiDeviceEvent>,
) {
    loop {
        match run_session(&identity, &settings, &mut commands_rx, &events_tx).await {
            Ok(SessionExit::Shutdown) => return,
            Ok(SessionExit::Disconnected(reason)) => {
                let _ = events_tx.send(MultiDeviceEvent::Disconnected { reason });
            }
            Err(error) => {
                let _ = events_tx.send(MultiDeviceEvent::Disconnected {
                    reason: format!("{error:#}"),
                });
            }
        }

        if commands_rx.is_closed() {
            return;
        }
        sleep(RECONNECT_DELAY).await;
    }
}

enum SessionExit {
    Shutdown,
    Disconnected(String),
}

async fn run_session(
    identity: &ImportedIdentity,
    settings: &MultiDeviceSettings,
    commands_rx: &mut mpsc::UnboundedReceiver<MultiDeviceCommand>,
    events_tx: &mpsc::UnboundedSender<MultiDeviceEvent>,
) -> Result<SessionExit> {
    let device_group_key_bytes =
        decode_fixed_hex::<32>(&settings.device_group_key_hex, "device group key")?;
    let context = build_context(identity, settings, device_group_key_bytes)?;
    let mut runner = D2mRunner::connect(context).await?;
    let slot_state = runner.run_handshake_flow().await?;
    let device_id = normalize_device_id_hex(&settings.device_id_hex)?;
    let _ = events_tx.send(MultiDeviceEvent::Connected {
        device_id,
        slot_state,
    });

    runner
        .send_payload(OutgoingPayload::GetDevicesInfo)
        .await
        .context("Could not request multi-device device list")?;

    let device_group_key = DeviceGroupKey::from(device_group_key_bytes);
    loop {
        let maybe_instruction = tokio::select! {
            incoming = runner.receive() => {
                match incoming {
                    Ok(datagram) => {
                        runner.protocol.add_datagrams(vec![datagram])?;
                        runner.protocol.poll()?
                    }
                    Err(error) => return Ok(SessionExit::Disconnected(format!("{error:#}"))),
                }
            }
            command = commands_rx.recv() => {
                match command {
                    Some(MultiDeviceCommand::GetDevicesInfo) => {
                        Some(runner.protocol.create_payload(OutgoingPayload::GetDevicesInfo)?)
                    }
                    Some(MultiDeviceCommand::Shutdown) | None => {
                        let _ = runner.shutdown().await;
                        return Ok(SessionExit::Shutdown);
                    }
                }
            }
        };

        let Some(instruction) = maybe_instruction else {
            continue;
        };
        if let Some(state_update) = instruction.state_update {
            let _ = events_tx.send(MultiDeviceEvent::Status(format!(
                "Unexpected D2M state update after handshake: {state_update:?}"
            )));
        }
        if let Some(incoming_payload) = instruction.incoming_payload {
            handle_payload(incoming_payload, &device_group_key, &mut runner, events_tx).await?;
        }
        if let Some(datagram) = instruction.outgoing_datagram {
            runner.send(datagram.0).await?;
        }
    }
}

fn build_context(
    identity: &ImportedIdentity,
    settings: &MultiDeviceSettings,
    device_group_key_bytes: [u8; 32],
) -> Result<D2mContext> {
    let config = Config::from(ConfigEnvironment::Production);
    let multi_device = config
        .multi_device
        .context("Production config does not include multi-device endpoints")?;
    let csp_server_group = identity
        .csp_server_group
        .as_deref()
        .map(parse_server_group)
        .transpose()?
        .unwrap_or(ChatServerGroup(0));
    Ok(D2mContext {
        mediator_server_url: multi_device.mediator_server_url,
        device_group_key: DeviceGroupKey::from(device_group_key_bytes),
        csp_server_group,
        device_id: parse_device_id(&settings.device_id_hex)?,
        device_slots_exhausted_policy:
            protobuf::d2m::client_hello::DeviceSlotsExhaustedPolicy::Reject,
        device_slot_expiration_policy: protobuf::d2m::DeviceSlotExpirationPolicy::Persistent,
        expected_device_slot_state: protobuf::d2m::DeviceSlotState::Existing,
        client_info: ClientInfo::Desktop {
            version: env!("CARGO_PKG_VERSION").to_string(),
            locale: "en/US".to_string(),
            renderer_name: "ratatui".to_string(),
            renderer_version: env!("CARGO_PKG_VERSION").to_string(),
            os_name: std::env::consts::OS.to_string(),
            os_architecture: std::env::consts::ARCH.to_string(),
        },
        device_label: settings.label.clone().or_else(|| Some("3tui".to_string())),
    })
}

struct D2mRunner {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    protocol: D2mProtocol,
}

impl D2mRunner {
    async fn connect(context: D2mContext) -> Result<Self> {
        let (protocol, url) = D2mProtocol::new(context);
        let (stream, response) = connect_async(url).await?;
        if response.status().as_u16() != 101 {
            bail!("D2M server returned {}", response.status());
        }
        Ok(Self { stream, protocol })
    }

    async fn run_handshake_flow(&mut self) -> Result<String> {
        loop {
            let datagram = self.receive().await?;
            self.protocol.add_datagrams(vec![datagram])?;
            let Some(instruction) = self.protocol.poll()? else {
                continue;
            };
            if let Some(incoming_payload) = instruction.incoming_payload {
                bail!("Unexpected D2M payload during handshake: {incoming_payload:?}");
            }
            if let Some(datagram) = instruction.outgoing_datagram {
                self.send(datagram.0).await?;
            }
            if let Some(D2mStateUpdate::PostHandshake(server_info)) = instruction.state_update {
                let state = server_info
                    .device_slot_state
                    .as_ref()
                    .map(|state| format!("{state:?}"))
                    .unwrap_or_else(|| "unknown".to_string());
                return Ok(state);
            }
        }
    }

    async fn send_payload(&mut self, payload: OutgoingPayload) -> Result<()> {
        let instruction = self.protocol.create_payload(payload)?;
        if let Some(datagram) = instruction.outgoing_datagram {
            self.send(datagram.0).await?;
        }
        Ok(())
    }

    async fn send(&mut self, datagram: Vec<u8>) -> Result<()> {
        self.stream.send(Message::Binary(datagram.into())).await?;
        Ok(())
    }

    async fn receive(&mut self) -> Result<Vec<u8>> {
        loop {
            let message = self
                .stream
                .try_next()
                .await?
                .ok_or_else(|| anyhow!("D2M websocket closed"))?;
            match message {
                Message::Binary(bytes) => return Ok(bytes.to_vec()),
                Message::Ping(bytes) => self.stream.send(Message::Pong(bytes)).await?,
                Message::Pong(_) => {}
                Message::Close(frame) => bail!("D2M websocket closed: {frame:?}"),
                Message::Text(text) => bail!("Unexpected D2M text frame: {text}"),
                Message::Frame(_) => bail!("Unexpected raw D2M frame"),
            }
        }
    }

    async fn shutdown(mut self) -> Result<()> {
        self.stream
            .close(Some(CloseFrame {
                code: CloseCode::Normal,
                reason: "bye".into(),
            }))
            .await?;
        Ok(())
    }
}

async fn handle_payload(
    payload: IncomingPayload,
    device_group_key: &DeviceGroupKey,
    runner: &mut D2mRunner,
    events_tx: &mpsc::UnboundedSender<MultiDeviceEvent>,
) -> Result<()> {
    match payload {
        IncomingPayload::ReflectionQueueDry => {
            let _ = events_tx.send(MultiDeviceEvent::ReflectionQueueDry);
        }
        IncomingPayload::RolePromotedToLeader => {
            let _ = events_tx.send(MultiDeviceEvent::RolePromotedToLeader);
        }
        IncomingPayload::DevicesInfo(devices_info) => {
            let devices = devices_info
                .0
                .keys()
                .map(|device_id| device_id.to_string())
                .collect();
            let _ = events_tx.send(MultiDeviceEvent::DevicesInfo { devices });
        }
        IncomingPayload::ReflectAck(ack) => {
            let _ = events_tx.send(MultiDeviceEvent::Status(format!(
                "D2M reflected payload {} stored at {}",
                ack.reflect_id, ack.timestamp
            )));
        }
        IncomingPayload::Reflected(reflected) => {
            match decode_reflected_payload(device_group_key, &reflected) {
                Ok(decoded) => {
                    let _ = events_tx.send(decoded);
                }
                Err(error) => {
                    let _ = events_tx.send(MultiDeviceEvent::ReflectedInfo {
                        reflect_id: reflected.reflect_id,
                        text: format!("Could not decode reflected D2D envelope: {error:#}"),
                    });
                }
            }
            runner
                .send_payload(OutgoingPayload::ReflectedAck(ReflectedAck {
                    reflect_id: reflected.reflect_id,
                }))
                .await?;
        }
        IncomingPayload::Proxy(bytes) => {
            let _ = events_tx.send(MultiDeviceEvent::Status(format!(
                "D2M proxied CSP payload ({} bytes)",
                bytes.len()
            )));
        }
        IncomingPayload::BeginTransactionAck => {
            let _ = events_tx.send(MultiDeviceEvent::Status(
                "D2M transaction started".to_string(),
            ));
        }
        IncomingPayload::CommitTransactionAck => {
            let _ = events_tx.send(MultiDeviceEvent::Status(
                "D2M transaction committed".to_string(),
            ));
        }
        IncomingPayload::TransactionRejected(rejected) => {
            let _ = events_tx.send(MultiDeviceEvent::Status(format!(
                "D2M transaction rejected by device {}",
                rejected.device_id
            )));
        }
        IncomingPayload::TransactionEnded(ended) => {
            let _ = events_tx.send(MultiDeviceEvent::Status(format!(
                "D2M transaction ended for device {}",
                ended.device_id
            )));
        }
        IncomingPayload::DropDeviceAck(device_id) => {
            let _ = events_tx.send(MultiDeviceEvent::Status(format!(
                "D2M dropped device {device_id}"
            )));
        }
        IncomingPayload::UnknownPayload {
            payload_type,
            length,
        } => {
            let _ = events_tx.send(MultiDeviceEvent::Status(format!(
                "Unknown D2M payload 0x{payload_type:02x} ({length} bytes)"
            )));
        }
    }
    Ok(())
}

fn decode_reflected_payload(
    device_group_key: &DeviceGroupKey,
    reflected: &libthreema::d2m::payload::Reflected,
) -> Result<MultiDeviceEvent> {
    let envelope_bytes = device_group_key
        .decrypt_reflected_envelope(&reflected.envelope)
        .context("DGRK decrypt failed")?;
    let envelope = protobuf::d2d::Envelope::decode(envelope_bytes.as_slice())
        .context("D2D envelope decode failed")?;
    let reflect_id = reflected.reflect_id;
    match envelope.content {
        Some(protobuf::d2d::envelope::Content::IncomingMessage(message)) => Ok(
            MultiDeviceEvent::ReflectedMessage(decode_incoming_message(message)?),
        ),
        Some(protobuf::d2d::envelope::Content::OutgoingMessage(message)) => Ok(
            MultiDeviceEvent::ReflectedMessage(decode_outgoing_message(message)?),
        ),
        Some(protobuf::d2d::envelope::Content::IncomingMessageUpdate(update)) => Ok(
            MultiDeviceEvent::ReflectedUpdate(decode_incoming_update(update)?),
        ),
        Some(protobuf::d2d::envelope::Content::OutgoingMessageUpdate(update)) => Ok(
            MultiDeviceEvent::ReflectedUpdate(decode_outgoing_update(update)?),
        ),
        Some(protobuf::d2d::envelope::Content::ContactSync(sync)) => {
            Ok(MultiDeviceEvent::ReflectedInfo {
                reflect_id,
                text: format!("Contact sync update ({})", contact_sync_action(&sync)),
            })
        }
        Some(protobuf::d2d::envelope::Content::GroupSync(sync)) => {
            Ok(MultiDeviceEvent::ReflectedInfo {
                reflect_id,
                text: format!("Group sync update ({})", group_sync_action(&sync)),
            })
        }
        Some(protobuf::d2d::envelope::Content::UserProfileSync(_)) => {
            Ok(MultiDeviceEvent::ReflectedInfo {
                reflect_id,
                text: "User profile sync update".to_string(),
            })
        }
        Some(protobuf::d2d::envelope::Content::SettingsSync(_)) => {
            Ok(MultiDeviceEvent::ReflectedInfo {
                reflect_id,
                text: "Settings sync update".to_string(),
            })
        }
        Some(protobuf::d2d::envelope::Content::DistributionListSync(sync)) => {
            Ok(MultiDeviceEvent::ReflectedInfo {
                reflect_id,
                text: format!(
                    "Distribution list sync update ({})",
                    distribution_list_sync_action(&sync)
                ),
            })
        }
        Some(protobuf::d2d::envelope::Content::MdmParameterSync(_)) => {
            Ok(MultiDeviceEvent::ReflectedInfo {
                reflect_id,
                text: "MDM parameter sync update".to_string(),
            })
        }
        None => Ok(MultiDeviceEvent::ReflectedInfo {
            reflect_id,
            text: "Empty reflected D2D envelope".to_string(),
        }),
    }
}

fn contact_sync_action(sync: &protobuf::d2d::ContactSync) -> &'static str {
    match sync.action.as_ref() {
        Some(protobuf::d2d::contact_sync::Action::Create(_)) => "created",
        Some(protobuf::d2d::contact_sync::Action::Update(_)) => "updated",
        None => "empty",
    }
}

fn group_sync_action(sync: &protobuf::d2d::GroupSync) -> &'static str {
    match sync.action.as_ref() {
        Some(protobuf::d2d::group_sync::Action::Create(_)) => "created",
        Some(protobuf::d2d::group_sync::Action::Update(_)) => "updated",
        Some(protobuf::d2d::group_sync::Action::Delete(_)) => "deleted",
        None => "empty",
    }
}

fn distribution_list_sync_action(sync: &protobuf::d2d::DistributionListSync) -> &'static str {
    match sync.action.as_ref() {
        Some(protobuf::d2d::distribution_list_sync::Action::Create(_)) => "created",
        Some(protobuf::d2d::distribution_list_sync::Action::Update(_)) => "updated",
        Some(protobuf::d2d::distribution_list_sync::Action::Delete(_)) => "deleted",
        None => "empty",
    }
}

fn decode_incoming_message(
    message: protobuf::d2d::IncomingMessage,
) -> Result<ReflectedChatMessage> {
    let message_type = csp_type(message.r#type)?;
    let decoded = decode_reflected_body(message_type, &message.body)?;
    let (conversation_id, group_creator_id, group_id_hex) = match decoded.group {
        Some(group) => (
            group.conversation_id,
            Some(group.creator_id),
            Some(group.group_id_hex),
        ),
        None => (message.sender_identity.clone(), None, None),
    };
    Ok(ReflectedChatMessage {
        direction: ReflectedDirection::Incoming,
        conversation_id,
        sender_id: Some(message.sender_identity),
        group_creator_id,
        group_id_hex,
        message_id: MessageId(message.message_id).to_string(),
        text: decoded.text,
        created_at_millis: message.created_at,
    })
}

fn decode_outgoing_message(
    message: protobuf::d2d::OutgoingMessage,
) -> Result<ReflectedChatMessage> {
    let message_type = csp_type(message.r#type)?;
    let decoded = decode_reflected_body(message_type, &message.body)?;
    let (conversation_id, group_creator_id, group_id_hex) = match decoded.group {
        Some(group) => (
            group.conversation_id,
            Some(group.creator_id),
            Some(group.group_id_hex),
        ),
        None => (
            conversation_id_string(message.conversation.as_ref())
                .unwrap_or_else(|| "unknown".to_string()),
            None,
            None,
        ),
    };
    Ok(ReflectedChatMessage {
        direction: ReflectedDirection::Outgoing,
        conversation_id,
        sender_id: None,
        group_creator_id,
        group_id_hex,
        message_id: MessageId(message.message_id).to_string(),
        text: decoded.text,
        created_at_millis: message.created_at,
    })
}

fn decode_incoming_update(
    update: protobuf::d2d::IncomingMessageUpdate,
) -> Result<ReflectedMessageUpdate> {
    let mut conversation_id = None;
    let mut message_ids = Vec::new();
    for item in update.updates {
        if conversation_id.is_none() {
            conversation_id = conversation_id_string(item.conversation.as_ref());
        }
        if matches!(
            item.update,
            Some(protobuf::d2d::incoming_message_update::update::Update::Read(_))
        ) {
            message_ids.push(MessageId(item.message_id).to_string());
        }
    }
    Ok(ReflectedMessageUpdate {
        direction: ReflectedDirection::Incoming,
        conversation_id: conversation_id.unwrap_or_else(|| "unknown".to_string()),
        message_ids,
        status: ReflectedMessageStatus::Read,
    })
}

fn decode_outgoing_update(
    update: protobuf::d2d::OutgoingMessageUpdate,
) -> Result<ReflectedMessageUpdate> {
    let mut conversation_id = None;
    let mut message_ids = Vec::new();
    for item in update.updates {
        if conversation_id.is_none() {
            conversation_id = conversation_id_string(item.conversation.as_ref());
        }
        if matches!(
            item.update,
            Some(protobuf::d2d::outgoing_message_update::update::Update::Sent(_))
        ) {
            message_ids.push(MessageId(item.message_id).to_string());
        }
    }
    Ok(ReflectedMessageUpdate {
        direction: ReflectedDirection::Outgoing,
        conversation_id: conversation_id.unwrap_or_else(|| "unknown".to_string()),
        message_ids,
        status: ReflectedMessageStatus::Sent,
    })
}

struct DecodedBody {
    text: String,
    group: Option<DecodedGroup>,
}

struct DecodedGroup {
    conversation_id: String,
    creator_id: String,
    group_id_hex: String,
}

fn decode_reflected_body(message_type: CspE2eMessageType, body: &[u8]) -> Result<DecodedBody> {
    match message_type {
        CspE2eMessageType::Text => Ok(DecodedBody {
            text: decode_utf8(body, "text message")?.to_string(),
            group: None,
        }),
        CspE2eMessageType::File => Ok(DecodedBody {
            text: describe_file_descriptor(body, "file")?,
            group: None,
        }),
        CspE2eMessageType::Location => Ok(DecodedBody {
            text: format!(
                "Shared location: {}",
                compact_text(decode_utf8(body, "location")?)
            ),
            group: None,
        }),
        CspE2eMessageType::GroupText => {
            let (group, text_body) = decode_group_body(body)?;
            Ok(DecodedBody {
                text: decode_utf8(text_body, "group text message")?.to_string(),
                group: Some(group),
            })
        }
        CspE2eMessageType::GroupFile => {
            let (group, descriptor_body) = decode_group_body(body)?;
            Ok(DecodedBody {
                text: describe_file_descriptor(descriptor_body, "group file")?,
                group: Some(group),
            })
        }
        CspE2eMessageType::GroupLocation => {
            let (group, location_body) = decode_group_body(body)?;
            Ok(DecodedBody {
                text: format!(
                    "Shared location: {}",
                    compact_text(decode_utf8(location_body, "group location")?)
                ),
                group: Some(group),
            })
        }
        CspE2eMessageType::DeliveryReceipt => Ok(DecodedBody {
            text: "Delivery receipt".to_string(),
            group: None,
        }),
        CspE2eMessageType::Reaction | CspE2eMessageType::GroupReaction => Ok(DecodedBody {
            text: "Reaction update".to_string(),
            group: None,
        }),
        CspE2eMessageType::EditMessage | CspE2eMessageType::GroupEditMessage => Ok(DecodedBody {
            text: "Message edit update".to_string(),
            group: None,
        }),
        CspE2eMessageType::DeleteMessage | CspE2eMessageType::GroupDeleteMessage => {
            Ok(DecodedBody {
                text: "Message delete update".to_string(),
                group: None,
            })
        }
        other => Ok(DecodedBody {
            text: format!("Reflected {other:?} message"),
            group: None,
        }),
    }
}

fn decode_group_body(body: &[u8]) -> Result<(DecodedGroup, &[u8])> {
    if body.len() < ThreemaId::LENGTH + 8 {
        bail!("group body is missing its group member header");
    }
    let creator = ThreemaId::try_from(&body[..ThreemaId::LENGTH])
        .context("Invalid group creator in reflected body")?;
    let mut group_id_bytes = [0_u8; 8];
    group_id_bytes.copy_from_slice(&body[ThreemaId::LENGTH..ThreemaId::LENGTH + 8]);
    let group_id = u64::from_le_bytes(group_id_bytes);
    let group_id_hex = format!("{group_id:016x}");
    let creator_id = creator.to_string().to_uppercase();
    Ok((
        DecodedGroup {
            conversation_id: format!("group:{creator_id}:{group_id_hex}"),
            creator_id,
            group_id_hex,
        },
        &body[ThreemaId::LENGTH + 8..],
    ))
}

fn describe_file_descriptor(body: &[u8], label: &str) -> Result<String> {
    let descriptor = decode_utf8(body, "file descriptor")?;
    let parsed = serde_json::from_str::<Value>(descriptor).ok();
    let filename = parsed
        .as_ref()
        .and_then(|value| value.get("n"))
        .and_then(Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .unwrap_or(label);
    let mime = parsed
        .as_ref()
        .and_then(|value| value.get("m"))
        .and_then(Value::as_str)
        .unwrap_or("application/octet-stream");
    Ok(format!("Reflected {label}: {filename} ({mime})"))
}

fn conversation_id_string(conversation: Option<&protobuf::d2d::ConversationId>) -> Option<String> {
    match conversation?.id.as_ref()? {
        protobuf::d2d::conversation_id::Id::Contact(identity) => Some(identity.to_uppercase()),
        protobuf::d2d::conversation_id::Id::Group(group) => {
            let creator = group.creator_identity.to_uppercase();
            Some(format!("group:{creator}:{:016x}", group.group_id))
        }
        protobuf::d2d::conversation_id::Id::DistributionList(id) => {
            Some(format!("distribution-list:{id:016x}"))
        }
    }
}

fn csp_type(value: i32) -> Result<CspE2eMessageType> {
    CspE2eMessageType::try_from(value).map_err(|_| anyhow!("Unknown CSP E2E message type {value}"))
}

fn decode_utf8<'a>(bytes: &'a [u8], label: &str) -> Result<&'a str> {
    str::from_utf8(bytes).with_context(|| format!("Invalid UTF-8 in {label}"))
}

fn compact_text(text: &str) -> String {
    text.replace(['\r', '\n'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_server_group(server_group: &str) -> Result<ChatServerGroup> {
    let server_group = server_group.trim().trim_start_matches("0x");
    let value = u8::from_str_radix(server_group, 16).context("Invalid CSP server group hex")?;
    Ok(ChatServerGroup(value))
}

fn parse_device_id(device_id_hex: &str) -> Result<D2xDeviceId> {
    let normalized = normalize_device_id_hex(device_id_hex)?;
    Ok(D2xDeviceId(
        u64::from_str_radix(&normalized, 16)
            .context("Invalid D2M device id hex")?
            .to_be(),
    ))
}

fn normalize_device_id_hex(device_id_hex: &str) -> Result<String> {
    let device_id_hex = device_id_hex
        .trim()
        .trim_start_matches("0x")
        .to_ascii_lowercase();
    if device_id_hex.is_empty()
        || device_id_hex.len() > 16
        || !device_id_hex.as_bytes().iter().all(u8::is_ascii_hexdigit)
    {
        bail!("D2M device ID must be 1-16 hex characters");
    }
    Ok(format!("{device_id_hex:0>16}"))
}

fn decode_fixed_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    let normalized = value.trim().trim_start_matches("0x").to_ascii_lowercase();
    let bytes = HEXLOWER
        .decode(normalized.as_bytes())
        .with_context(|| format!("Invalid {label} hex"))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("{label} must be {N} bytes"))
}

#[cfg(test)]
mod tests {
    use super::{normalize_device_id_hex, parse_device_id};

    #[test]
    fn normalizes_device_id() {
        assert_eq!(normalize_device_id_hex("aabb").unwrap(), "000000000000aabb");
    }

    #[test]
    fn parses_device_id() {
        let parsed = parse_device_id("0000000000000001").unwrap();
        assert_eq!(parsed.0, 1_u64.to_be());
    }
}
