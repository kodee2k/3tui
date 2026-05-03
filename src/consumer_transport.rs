use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    str,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use crypto_secretbox::{
    XSalsa20Poly1305,
    aead::{Aead as _, KeyInit as _},
};
use data_encoding::{BASE64, HEXLOWER};
use libthreema::{
    common::{
        ChatServerGroup, ClientInfo, DeviceCookie, MessageId, ThreemaId,
        config::{Config, ConfigEnvironment},
        keys::{ClientKey, PublicKey},
    },
    csp::{
        CspProtocol, CspProtocolContext, CspProtocolContextInit, CspProtocolInstruction,
        CspStateUpdate,
        payload::{
            CloseError, IncomingPayload, MessageAck, MessageWithMetadataBox, OutgoingFrame,
            OutgoingPayload, ServerAlert,
        },
    },
    csp_e2e::message::task::{
        incoming::{DecodedIncomingContactMessage, decode_contact_message},
        outgoing::{
            encode_contact_delivery_receipt_message, encode_contact_raw_message,
            encode_contact_text_message, encode_group_text_message,
        },
    },
    model::message::DeliveryReceiptType,
    protobuf::common::CspE2eMessageType,
};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
    sync::mpsc,
    time::{sleep, timeout},
};

use crate::identity_backup::ImportedIdentity;

const DIRECTORY_FETCH_BULK_URL: &str = "https://ds-apip.threema.ch/identity/fetch_bulk";
const DIRECTORY_BLOB_CREDENTIALS_URL: &str = "https://ds-apip.threema.ch/identity/blob_cred";
const BLOB_UPLOAD_URL: &str = "https://ds-blobp-upload.threema.ch/upload";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const SESSION_IDLE_SLEEP: Duration = Duration::from_millis(50);

#[derive(Debug, Clone)]
pub struct SendTextOutcome {
    pub message_id: String,
    pub csp_server_group: String,
    pub recipient_public_key_hex: String,
}

#[derive(Debug, Clone)]
pub struct OutgoingText {
    pub local_id: u64,
    pub recipient_id: String,
    pub recipient_public_key_hex: Option<String>,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct OutgoingFile {
    pub local_id: u64,
    pub recipient_id: String,
    pub recipient_public_key_hex: Option<String>,
    pub path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct OutgoingGroupText {
    pub local_id: u64,
    pub group_conversation_id: String,
    pub creator_id: String,
    pub group_id_hex: String,
    pub member_ids: Vec<String>,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptKind {
    Received,
    Read,
}

#[derive(Debug)]
pub enum TransportCommand {
    SendText(OutgoingText),
    SendFile(OutgoingFile),
    SendGroupText(OutgoingGroupText),
    SendDeliveryReceipt {
        recipient_id: String,
        recipient_public_key_hex: Option<String>,
        receipt_type: ReceiptKind,
        message_ids: Vec<String>,
    },
    AcknowledgeIncoming {
        sender_id: String,
        message_id: String,
    },
    Shutdown,
}

#[derive(Debug, Clone)]
pub enum TransportEvent {
    Connected {
        csp_server_group: String,
    },
    Disconnected {
        reason: String,
    },
    SendFinished {
        local_id: u64,
        contact_id: String,
        result: Result<SendTextOutcome, String>,
    },
    IncomingText {
        sender_id: String,
        sender_public_key_hex: String,
        message_id: String,
        text: String,
        created_at_millis: u64,
    },
    IncomingFile {
        sender_id: String,
        sender_public_key_hex: String,
        message_id: String,
        text: String,
        path: String,
        created_at_millis: u64,
    },
    IncomingGroupText {
        group_id: String,
        group_creator_id: String,
        sender_id: String,
        sender_public_key_hex: String,
        message_id: String,
        text: String,
        created_at_millis: u64,
    },
    IncomingReceipt {
        sender_id: String,
        message_id: String,
        receipt_type: ReceiptKind,
        message_ids: Vec<String>,
    },
    IncomingUnsupported {
        sender_id: String,
        sender_public_key_hex: String,
        message_id: String,
        description: String,
        created_at_millis: u64,
    },
    Status(String),
}

struct PendingSend {
    local_id: u64,
    contact_id: String,
    recipient_public_key_hex: String,
    message_id: String,
}

#[derive(Debug, Serialize)]
struct IdentitiesRequest {
    identities: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct IdentitiesResponse {
    identities: Vec<DirectoryIdentity>,
}

#[derive(Debug, Deserialize)]
struct DirectoryIdentity {
    identity: String,
    #[serde(rename = "publicKey")]
    public_key: String,
}

pub async fn discover_server_group(identity: ImportedIdentity) -> Result<String> {
    let config = Config::from(ConfigEnvironment::Production);
    let sender_identity = ThreemaId::try_from(identity.threema_id.as_str())
        .context("Imported identity has an invalid Threema ID")?;
    let client_key_bytes = decode_fixed_hex::<32>(&identity.client_key_hex, "client key")?;
    let groups = (0_u8..=u8::MAX).map(ChatServerGroup).collect::<Vec<_>>();
    let mut connection = connect_with_candidates(
        &config,
        sender_identity,
        &client_key_bytes,
        identity.csp_device_cookie_hex.as_deref(),
        &groups,
    )
    .await?;
    let server_group = connection.server_group.to_string();
    let _ = connection.shutdown().await;
    Ok(server_group)
}

pub fn start_session(
    identity: ImportedIdentity,
    downloads_dir: PathBuf,
    events_tx: mpsc::UnboundedSender<TransportEvent>,
) -> mpsc::UnboundedSender<TransportCommand> {
    let (commands_tx, commands_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        if let Err(error) =
            run_session(identity, downloads_dir, commands_rx, events_tx.clone()).await
        {
            let _ = events_tx.send(TransportEvent::Disconnected {
                reason: format!("{error:#}"),
            });
        }
    });
    commands_tx
}

async fn run_session(
    identity: ImportedIdentity,
    downloads_dir: PathBuf,
    mut commands_rx: mpsc::UnboundedReceiver<TransportCommand>,
    events_tx: mpsc::UnboundedSender<TransportEvent>,
) -> Result<()> {
    let config = Config::from(ConfigEnvironment::Production);
    let sender_identity = ThreemaId::try_from(identity.threema_id.as_str())
        .context("Imported identity has an invalid Threema ID")?;
    let client_key_bytes = decode_fixed_hex::<32>(&identity.client_key_hex, "client key")?;
    let groups = candidate_server_groups(&identity)?;
    let mut connection = connect_with_candidates(
        &config,
        sender_identity,
        &client_key_bytes,
        identity.csp_device_cookie_hex.as_deref(),
        &groups,
    )
    .await?;

    connection
        .send_payload(&OutgoingPayload::UnblockIncomingMessages)
        .await
        .context("Could not unblock incoming Threema messages")?;
    let _ = events_tx.send(TransportEvent::Connected {
        csp_server_group: connection.server_group.to_string(),
    });

    let mut pending = HashMap::new();
    let mut public_keys = HashMap::new();
    loop {
        let mut did_work = false;

        while let Ok(command) = commands_rx.try_recv() {
            did_work = true;
            if !handle_transport_command(
                &mut connection,
                sender_identity,
                &client_key_bytes,
                &mut pending,
                &mut public_keys,
                &events_tx,
                &downloads_dir,
                command,
            )
            .await?
            {
                let _ = connection.shutdown().await;
                return Ok(());
            }
        }

        while let Some(instruction) = connection.poll_instruction()? {
            did_work = true;
            handle_session_instruction(
                &mut connection,
                sender_identity,
                &client_key_bytes,
                &mut pending,
                &mut public_keys,
                &events_tx,
                &downloads_dir,
                instruction,
            )
            .await?;
        }

        if connection.read_available()? {
            did_work = true;
        }

        if !did_work {
            if commands_rx.is_closed() {
                let _ = connection.shutdown().await;
                return Ok(());
            }
            sleep(SESSION_IDLE_SLEEP).await;
        }
    }
}

async fn handle_transport_command(
    connection: &mut CspConnection,
    sender_identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    pending: &mut HashMap<MessageId, PendingSend>,
    public_keys: &mut HashMap<ThreemaId, PublicKey>,
    events_tx: &mpsc::UnboundedSender<TransportEvent>,
    _downloads_dir: &Path,
    command: TransportCommand,
) -> Result<bool> {
    match command {
        TransportCommand::Shutdown => Ok(false),
        TransportCommand::SendText(outgoing) => {
            let local_id = outgoing.local_id;
            let contact_id = outgoing.recipient_id.clone();
            match send_session_text(
                connection,
                sender_identity,
                client_key_bytes,
                public_keys,
                outgoing,
            )
            .await
            {
                Ok((message_id, pending_send)) => {
                    pending.insert(message_id, pending_send);
                }
                Err(error) => {
                    let _ = events_tx.send(TransportEvent::SendFinished {
                        local_id,
                        contact_id,
                        result: Err(format!("{error:#}")),
                    });
                }
            }
            Ok(true)
        }
        TransportCommand::SendFile(outgoing) => {
            let local_id = outgoing.local_id;
            let contact_id = outgoing.recipient_id.clone();
            match send_session_file(
                connection,
                sender_identity,
                client_key_bytes,
                public_keys,
                outgoing,
            )
            .await
            {
                Ok((message_id, pending_send)) => {
                    pending.insert(message_id, pending_send);
                }
                Err(error) => {
                    let _ = events_tx.send(TransportEvent::SendFinished {
                        local_id,
                        contact_id,
                        result: Err(format!("{error:#}")),
                    });
                }
            }
            Ok(true)
        }
        TransportCommand::SendGroupText(outgoing) => {
            let local_id = outgoing.local_id;
            let contact_id = outgoing.group_conversation_id.clone();
            match send_session_group_text(
                connection,
                sender_identity,
                client_key_bytes,
                public_keys,
                outgoing,
            )
            .await
            {
                Ok(outcome) => {
                    let _ = events_tx.send(TransportEvent::SendFinished {
                        local_id,
                        contact_id,
                        result: Ok(outcome),
                    });
                }
                Err(error) => {
                    let _ = events_tx.send(TransportEvent::SendFinished {
                        local_id,
                        contact_id,
                        result: Err(format!("{error:#}")),
                    });
                }
            }
            Ok(true)
        }
        TransportCommand::SendDeliveryReceipt {
            recipient_id,
            recipient_public_key_hex,
            receipt_type,
            message_ids,
        } => {
            if let Err(error) = send_delivery_receipt(
                connection,
                sender_identity,
                client_key_bytes,
                public_keys,
                recipient_id,
                recipient_public_key_hex,
                receipt_type,
                message_ids,
            )
            .await
            {
                let _ = events_tx.send(TransportEvent::Status(format!(
                    "Could not send delivery receipt: {error:#}"
                )));
            }
            Ok(true)
        }
        TransportCommand::AcknowledgeIncoming {
            sender_id,
            message_id,
        } => {
            let sender_identity = ThreemaId::try_from(sender_id.trim())
                .context("Incoming acknowledgement sender has an invalid Threema ID")?;
            let message_id = parse_message_id(&message_id)?;
            connection
                .send_payload(&OutgoingPayload::MessageAck(MessageAck {
                    sender_identity,
                    id: message_id,
                }))
                .await
                .context("Could not acknowledge incoming Threema message")?;
            Ok(true)
        }
    }
}

async fn send_delivery_receipt(
    connection: &mut CspConnection,
    sender_identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    public_keys: &mut HashMap<ThreemaId, PublicKey>,
    recipient_id: String,
    recipient_public_key_hex: Option<String>,
    receipt_type: ReceiptKind,
    message_ids: Vec<String>,
) -> Result<()> {
    let recipient_identity =
        ThreemaId::try_from(recipient_id.trim()).context("Recipient has an invalid Threema ID")?;
    let recipient_public_key = match recipient_public_key_hex.as_deref() {
        Some(public_key_hex) => decode_public_key_hex(public_key_hex)?,
        None => match public_keys.get(&recipient_identity).copied() {
            Some(public_key) => public_key,
            None => lookup_public_key(recipient_identity).await?,
        },
    };
    public_keys.insert(recipient_identity, recipient_public_key);
    let message_ids = message_ids
        .iter()
        .map(|message_id| parse_message_id(message_id))
        .collect::<Result<Vec<_>>>()?;
    let client_key = ClientKey::from(*client_key_bytes);
    let message = encode_contact_delivery_receipt_message(
        sender_identity,
        &client_key,
        recipient_identity,
        recipient_public_key,
        receipt_kind_to_lib(receipt_type),
        message_ids,
    )
    .context("Could not encode delivery receipt")?;
    connection
        .send_payload(&OutgoingPayload::MessageWithMetadataBox(message))
        .await
        .context("Could not send delivery receipt")?;
    Ok(())
}

async fn send_session_text(
    connection: &mut CspConnection,
    sender_identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    public_keys: &mut HashMap<ThreemaId, PublicKey>,
    outgoing: OutgoingText,
) -> Result<(MessageId, PendingSend)> {
    let recipient_identity = ThreemaId::try_from(outgoing.recipient_id.trim())
        .context("Recipient has an invalid Threema ID")?;
    let recipient_public_key = match outgoing.recipient_public_key_hex.as_deref() {
        Some(public_key_hex) => decode_public_key_hex(public_key_hex)?,
        None => match public_keys.get(&recipient_identity).copied() {
            Some(public_key) => public_key,
            None => lookup_public_key(recipient_identity).await?,
        },
    };
    public_keys.insert(recipient_identity, recipient_public_key);
    let recipient_public_key_hex = recipient_public_key.to_string();

    let client_key = ClientKey::from(*client_key_bytes);
    let message = encode_contact_text_message(
        sender_identity,
        &client_key,
        recipient_identity,
        recipient_public_key,
        outgoing.text,
        None,
    )
    .context("Could not encode Threema text message")?;
    let message_id = message.id;
    let message_id_string = message_id.to_string();
    connection
        .send_payload(&OutgoingPayload::MessageWithMetadataBox(message))
        .await
        .context("Could not send Threema text message")?;

    Ok((
        message_id,
        PendingSend {
            local_id: outgoing.local_id,
            contact_id: outgoing.recipient_id,
            recipient_public_key_hex,
            message_id: message_id_string,
        },
    ))
}

async fn send_session_file(
    connection: &mut CspConnection,
    sender_identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    public_keys: &mut HashMap<ThreemaId, PublicKey>,
    outgoing: OutgoingFile,
) -> Result<(MessageId, PendingSend)> {
    let recipient_identity = ThreemaId::try_from(outgoing.recipient_id.trim())
        .context("Recipient has an invalid Threema ID")?;
    let recipient_public_key = match outgoing.recipient_public_key_hex.as_deref() {
        Some(public_key_hex) => decode_public_key_hex(public_key_hex)?,
        None => match public_keys.get(&recipient_identity).copied() {
            Some(public_key) => public_key,
            None => lookup_public_key(recipient_identity).await?,
        },
    };
    public_keys.insert(recipient_identity, recipient_public_key);
    let recipient_public_key_hex = recipient_public_key.to_string();

    let file_name = outgoing
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| "file".to_string());
    let file_bytes = fs::read(&outgoing.path)
        .with_context(|| format!("Could not read {}", outgoing.path.display()))?;
    let media_type = mime_guess::from_path(&outgoing.path)
        .first_or_octet_stream()
        .essence_str()
        .to_string();
    let mut file_key = [0_u8; 32];
    rand::thread_rng().fill_bytes(&mut file_key);
    let encrypted_blob = encrypt_blob(&file_key, 1, file_bytes.clone())?;
    let blob_id = upload_blob(sender_identity, client_key_bytes, encrypted_blob).await?;
    let rendering_type = if is_renderable_media_type(&media_type) {
        1
    } else {
        0
    };
    let descriptor = json!({
        "j": rendering_type,
        "k": HEXLOWER.encode(&file_key),
        "b": blob_id,
        "m": media_type,
        "n": file_name,
        "s": file_bytes.len(),
    });
    let descriptor = serde_json::to_vec(&descriptor).context("Could not encode file descriptor")?;

    let client_key = ClientKey::from(*client_key_bytes);
    let message = encode_contact_raw_message(
        sender_identity,
        &client_key,
        recipient_identity,
        recipient_public_key,
        CspE2eMessageType::File,
        descriptor,
        None,
    )
    .context("Could not encode Threema file message")?;
    let message_id = message.id;
    let message_id_string = message_id.to_string();
    connection
        .send_payload(&OutgoingPayload::MessageWithMetadataBox(message))
        .await
        .context("Could not send Threema file message")?;

    Ok((
        message_id,
        PendingSend {
            local_id: outgoing.local_id,
            contact_id: outgoing.recipient_id,
            recipient_public_key_hex,
            message_id: message_id_string,
        },
    ))
}

async fn send_session_group_text(
    connection: &mut CspConnection,
    sender_identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    public_keys: &mut HashMap<ThreemaId, PublicKey>,
    outgoing: OutgoingGroupText,
) -> Result<SendTextOutcome> {
    let creator_identity = ThreemaId::try_from(outgoing.creator_id.trim())
        .context("Group creator has an invalid Threema ID")?;
    let group_id = parse_group_id(&outgoing.group_id_hex)?;
    let client_key = ClientKey::from(*client_key_bytes);
    let mut sent_count = 0_usize;
    let mut first_message_id = None;
    let mut first_public_key_hex = String::new();

    for member_id in outgoing.member_ids {
        let member_id = member_id.trim().to_uppercase();
        if member_id.is_empty() || member_id.eq_ignore_ascii_case(sender_identity.as_str()) {
            continue;
        }
        let receiver_identity = ThreemaId::try_from(member_id.as_str())
            .with_context(|| format!("Group member {member_id} has an invalid Threema ID"))?;
        let receiver_public_key = match public_keys.get(&receiver_identity).copied() {
            Some(public_key) => public_key,
            None => lookup_public_key(receiver_identity).await?,
        };
        public_keys.insert(receiver_identity, receiver_public_key);
        if first_public_key_hex.is_empty() {
            first_public_key_hex = receiver_public_key.to_string();
        }

        let message = encode_group_text_message(
            sender_identity,
            &client_key,
            receiver_identity,
            receiver_public_key,
            creator_identity,
            group_id,
            outgoing.text.clone(),
            None,
        )
        .context("Could not encode Threema group text message")?;
        let message_id = message.id;
        first_message_id.get_or_insert_with(|| message_id.to_string());
        connection
            .send_payload(&OutgoingPayload::MessageWithMetadataBox(message))
            .await
            .context("Could not send Threema group text message")?;
        sent_count += 1;
    }

    if sent_count == 0 {
        bail!("Group has no sendable members. Add members with /group-member THREEMAID");
    }

    Ok(SendTextOutcome {
        message_id: first_message_id.unwrap_or_else(|| "group".to_string()),
        csp_server_group: connection.server_group.to_string(),
        recipient_public_key_hex: first_public_key_hex,
    })
}

async fn handle_session_instruction(
    connection: &mut CspConnection,
    user_identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    pending: &mut HashMap<MessageId, PendingSend>,
    public_keys: &mut HashMap<ThreemaId, PublicKey>,
    events_tx: &mpsc::UnboundedSender<TransportEvent>,
    downloads_dir: &Path,
    instruction: CspProtocolInstruction,
) -> Result<()> {
    if instruction.state_update.is_some() {
        bail!("Unexpected CSP state update after handshake");
    }
    if let Some(frame) = instruction.outgoing_frame {
        connection.send_frame(frame).await?;
    }
    let Some(incoming_payload) = instruction.incoming_payload else {
        return Ok(());
    };

    match incoming_payload {
        IncomingPayload::MessageAck(ack) => {
            handle_message_ack(connection, pending, events_tx, ack);
        }
        IncomingPayload::MessageWithMetadataBox(message) => {
            handle_incoming_message(
                user_identity,
                client_key_bytes,
                public_keys,
                events_tx,
                downloads_dir,
                message,
            )
            .await?;
        }
        IncomingPayload::QueueSendComplete => {
            let _ = events_tx.send(TransportEvent::Status(
                "Incoming Threema queue is up to date".to_string(),
            ));
        }
        IncomingPayload::EchoRequest(payload) => {
            connection
                .send_payload(&OutgoingPayload::EchoResponse(payload))
                .await?;
        }
        IncomingPayload::EchoResponse(_) => {}
        IncomingPayload::DeviceCookieChangeIndication => {
            connection
                .send_payload(&OutgoingPayload::ClearDeviceCookieChangeIndiciation)
                .await?;
            let _ = events_tx.send(TransportEvent::Status(
                "Cleared CSP device cookie change indication".to_string(),
            ));
        }
        IncomingPayload::CloseError(CloseError {
            can_reconnect,
            message,
        }) => {
            bail!(
                "CSP server closed the connection (reconnect allowed: {can_reconnect}): {message}"
            );
        }
        IncomingPayload::ServerAlert(ServerAlert(message)) => {
            bail!("CSP server alert: {message}");
        }
        IncomingPayload::UnknownPayload {
            payload_type,
            length,
        } => {
            let _ = events_tx.send(TransportEvent::Status(format!(
                "Ignored unknown CSP payload type 0x{payload_type:02x} ({length} bytes)"
            )));
        }
    }

    Ok(())
}

fn handle_message_ack(
    connection: &CspConnection,
    pending: &mut HashMap<MessageId, PendingSend>,
    events_tx: &mpsc::UnboundedSender<TransportEvent>,
    ack: MessageAck,
) {
    let Some(pending_send) = pending.remove(&ack.id) else {
        return;
    };

    if !ack
        .sender_identity
        .to_string()
        .eq_ignore_ascii_case(&pending_send.contact_id)
    {
        let _ = events_tx.send(TransportEvent::Status(format!(
            "Ignored mismatched acknowledgement {} from {}",
            ack.id, ack.sender_identity
        )));
        pending.insert(ack.id, pending_send);
        return;
    }

    let _ = events_tx.send(TransportEvent::SendFinished {
        local_id: pending_send.local_id,
        contact_id: pending_send.contact_id,
        result: Ok(SendTextOutcome {
            message_id: pending_send.message_id,
            csp_server_group: connection.server_group.to_string(),
            recipient_public_key_hex: pending_send.recipient_public_key_hex,
        }),
    });
}

async fn handle_incoming_message(
    user_identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    public_keys: &mut HashMap<ThreemaId, PublicKey>,
    events_tx: &mpsc::UnboundedSender<TransportEvent>,
    downloads_dir: &Path,
    message: MessageWithMetadataBox,
) -> Result<()> {
    let sender_identity = message.sender_identity;
    let message_id = message.id;
    let sender_public_key = match public_keys.get(&sender_identity).copied() {
        Some(public_key) => public_key,
        None => match lookup_public_key(sender_identity).await {
            Ok(public_key) => {
                public_keys.insert(sender_identity, public_key);
                public_key
            }
            Err(error) => {
                let _ = events_tx.send(TransportEvent::Status(format!(
                    "Could not fetch public key for incoming message {message_id} from {sender_identity}: {error:#}"
                )));
                return Ok(());
            }
        },
    };
    let sender_public_key_hex = sender_public_key.to_string();
    let client_key = ClientKey::from(*client_key_bytes);
    let decoded =
        match decode_contact_message(user_identity, &client_key, sender_public_key, message) {
            Ok(decoded) => decoded,
            Err(error) => {
                let _ = events_tx.send(TransportEvent::IncomingUnsupported {
                    sender_id: sender_identity.to_string(),
                    sender_public_key_hex,
                    message_id: message_id.to_string(),
                    description: format!("Could not decode this message yet: {error}"),
                    created_at_millis: current_time_millis(),
                });
                return Ok(());
            }
        };

    match decoded {
        DecodedIncomingContactMessage::Text(decoded) => {
            let _ = events_tx.send(TransportEvent::IncomingText {
                sender_id: decoded.sender_identity.to_string(),
                sender_public_key_hex,
                message_id: decoded.id.to_string(),
                text: decoded.text,
                created_at_millis: decoded.created_at,
            });
        }
        DecodedIncomingContactMessage::DeliveryReceipt(receipt) => {
            let _ = events_tx.send(TransportEvent::IncomingReceipt {
                sender_id: receipt.sender_identity.to_string(),
                message_id: receipt.id.to_string(),
                receipt_type: receipt_kind_from_lib(receipt.receipt_type),
                message_ids: receipt
                    .message_ids
                    .into_iter()
                    .map(|message_id| message_id.to_string())
                    .collect(),
            });
        }
        DecodedIncomingContactMessage::GroupText(group) => {
            let group_id_hex = format!("{:016x}", group.group_id);
            let _ = events_tx.send(TransportEvent::IncomingGroupText {
                group_id: format!(
                    "group:{}:{}",
                    group.creator_identity.to_string().to_uppercase(),
                    group_id_hex
                ),
                group_creator_id: group.creator_identity.to_string(),
                sender_id: group.sender_identity.to_string(),
                sender_public_key_hex,
                message_id: group.id.to_string(),
                text: group.text,
                created_at_millis: group.created_at,
            });
        }
        DecodedIncomingContactMessage::File(file) => {
            match download_incoming_file(
                user_identity,
                &file.file_json,
                client_key_bytes,
                downloads_dir,
            )
            .await
            {
                Ok(downloaded) => {
                    let _ = events_tx.send(TransportEvent::IncomingFile {
                        sender_id: file.sender_identity.to_string(),
                        sender_public_key_hex,
                        message_id: file.id.to_string(),
                        text: downloaded.text,
                        path: downloaded.path.display().to_string(),
                        created_at_millis: file.created_at,
                    });
                }
                Err(error) => {
                    let _ = events_tx.send(TransportEvent::IncomingUnsupported {
                        sender_id: file.sender_identity.to_string(),
                        sender_public_key_hex,
                        message_id: file.id.to_string(),
                        description: format!("file message could not be downloaded: {error:#}"),
                        created_at_millis: file.created_at,
                    });
                }
            }
        }
        DecodedIncomingContactMessage::GroupFile(file) => {
            let group_id_hex = format!("{:016x}", file.group_id);
            match download_incoming_file(
                user_identity,
                &file.file_json,
                client_key_bytes,
                downloads_dir,
            )
            .await
            {
                Ok(downloaded) => {
                    let _ = events_tx.send(TransportEvent::IncomingGroupText {
                        group_id: format!(
                            "group:{}:{}",
                            file.creator_identity.to_string().to_uppercase(),
                            group_id_hex
                        ),
                        group_creator_id: file.creator_identity.to_string(),
                        sender_id: file.sender_identity.to_string(),
                        sender_public_key_hex,
                        message_id: file.id.to_string(),
                        text: downloaded.text,
                        created_at_millis: file.created_at,
                    });
                }
                Err(error) => {
                    let _ = events_tx.send(TransportEvent::IncomingUnsupported {
                        sender_id: file.sender_identity.to_string(),
                        sender_public_key_hex,
                        message_id: file.id.to_string(),
                        description: format!(
                            "group file message could not be downloaded: {error:#}"
                        ),
                        created_at_millis: file.created_at,
                    });
                }
            }
        }
        DecodedIncomingContactMessage::Unsupported {
            sender_identity,
            id,
            created_at,
            description,
        } => {
            let _ = events_tx.send(TransportEvent::IncomingUnsupported {
                sender_id: sender_identity.to_string(),
                sender_public_key_hex,
                message_id: id.to_string(),
                description,
                created_at_millis: created_at,
            });
        }
    }
    Ok(())
}

fn receipt_kind_to_lib(kind: ReceiptKind) -> DeliveryReceiptType {
    match kind {
        ReceiptKind::Received => DeliveryReceiptType::Received,
        ReceiptKind::Read => DeliveryReceiptType::Read,
    }
}

fn receipt_kind_from_lib(kind: DeliveryReceiptType) -> ReceiptKind {
    match kind {
        DeliveryReceiptType::Received => ReceiptKind::Received,
        DeliveryReceiptType::Read => ReceiptKind::Read,
    }
}

struct DownloadedFile {
    path: PathBuf,
    text: String,
}

#[derive(Debug, Deserialize)]
struct FileDescriptor {
    #[serde(rename = "k")]
    key_hex: String,
    #[serde(rename = "b")]
    blob_id_hex: String,
    #[serde(rename = "m")]
    media_type: Option<String>,
    #[serde(rename = "n")]
    file_name: Option<String>,
    #[serde(rename = "s")]
    file_size: Option<u64>,
    #[serde(rename = "d")]
    caption: Option<String>,
}

async fn download_incoming_file(
    sender_identity: ThreemaId,
    descriptor_json: &str,
    client_key_bytes: &[u8; 32],
    downloads_dir: &Path,
) -> Result<DownloadedFile> {
    let descriptor: FileDescriptor =
        serde_json::from_str(descriptor_json).context("Could not parse file descriptor")?;
    let key = decode_fixed_hex::<32>(&descriptor.key_hex, "file encryption key")?;
    let encrypted_blob = download_blob(sender_identity, client_key_bytes, &descriptor.blob_id_hex)
        .await
        .context("Could not download blob")?;
    let plain = decrypt_blob(&key, 1, encrypted_blob).context("Could not decrypt blob")?;
    if let Some(expected_size) = descriptor.file_size
        && expected_size != plain.len() as u64
    {
        bail!(
            "Downloaded file size mismatch: expected {expected_size}, got {}",
            plain.len()
        );
    }

    fs::create_dir_all(downloads_dir).with_context(|| {
        format!(
            "Could not create downloads directory {}",
            downloads_dir.display()
        )
    })?;
    let file_name = descriptor
        .file_name
        .as_deref()
        .map(sanitize_file_name)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| fallback_file_name(&descriptor));
    let path = unique_download_path(downloads_dir, &descriptor.blob_id_hex, &file_name);
    fs::write(&path, plain).with_context(|| format!("Could not write {}", path.display()))?;
    let _ = mark_blob_done(sender_identity, client_key_bytes, &descriptor.blob_id_hex).await;

    let media_type = descriptor
        .media_type
        .as_deref()
        .unwrap_or("application/octet-stream");
    let mut text = if media_type.starts_with("image/") {
        format!("Received image: {}", path.display())
    } else {
        format!("Received a file: {}", path.display())
    };
    if let Some(caption) = descriptor
        .caption
        .as_deref()
        .filter(|caption| !caption.is_empty())
    {
        text.push_str(" - ");
        text.push_str(caption);
    }
    Ok(DownloadedFile { path, text })
}

fn encrypt_blob(key: &[u8; 32], nonce_suffix: u8, data: Vec<u8>) -> Result<Vec<u8>> {
    let cipher = XSalsa20Poly1305::new(key.into());
    let nonce = blob_nonce(nonce_suffix);
    cipher
        .encrypt((&nonce).into(), data.as_ref())
        .map_err(|_| anyhow!("Blob encryption failed"))
}

fn decrypt_blob(key: &[u8; 32], nonce_suffix: u8, data: Vec<u8>) -> Result<Vec<u8>> {
    let cipher = XSalsa20Poly1305::new(key.into());
    let nonce = blob_nonce(nonce_suffix);
    cipher
        .decrypt((&nonce).into(), data.as_ref())
        .map_err(|_| anyhow!("Blob decryption failed"))
}

fn blob_nonce(suffix: u8) -> [u8; 24] {
    let mut nonce = [0_u8; 24];
    nonce[23] = suffix;
    nonce
}

async fn upload_blob(
    identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    encrypted_blob: Vec<u8>,
) -> Result<String> {
    let token = fetch_blob_token(identity, client_key_bytes).await?;
    let response = reqwest::Client::new()
        .post(BLOB_UPLOAD_URL)
        .header("authorization", format!("ThreemaBlobToken {token}"))
        .header("content-type", "application/octet-stream")
        .body(encrypted_blob)
        .send()
        .await
        .context("Could not upload blob")?;
    let status = response.status();
    let body = response
        .bytes()
        .await
        .context("Could not read blob upload response")?;
    if !status.is_success() {
        bail!("Blob upload returned HTTP {status}");
    }
    parse_blob_id_response(&body)
}

async fn download_blob(
    identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    blob_id_hex: &str,
) -> Result<Vec<u8>> {
    let blob_id_hex = normalize_blob_id(blob_id_hex)?;
    let token = fetch_blob_token(identity, client_key_bytes).await?;
    let response = reqwest::Client::new()
        .get(blob_download_url(&blob_id_hex)?)
        .header("authorization", format!("ThreemaBlobToken {token}"))
        .send()
        .await
        .context("Could not download blob")?;
    let status = response.status();
    let body = response
        .bytes()
        .await
        .context("Could not read blob response")?;
    if !status.is_success() {
        bail!("Blob download returned HTTP {status}");
    }
    Ok(body.to_vec())
}

async fn mark_blob_done(
    identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    blob_id_hex: &str,
) -> Result<()> {
    let blob_id_hex = normalize_blob_id(blob_id_hex)?;
    let token = fetch_blob_token(identity, client_key_bytes).await?;
    let response = reqwest::Client::new()
        .post(blob_done_url(&blob_id_hex)?)
        .header("authorization", format!("ThreemaBlobToken {token}"))
        .send()
        .await
        .context("Could not mark blob done")?;
    if !response.status().is_success() {
        bail!("Blob done returned HTTP {}", response.status());
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct BlobCredentialsRequest<'a> {
    identity: &'a str,
}

#[derive(Debug, Serialize)]
struct BlobCredentialsChallengeRequest<'a> {
    identity: &'a str,
    token: &'a str,
    response: String,
}

async fn fetch_blob_token(identity: ThreemaId, client_key_bytes: &[u8; 32]) -> Result<String> {
    let http_client = reqwest::Client::new();
    let identity_string = identity.to_string();
    let response = http_client
        .post(DIRECTORY_BLOB_CREDENTIALS_URL)
        .header("accept", "application/json")
        .header("content-type", "application/json")
        .header("user-agent", ClientInfo::Libthreema.to_user_agent())
        .body(serde_json::to_vec(&BlobCredentialsRequest {
            identity: &identity_string,
        })?)
        .send()
        .await
        .context("Could not request blob credentials challenge")?;
    let first_body = response
        .bytes()
        .await
        .context("Could not read blob credentials challenge")?;
    let first: Value = serde_json::from_slice(&first_body)
        .context("Could not parse blob credentials challenge")?;
    if let Some(token) = blob_token_from_value(&first)? {
        return Ok(token);
    }

    let challenge_token = first
        .get("token")
        .and_then(Value::as_str)
        .context("Blob credentials challenge did not contain token")?;
    let challenge_public_key = first
        .get("tokenRespKeyPub")
        .and_then(Value::as_str)
        .context("Blob credentials challenge did not contain tokenRespKeyPub")?;
    let challenge = BASE64
        .decode(challenge_token.as_bytes())
        .context("Blob credentials challenge token was not valid Base64")?;
    let challenge_public_key = BASE64
        .decode(challenge_public_key.as_bytes())
        .context("Blob credentials challenge public key was not valid Base64")?;
    let challenge_public_key: [u8; 32] = challenge_public_key
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("Blob credentials challenge public key was not 32 bytes"))?;
    let client_key = ClientKey::from(*client_key_bytes);
    let response = client_key.solve_directory_authentication_challenge(
        &PublicKey::from(challenge_public_key),
        &challenge,
    );
    let response = BASE64.encode(&response);

    let second = http_client
        .post(DIRECTORY_BLOB_CREDENTIALS_URL)
        .header("accept", "application/json")
        .header("content-type", "application/json")
        .header("user-agent", ClientInfo::Libthreema.to_user_agent())
        .body(serde_json::to_vec(&BlobCredentialsChallengeRequest {
            identity: &identity_string,
            token: challenge_token,
            response,
        })?)
        .send()
        .await
        .context("Could not request blob credentials")?;
    let status = second.status();
    let body_bytes = second
        .bytes()
        .await
        .context("Could not read blob credentials response")?;
    let body: Value =
        serde_json::from_slice(&body_bytes).context("Could not parse blob credentials response")?;
    if !status.is_success() {
        bail!("Blob credentials returned HTTP {status}: {body}");
    }
    blob_token_from_value(&body)?.context("Blob credentials response did not contain token")
}

fn blob_token_from_value(value: &Value) -> Result<Option<String>> {
    if value.get("success").and_then(Value::as_bool) == Some(false) {
        bail!(
            "Blob credentials failed: {}",
            value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
        );
    }
    Ok(value
        .get("token")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned))
}

fn parse_blob_id_response(body: &[u8]) -> Result<String> {
    if body.len() == 16 {
        return Ok(HEXLOWER.encode(body));
    }
    if body.len() == 32 && body.iter().all(u8::is_ascii_hexdigit) {
        return Ok(str::from_utf8(body)
            .context("Blob ID response was not valid UTF-8")?
            .to_ascii_lowercase());
    }
    let value: Value =
        serde_json::from_slice(body).context("Blob upload response was not a blob ID or JSON")?;
    if let Some(blob_id) = value.as_str() {
        return normalize_blob_id(blob_id);
    }
    for key in ["blobId", "blobID", "id"] {
        if let Some(blob_id) = value.get(key).and_then(Value::as_str) {
            return normalize_blob_id(blob_id);
        }
    }
    bail!("Blob upload response did not contain a blob ID")
}

fn blob_download_url(blob_id_hex: &str) -> Result<String> {
    let blob_id_hex = normalize_blob_id(blob_id_hex)?;
    Ok(format!(
        "https://ds-blobp-{}.threema.ch/{}",
        &blob_id_hex[..1],
        blob_id_hex
    ))
}

fn blob_done_url(blob_id_hex: &str) -> Result<String> {
    let blob_id_hex = normalize_blob_id(blob_id_hex)?;
    Ok(format!(
        "https://ds-blobp-{}.threema.ch/{}/done",
        &blob_id_hex[..1],
        blob_id_hex
    ))
}

fn normalize_blob_id(blob_id_hex: &str) -> Result<String> {
    let blob_id_hex = blob_id_hex.trim().to_ascii_lowercase();
    if blob_id_hex.len() != 32 || !blob_id_hex.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        bail!("Invalid blob ID");
    }
    Ok(blob_id_hex)
}

fn unique_download_path(downloads_dir: &Path, blob_id_hex: &str, file_name: &str) -> PathBuf {
    let base = format!("{}-{}", &blob_id_hex[..8.min(blob_id_hex.len())], file_name);
    let mut path = downloads_dir.join(&base);
    if !path.exists() {
        return path;
    }
    for index in 1.. {
        path = downloads_dir.join(format!("{index}-{base}"));
        if !path.exists() {
            return path;
        }
    }
    unreachable!("unbounded loop returns when a free path is found")
}

fn sanitize_file_name(file_name: &str) -> String {
    file_name
        .chars()
        .map(|ch| match ch {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | '\0' => '_',
            ch if ch.is_control() => '_',
            ch => ch,
        })
        .collect::<String>()
        .trim_matches([' ', '.'])
        .to_string()
}

fn fallback_file_name(descriptor: &FileDescriptor) -> String {
    let extension = descriptor
        .media_type
        .as_deref()
        .and_then(|media_type| mime_guess::get_mime_extensions_str(media_type))
        .and_then(|extensions| extensions.first())
        .copied()
        .unwrap_or("bin");
    format!("file.{extension}")
}

fn is_renderable_media_type(media_type: &str) -> bool {
    media_type.starts_with("image/")
        || media_type.starts_with("audio/")
        || media_type.starts_with("video/")
}

fn candidate_server_groups(identity: &ImportedIdentity) -> Result<Vec<ChatServerGroup>> {
    if let Some(server_group) = identity.csp_server_group.as_deref() {
        return Ok(vec![parse_server_group(server_group)?]);
    }
    Ok((0_u8..=u8::MAX).map(ChatServerGroup).collect())
}

pub fn normalize_server_group(server_group: &str) -> Result<String> {
    Ok(parse_server_group(server_group)?.to_string())
}

fn parse_server_group(server_group: &str) -> Result<ChatServerGroup> {
    ChatServerGroup::try_from(server_group.trim())
        .with_context(|| format!("Invalid CSP server group '{server_group}'"))
}

fn parse_message_id(message_id: &str) -> Result<MessageId> {
    let message_id = message_id.trim();
    if message_id.len() != 16 {
        bail!("Invalid message ID length");
    }
    let value = u64::from_str_radix(message_id, 16).context("Invalid message ID hex")?;
    Ok(MessageId(value.to_be()))
}

fn parse_group_id(group_id_hex: &str) -> Result<u64> {
    let group_id_hex = group_id_hex.trim().trim_start_matches("0x");
    if group_id_hex.is_empty() || group_id_hex.len() > 16 {
        bail!("Invalid group ID length");
    }
    u64::from_str_radix(group_id_hex, 16).context("Invalid group ID hex")
}

fn current_time_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

async fn lookup_public_key(identity: ThreemaId) -> Result<PublicKey> {
    let http_client = reqwest::Client::new();
    let body = serde_json::to_vec(&IdentitiesRequest {
        identities: vec![identity.to_string()],
    })?;
    let response = http_client
        .post(DIRECTORY_FETCH_BULK_URL)
        .header("accept", "application/json")
        .header("content-type", "application/json")
        .header("user-agent", ClientInfo::Libthreema.to_user_agent())
        .body(body)
        .send()
        .await
        .context("Could not query Threema directory")?;
    let status = response.status();
    let body = response
        .bytes()
        .await
        .context("Could not read Threema directory response")?;
    if !status.is_success() {
        bail!("Threema directory returned HTTP {status}");
    }

    let response: IdentitiesResponse =
        serde_json::from_slice(&body).context("Could not parse Threema directory response")?;
    let entry = response
        .identities
        .into_iter()
        .find(|entry| entry.identity.eq_ignore_ascii_case(identity.as_str()))
        .with_context(|| format!("Threema ID {identity} was not found in the directory"))?;
    let public_key = BASE64
        .decode(entry.public_key.as_bytes())
        .context("Directory public key was not valid Base64")?;
    let public_key: [u8; 32] = public_key
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("Directory public key was not 32 bytes"))?;
    Ok(PublicKey::from(public_key))
}

fn decode_public_key_hex(public_key_hex: &str) -> Result<PublicKey> {
    let public_key = decode_fixed_hex::<32>(public_key_hex, "recipient public key")?;
    Ok(PublicKey::from(public_key))
}

fn decode_device_cookie(device_cookie_hex: Option<&str>) -> Result<Option<DeviceCookie>> {
    let Some(device_cookie_hex) = device_cookie_hex else {
        return Ok(None);
    };
    let device_cookie = decode_fixed_hex::<16>(device_cookie_hex, "CSP device cookie")?;
    Ok(Some(DeviceCookie(device_cookie)))
}

fn decode_fixed_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    let bytes = hex::decode(value.trim()).with_context(|| format!("Invalid {label} hex"))?;
    let length = bytes.len();
    bytes
        .try_into()
        .map_err(|_| anyhow!("Invalid {label} length: expected {N} bytes, got {length}"))
}

async fn connect_with_candidates(
    config: &Config,
    identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    device_cookie_hex: Option<&str>,
    server_groups: &[ChatServerGroup],
) -> Result<CspConnection> {
    let mut last_error = None;
    for server_group in server_groups {
        match connect_to_group(
            config,
            identity,
            client_key_bytes,
            device_cookie_hex,
            *server_group,
        )
        .await
        {
            Ok(connection) => return Ok(connection),
            Err(error) => last_error = Some(error),
        }
    }

    match last_error {
        Some(error) => Err(error).context("Could not connect to any candidate CSP server group"),
        None => bail!("No CSP server groups were provided"),
    }
}

async fn connect_to_group(
    config: &Config,
    identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    device_cookie_hex: Option<&str>,
    server_group: ChatServerGroup,
) -> Result<CspConnection> {
    let mut last_error = None;
    for (host, port) in config.chat_server_address.addresses(server_group) {
        match connect_to_address(
            config,
            identity,
            client_key_bytes,
            device_cookie_hex,
            server_group,
            &host,
            port,
        )
        .await
        {
            Ok(connection) => return Ok(connection),
            Err(error) => last_error = Some(error),
        }
    }

    Err(last_error.unwrap_or_else(|| anyhow!("No CSP addresses for server group {server_group}")))
}

async fn connect_to_address(
    config: &Config,
    identity: ThreemaId,
    client_key_bytes: &[u8; 32],
    device_cookie_hex: Option<&str>,
    server_group: ChatServerGroup,
    host: &str,
    port: u16,
) -> Result<CspConnection> {
    let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow!("Timed out connecting to {host}:{port}"))?
        .with_context(|| format!("Could not connect to {host}:{port}"))?;
    let context = CspProtocolContextInit {
        permanent_server_keys: config.chat_server_public_keys.clone(),
        identity,
        client_key: ClientKey::from(*client_key_bytes),
        client_info: ClientInfo::Libthreema,
        device_cookie: decode_device_cookie(device_cookie_hex)?,
        csp_device_id: None,
    };
    let context: CspProtocolContext = context
        .try_into()
        .context("Could not initialize CSP protocol context")?;
    let (protocol, client_hello) = CspProtocol::new(context);
    let mut connection = CspConnection {
        stream,
        protocol,
        server_group,
    };
    timeout(HANDSHAKE_TIMEOUT, connection.run_handshake(client_hello))
        .await
        .map_err(|_| anyhow!("Timed out during CSP handshake for server group {server_group}"))??;
    Ok(connection)
}

struct CspConnection {
    stream: TcpStream,
    protocol: CspProtocol,
    server_group: ChatServerGroup,
}

impl CspConnection {
    async fn run_handshake(&mut self, client_hello: OutgoingFrame) -> Result<()> {
        self.send_frame(client_hello).await?;
        loop {
            let bytes = self.receive_required().await?;
            self.protocol.add_chunks(&[&bytes])?;
            let Some(instruction) = self.protocol.poll()? else {
                continue;
            };
            if instruction.incoming_payload.is_some() {
                bail!("Unexpected incoming payload during CSP handshake");
            }
            if let Some(frame) = instruction.outgoing_frame {
                self.send_frame(frame).await?;
            }
            match instruction.state_update {
                Some(CspStateUpdate::PostHandshake(_)) => return Ok(()),
                Some(CspStateUpdate::AwaitingLoginAck) | None => {}
            }
        }
    }

    fn poll_instruction(&mut self) -> Result<Option<CspProtocolInstruction>> {
        Ok(self.protocol.poll()?)
    }

    async fn send_payload(&mut self, payload: &OutgoingPayload) -> Result<()> {
        let instruction = self.protocol.create_payload(payload)?;
        if instruction.state_update.is_some() || instruction.incoming_payload.is_some() {
            bail!("Unexpected CSP instruction while sending payload");
        }
        if let Some(frame) = instruction.outgoing_frame {
            self.send_frame(frame).await?;
        }
        Ok(())
    }

    fn read_available(&mut self) -> Result<bool> {
        let mut did_read = false;
        let mut buffer = [0_u8; 8192];
        loop {
            match self.stream.try_read(&mut buffer) {
                Ok(0) => bail!("CSP connection closed"),
                Ok(length) => {
                    self.protocol.add_chunks(&[&buffer[..length]])?;
                    did_read = true;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(did_read),
                Err(error) => return Err(error).context("Could not read CSP bytes"),
            }
        }
    }

    async fn send_frame(&mut self, frame: OutgoingFrame) -> Result<()> {
        self.stream.write_all(&frame.0).await?;
        Ok(())
    }

    async fn receive_required(&mut self) -> Result<Vec<u8>> {
        let length = self.protocol.next_required_length()?;
        let mut buffer = vec![0_u8; length];
        if length > 0 {
            timeout(READ_TIMEOUT, self.stream.read_exact(&mut buffer))
                .await
                .map_err(|_| anyhow!("Timed out waiting for CSP bytes"))?
                .context("Could not read CSP bytes")?;
        }

        let mut extra = [0_u8; 8192];
        loop {
            match self.stream.try_read(&mut extra) {
                Ok(0) => break,
                Ok(length) => buffer.extend_from_slice(&extra[..length]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error).context("Could not read CSP bytes"),
            }
        }
        Ok(buffer)
    }

    async fn shutdown(&mut self) -> Result<()> {
        self.stream.shutdown().await?;
        Ok(())
    }
}
