use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::identity_backup::ImportedIdentity;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppData {
    pub identity: Option<ImportedIdentity>,
    #[serde(default)]
    pub multi_device: Option<MultiDeviceSettings>,
    pub contacts: Vec<Contact>,
    #[serde(default)]
    pub groups: Vec<GroupChat>,
    pub messages: Vec<ChatMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiDeviceSettings {
    pub device_group_key_hex: String,
    pub device_id_hex: String,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    pub threema_id: String,
    pub name: String,
    #[serde(default)]
    pub public_key_hex: Option<String>,
}

impl Contact {
    pub fn display_name(&self) -> &str {
        if self.name.trim().is_empty() {
            &self.threema_id
        } else {
            &self.name
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupChat {
    pub id: String,
    pub name: String,
    pub creator_id: String,
    pub group_id_hex: String,
    #[serde(default)]
    pub members: Vec<String>,
}

impl GroupChat {
    pub fn display_name(&self) -> &str {
        if self.name.trim().is_empty() {
            &self.id
        } else {
            &self.name
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub local_id: u64,
    pub contact_id: String,
    pub direction: MessageDirection,
    pub text: String,
    pub timestamp: DateTime<Utc>,
    pub status: MessageStatus,
    #[serde(default, alias = "gateway_message_id")]
    pub transport_message_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageDirection {
    Inbound,
    Outbound,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageStatus {
    Draft,
    Sending,
    Sent,
    Delivered,
    Read,
    Received,
    Failed(String),
    Info,
}

impl MessageStatus {
    pub fn label(&self) -> String {
        match self {
            MessageStatus::Draft => "draft".to_string(),
            MessageStatus::Sending => "sending".to_string(),
            MessageStatus::Sent => "sent".to_string(),
            MessageStatus::Delivered => "delivered".to_string(),
            MessageStatus::Read => "read".to_string(),
            MessageStatus::Received => "received".to_string(),
            MessageStatus::Failed(reason) => format!("failed: {reason}"),
            MessageStatus::Info => "info".to_string(),
        }
    }
}

pub fn now_message(
    local_id: u64,
    contact_id: impl Into<String>,
    direction: MessageDirection,
    text: impl Into<String>,
    status: MessageStatus,
) -> ChatMessage {
    ChatMessage {
        local_id,
        contact_id: contact_id.into(),
        direction,
        text: text.into(),
        timestamp: Utc::now(),
        status,
        transport_message_id: None,
    }
}
