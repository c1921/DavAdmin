use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    pub schema_version: u32,
    #[serde(default)]
    pub users: Vec<PrimaryUser>,
}

impl Default for Metadata {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            users: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PrimaryUser {
    pub id: String,
    pub display_name: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub devices: Vec<DeviceCredential>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceCredential {
    pub id: String,
    pub display_name: String,
    pub username: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserInput {
    pub id: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInput {
    pub id: String,
    pub display_name: String,
}

pub fn normalize_identifier(value: &str) -> Result<String, &'static str> {
    let mut result = String::new();
    let mut separator = false;
    for ch in value.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            result.push(ch.to_ascii_lowercase());
            separator = false;
        } else if ch == '-' || ch == '_' || ch.is_ascii_whitespace() {
            if !result.is_empty() && !separator {
                result.push('-');
                separator = true;
            }
        } else {
            return Err("标识只能包含 ASCII 字母、数字和连字符");
        }
    }
    while result.ends_with('-') {
        result.pop();
    }
    if result.is_empty() || result.len() > 32 {
        return Err("标识长度必须为 1 到 32 个字符");
    }
    Ok(result)
}

pub fn validate_display_name(value: &str) -> Result<String, &'static str> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > 80 || value.chars().any(char::is_control) {
        Err("显示名称长度必须为 1 到 80 个字符")
    } else {
        Ok(value.to_owned())
    }
}

pub fn now() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("RFC3339 formatting")
}

impl Metadata {
    pub fn known_usernames(&self) -> HashSet<&str> {
        self.users
            .iter()
            .flat_map(|user| user.devices.iter().map(|device| device.username.as_str()))
            .collect()
    }

    pub fn reconcile(&mut self, credential_usernames: &HashSet<String>) -> usize {
        let mut removed = 0;
        for user in &mut self.users {
            let before = user.devices.len();
            user.devices
                .retain(|device| credential_usernames.contains(&device.username));
            removed += before - user.devices.len();
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_normalized_and_validated() {
        assert_eq!(normalize_identifier(" My_Phone 2 ").unwrap(), "my-phone-2");
        assert!(normalize_identifier("手机").is_err());
        assert!(normalize_identifier("---").is_err());
    }

    #[test]
    fn metadata_round_trips_without_passwords() {
        let metadata = Metadata::default();
        let json = serde_json::to_string(&metadata).unwrap();
        assert!(!json.contains("password"));
        assert_eq!(serde_json::from_str::<Metadata>(&json).unwrap(), metadata);
    }
}
