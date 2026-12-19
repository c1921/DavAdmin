use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub const SCHEMA_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    pub schema_version: u32,
    #[serde(default)]
    pub users: Vec<PrimaryUser>,
}

impl Default for Metadata {
    fn default() -> Self {
        Self { schema_version: SCHEMA_VERSION, users: Vec::new() }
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
    pub devices: Vec<UserDevice>,
    #[serde(default)]
    pub applications: Vec<Application>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UserDevice {
    pub id: String,
    pub display_name: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Application {
    pub id: String,
    pub display_name: String,
    #[serde(default)]
    pub credentials: Vec<DeviceCredential>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceCredential {
    pub device_id: String,
    pub username: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntityInput {
    pub id: String,
    pub display_name: String,
}

pub type UserInput = EntityInput;
pub type DeviceInput = EntityInput;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationInput {
    pub id: String,
    pub display_name: String,
    #[serde(default)]
    pub device_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceIdsInput {
    #[serde(default)]
    pub device_ids: Vec<String>,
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
    while result.ends_with('-') { result.pop(); }
    if result.is_empty() || result.len() > 32 {
        return Err("标识长度必须为 1 到 32 个字符");
    }
    Ok(result)
}

pub fn normalize_device_ids(values: Vec<String>) -> Result<Vec<String>, &'static str> {
    if values.is_empty() { return Err("请至少选择一个设备"); }
    let mut result = Vec::with_capacity(values.len());
    let mut seen = HashSet::new();
    for value in values {
        let id = normalize_identifier(&value)?;
        if !seen.insert(id.clone()) { return Err("设备列表中存在重复项"); }
        result.push(id);
    }
    result.sort();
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

pub fn credential_username(user_id: &str, application_id: &str, device_id: &str) -> String {
    format!("{user_id}.{application_id}.{device_id}")
}

pub fn authorization_group(user_id: &str, application_id: &str) -> String {
    format!("davadmin.{user_id}.{application_id}")
}

pub fn now() -> String {
    OffsetDateTime::now_utc().format(&Rfc3339).expect("RFC3339 formatting")
}

impl Metadata {
    pub fn validate(&self) -> bool {
        if self.schema_version != SCHEMA_VERSION {
            return false;
        }
        let mut user_ids = HashSet::new();
        for user in &self.users {
            if normalize_identifier(&user.id).as_deref() != Ok(user.id.as_str())
                || !user_ids.insert(user.id.as_str())
            {
                return false;
            }
            let mut device_ids = HashSet::new();
            for device in &user.devices {
                if normalize_identifier(&device.id).as_deref() != Ok(device.id.as_str())
                    || !device_ids.insert(device.id.as_str())
                {
                    return false;
                }
            }
            let mut app_ids = HashSet::new();
            for app in &user.applications {
                if normalize_identifier(&app.id).as_deref() != Ok(app.id.as_str())
                    || !app_ids.insert(app.id.as_str())
                {
                    return false;
                }
                let mut cred_devices = HashSet::new();
                for credential in &app.credentials {
                    if normalize_identifier(&credential.device_id).as_deref()
                        != Ok(credential.device_id.as_str())
                        || !cred_devices.insert(credential.device_id.as_str())
                    {
                        return false;
                    }
                }
            }
        }
        true
    }

    pub fn known_usernames(&self) -> HashSet<&str> {
        self.users.iter().flat_map(|user| user.applications.iter())
            .flat_map(|application| application.credentials.iter())
            .map(|credential| credential.username.as_str()).collect()
    }

    pub fn authorization_groups(&self) -> BTreeMap<String, Vec<String>> {
        let mut groups = BTreeMap::new();
        for user in &self.users {
            for application in &user.applications {
                if application.credentials.is_empty() { continue; }
                let mut members: Vec<_> = application.credentials.iter()
                    .map(|credential| credential.username.clone()).collect();
                members.sort();
                groups.insert(authorization_group(&user.id, &application.id), members);
            }
        }
        groups
    }

    pub fn reconcile(
        &mut self,
        credential_usernames: &HashSet<String>,
        authorization_groups: &BTreeMap<String, Vec<String>>,
    ) -> usize {
        let mut removed = 0;
        for user in &mut self.users {
            for application in &mut user.applications {
                let user_id = user.id.clone();
                let application_id = application.id.clone();
                let group = authorization_group(&user.id, &application.id);
                let members: HashSet<&str> = authorization_groups.get(&group).into_iter()
                    .flatten().map(String::as_str).collect();
                let before = application.credentials.len();
                application.credentials.retain(|credential| {
                    credential.username
                        == credential_username(&user_id, &application_id, &credential.device_id)
                        && credential_usernames.contains(&credential.username)
                        && members.contains(credential.username.as_str())
                        && user.devices.iter().any(|device| device.id == credential.device_id)
                });
                removed += before - application.credentials.len();
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_normalized_and_delimiters_are_rejected() {
        assert_eq!(normalize_identifier(" My_Phone 2 ").unwrap(), "my-phone-2");
        assert!(normalize_identifier("phone.work").is_err());
        assert!(normalize_identifier("手机").is_err());
        assert!(normalize_identifier("---").is_err());
    }

    #[test]
    fn duplicate_device_selections_are_rejected() {
        assert!(normalize_device_ids(vec!["phone".into(), "Phone".into()]).is_err());
    }

    #[test]
    fn usernames_and_groups_are_unambiguous() {
        assert_eq!(credential_username("alice", "joplin", "phone"), "alice.joplin.phone");
        assert_eq!(authorization_group("alice", "joplin"), "davadmin.alice.joplin");
    }

    #[test]
    fn metadata_round_trips_without_passwords() {
        let metadata = Metadata::default();
        let json = serde_json::to_string(&metadata).unwrap();
        assert!(!json.contains("password"));
        assert_eq!(serde_json::from_str::<Metadata>(&json).unwrap(), metadata);
    }
}
