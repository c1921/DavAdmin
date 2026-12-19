use std::{
    fs::{self, File, OpenOptions},
    net::SocketAddr,
    path::{Path, PathBuf},
};

use clap::Parser;
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::store;

#[derive(Debug, Clone, Parser)]
#[command(version, about)]
pub struct Config {
    #[arg(long, env = "DAVADMIN_LISTEN", default_value = "127.0.0.1:8765")]
    pub listen: SocketAddr,
    #[arg(long, env = "DAVADMIN_BASE_PATH", default_value = "/dav-admin")]
    pub base_path: String,
    #[arg(long, env = "DAVADMIN_DAV_BASE_URL", default_value = "/dav")]
    pub dav_base_url: String,
    #[arg(long, env = "DAVADMIN_USERS_FILE", default_value = "/etc/webdav/users.htpasswd")]
    pub users_file: PathBuf,
    #[arg(long, env = "DAVADMIN_GROUPS_FILE", default_value = "/etc/webdav/apps.groups")]
    pub groups_file: PathBuf,
    #[arg(long, env = "DAVADMIN_ADMIN_FILE", default_value = "/etc/webdav/admin.htpasswd")]
    pub admin_file: PathBuf,
    #[arg(long, env = "DAVADMIN_METADATA_FILE", default_value = "/etc/webdav/metadata.json")]
    pub metadata_file: PathBuf,
    #[arg(long, env = "DAVADMIN_DATA_ROOT", default_value = "/srv/webdav")]
    pub data_root: PathBuf,
    #[arg(long, env = "DAVADMIN_HTPASSWD", default_value = "/usr/bin/htpasswd")]
    pub htpasswd_path: PathBuf,
    #[arg(long, env = "DAVADMIN_APACHE_CONFIG_DIR", default_value = "/etc/apache2")]
    pub apache_config_dir: PathBuf,
    #[arg(long, env = "DAVADMIN_BCRYPT_COST", default_value_t = 12)]
    pub bcrypt_cost: u8,
    #[arg(long, env = "DAVADMIN_SESSION_KEY_FILE", default_value = "/etc/webdav/session.key")]
    pub session_key_file: PathBuf,
    #[arg(long, env = "DAVADMIN_SESSION_HOURS", default_value_t = 8)]
    pub session_hours: u64,
    #[arg(long, env = "DAVADMIN_TRUST_PROXY_HEADERS", default_value_t = false)]
    pub trust_proxy_headers: bool,
    #[arg(long, env = "DAVADMIN_PRODUCTION", default_value_t = false)]
    pub production: bool,
}

#[derive(Debug, Clone)]
pub struct ValidatedConfig {
    pub listen: SocketAddr,
    pub base_path: String,
    pub dav_base_url: String,
    pub users_file: PathBuf,
    pub groups_file: PathBuf,
    pub admin_file: PathBuf,
    pub metadata_file: PathBuf,
    pub data_root: PathBuf,
    pub htpasswd_path: PathBuf,
    pub apache_config_dir: PathBuf,
    pub bcrypt_cost: u8,
    pub session_key: Vec<u8>,
    pub session_seconds: i64,
    pub trust_proxy_headers: bool,
    pub secure_cookie: bool,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("基础路径必须以 / 开头，且不能包含空白、? 或 #")]
    InvalidBasePath,
    #[error("WebDAV 公共地址必须是根路径或 HTTP(S) 地址，且不能包含查询、片段或路径穿越")]
    InvalidDavBaseUrl,
    #[error("生产模式的 WebDAV 绝对地址必须使用 HTTPS")]
    InsecureDavBaseUrl,
    #[error("bcrypt cost 必须在 4 到 17 之间")]
    InvalidCost,
    #[error("会话时长必须在 1 到 168 小时之间")]
    InvalidSessionDuration,
    #[error("缺少或无法读取必要文件: {0}")]
    MissingFile(&'static str),
    #[error("目标路径不可写: {0}")]
    NotWritable(&'static str),
    #[error("无法保留 {0} 的所有者/属组；请为所在目录启用 setgid (chmod g+s) 或将服务账号加入目标属组（例如 SupplementaryGroups=www-data）")]
    CannotPreserveOwnership(&'static str),
    #[error("WebDAV 数据根目录无效")]
    InvalidDataRoot,
    #[error("会话密钥至少需要 32 字节")]
    WeakSessionKey,
    #[cfg(unix)]
    #[error("会话密钥文件权限过宽；仅允许所有者访问")]
    InsecureSessionKeyPermissions,
}

impl Config {
    pub fn validate(self) -> Result<ValidatedConfig, ConfigError> {
        let base_path = normalize_base_path(&self.base_path)?;
        let dav_base_url = normalize_dav_base_url(&self.dav_base_url, self.production)?;
        if !(4..=17).contains(&self.bcrypt_cost) { return Err(ConfigError::InvalidCost); }
        if !(1..=168).contains(&self.session_hours) {
            return Err(ConfigError::InvalidSessionDuration);
        }
        require_readable_file(&self.users_file, "WebDAV 密码文件")?;
        require_readable_file(&self.groups_file, "WebDAV 授权组文件")?;
        require_readable_file(&self.admin_file, "管理员密码文件")?;
        require_executable_file(&self.htpasswd_path, "htpasswd 程序")?;
        require_readable_file(&self.session_key_file, "会话密钥文件")?;
        ensure_writable_file(&self.users_file, "WebDAV 密码文件")?;
        ensure_writable_file(&self.groups_file, "WebDAV 授权组文件")?;
        ensure_metadata_target(&self.metadata_file)?;
        ensure_writable_directory(&self.data_root)?;
        check_secret_permissions(&self.session_key_file)?;
        let session_key = fs::read(&self.session_key_file)
            .map_err(|_| ConfigError::MissingFile("会话密钥文件"))?;
        if session_key.len() < 32 { return Err(ConfigError::WeakSessionKey); }

        Ok(ValidatedConfig {
            listen: self.listen,
            base_path,
            dav_base_url,
            users_file: self.users_file,
            groups_file: self.groups_file,
            admin_file: self.admin_file,
            metadata_file: self.metadata_file,
            data_root: self.data_root,
            htpasswd_path: self.htpasswd_path,
            apache_config_dir: self.apache_config_dir,
            bcrypt_cost: self.bcrypt_cost,
            session_key,
            session_seconds: (self.session_hours * 3600) as i64,
            trust_proxy_headers: self.trust_proxy_headers,
            secure_cookie: self.production,
        })
    }
}

fn normalize_base_path(value: &str) -> Result<String, ConfigError> {
    let value = value.trim();
    if !value.starts_with('/') || value.contains(|c: char| c.is_whitespace() || c == '?' || c == '#') {
        return Err(ConfigError::InvalidBasePath);
    }
    let normalized = value.trim_end_matches('/');
    Ok(if normalized.is_empty() { "/" } else { normalized }.to_owned())
}

fn normalize_dav_base_url(value: &str, production: bool) -> Result<String, ConfigError> {
    let value = value.trim();
    if value.is_empty()
        || value.contains(|ch: char| ch.is_whitespace() || ch == '?' || ch == '#')
        || value.split('/').any(|segment| segment == ".." || segment == ".")
    {
        return Err(ConfigError::InvalidDavBaseUrl);
    }
    let root_relative = value.starts_with('/') && !value.starts_with("//");
    let https = value.starts_with("https://");
    let http = value.starts_with("http://");
    if !root_relative && !https && !http { return Err(ConfigError::InvalidDavBaseUrl); }
    if production && http { return Err(ConfigError::InsecureDavBaseUrl); }
    if https || http {
        let rest = value.split_once("://").map(|(_, rest)| rest).unwrap_or("");
        let host = rest.split('/').next().unwrap_or("");
        if host.is_empty() { return Err(ConfigError::InvalidDavBaseUrl); }
    }
    let normalized = value.trim_end_matches('/');
    if normalized.is_empty() { return Err(ConfigError::InvalidDavBaseUrl); }
    Ok(normalized.to_owned())
}

fn require_readable_file(path: &Path, label: &'static str) -> Result<(), ConfigError> {
    if !path.is_file() { return Err(ConfigError::MissingFile(label)); }
    File::open(path).map(|_| ()).map_err(|_| ConfigError::MissingFile(label))
}

fn require_executable_file(path: &Path, label: &'static str) -> Result<(), ConfigError> {
    if !path.is_file() { return Err(ConfigError::MissingFile(label)); }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).map_err(|_| ConfigError::MissingFile(label))?.permissions().mode();
        if mode & 0o111 == 0 { return Err(ConfigError::MissingFile(label)); }
    }
    Ok(())
}

fn ensure_writable_file(path: &Path, label: &'static str) -> Result<(), ConfigError> {
    OpenOptions::new().write(true).open(path).map_err(|_| ConfigError::NotWritable(label))?;
    let parent = store::parent_dir(path);
    let temp = NamedTempFile::new_in(parent).map_err(|_| ConfigError::NotWritable(label))?;
    let existing = fs::metadata(path).map_err(|_| ConfigError::MissingFile(label))?;
    store::preserve_ownership(temp.as_file(), &existing)
        .map_err(|_| ConfigError::CannotPreserveOwnership(label))?;
    Ok(())
}

fn ensure_metadata_target(path: &Path) -> Result<(), ConfigError> {
    if path.exists() {
        require_readable_file(path, "元数据文件")?;
        return ensure_writable_file(path, "元数据文件");
    }
    let parent = store::parent_dir(path);
    NamedTempFile::new_in(parent)
        .map(|_| ())
        .map_err(|_| ConfigError::NotWritable("元数据目录"))
}

fn ensure_writable_directory(path: &Path) -> Result<(), ConfigError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| ConfigError::InvalidDataRoot)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(ConfigError::InvalidDataRoot);
    }
    NamedTempFile::new_in(path).map(|_| ())
        .map_err(|_| ConfigError::NotWritable("WebDAV 数据根目录"))
}

#[cfg(unix)]
fn check_secret_permissions(path: &Path) -> Result<(), ConfigError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).map_err(|_| ConfigError::MissingFile("会话密钥文件"))?
        .permissions().mode();
    if mode & 0o077 != 0 { Err(ConfigError::InsecureSessionKeyPermissions) } else { Ok(()) }
}

#[cfg(not(unix))]
fn check_secret_permissions(_path: &Path) -> Result<(), ConfigError> { Ok(()) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_paths_are_normalized() {
        assert_eq!(normalize_base_path(" /dav-admin/ ").unwrap(), "/dav-admin");
        assert_eq!(normalize_base_path("/").unwrap(), "/");
        assert!(normalize_base_path("dav-admin").is_err());
    }

    #[test]
    fn dav_urls_are_validated() {
        assert_eq!(normalize_dav_base_url("/dav/", true).unwrap(), "/dav");
        assert_eq!(
            normalize_dav_base_url("https://dav.example.com/dav/", true).unwrap(),
            "https://dav.example.com/dav"
        );
        assert!(normalize_dav_base_url("http://dav.example.com/dav", true).is_err());
        assert!(normalize_dav_base_url("/dav/../secret", false).is_err());
        assert!(normalize_dav_base_url("https://", true).is_err());
        assert!(normalize_dav_base_url("https:///dav", true).is_err());
    }

    #[test]
    fn metadata_target_requires_writable_parent_directory() {
        let dir = tempfile::tempdir().unwrap();
        let missing_parent = dir.path().join("missing/metadata.json");
        assert!(ensure_metadata_target(&missing_parent).is_err());
        let valid = dir.path().join("metadata.json");
        assert!(ensure_metadata_target(&valid).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn require_readable_file_rejects_unreadable_file() {
        use std::os::unix::fs::PermissionsExt;
        // Root ignores mode 0000 read checks, so skip when running as root.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("admin.htpasswd");
        fs::write(&file, "admin:hash\n").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        let probe_readable = File::open(&file).is_ok();
        if !probe_readable {
            assert!(matches!(
                require_readable_file(&file, "管理员密码文件"),
                Err(ConfigError::MissingFile("管理员密码文件"))
            ));
        }
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    }
}
