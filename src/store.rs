use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use fs2::FileExt;
use tempfile::NamedTempFile;
use thiserror::Error;

use crate::model::{Metadata, SCHEMA_VERSION};

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("文件或目录操作失败: {0}")]
    Io(#[from] std::io::Error),
    #[error("无法保留 {} 的所有者/属组 ({owner}): {source}", path.display())]
    PreserveOwnership {
        path: PathBuf,
        owner: String,
        #[source]
        source: std::io::Error,
    },
    #[error("密码文件格式损坏")]
    CorruptCredentials,
    #[error("授权组文件格式损坏")]
    CorruptAuthorization,
    #[error("元数据格式损坏或版本不受支持")]
    CorruptMetadata,
    #[error("WebDAV 数据目录不安全或不是目录")]
    UnsafeDataPath,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CredentialLine {
    Record { username: String, raw: String },
    Other(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct CredentialDocument {
    lines: Vec<CredentialLine>,
}

impl CredentialDocument {
    fn parse(content: &str) -> Result<Self, StoreError> {
        let mut lines = Vec::new();
        for raw in content.lines() {
            if raw.trim().is_empty() || raw.trim_start().starts_with('#') {
                lines.push(CredentialLine::Other(raw.to_owned()));
                continue;
            }
            let (username, hash) = raw.split_once(':').ok_or(StoreError::CorruptCredentials)?;
            if username.is_empty()
                || username.chars().any(|ch| ch.is_control() || ch.is_whitespace())
                || hash.is_empty()
                || hash.chars().any(char::is_control)
            {
                return Err(StoreError::CorruptCredentials);
            }
            lines.push(CredentialLine::Record {
                username: username.to_owned(),
                raw: raw.to_owned(),
            });
        }
        Ok(Self { lines })
    }

    fn usernames(&self) -> HashSet<String> {
        self.lines.iter().filter_map(|line| match line {
            CredentialLine::Record { username, .. } => Some(username.clone()),
            CredentialLine::Other(_) => None,
        }).collect()
    }

    fn upsert(&mut self, username: &str, record: String) {
        let first = self.lines.iter().position(|line| {
            matches!(line, CredentialLine::Record { username: candidate, .. } if candidate == username)
        });
        self.lines.retain(|line| {
            !matches!(line, CredentialLine::Record { username: candidate, .. } if candidate == username)
        });
        let line = CredentialLine::Record { username: username.to_owned(), raw: record };
        if let Some(index) = first {
            self.lines.insert(index.min(self.lines.len()), line);
        } else {
            self.lines.push(line);
        }
    }

    fn remove(&mut self, usernames: &HashSet<String>) -> usize {
        let before = self.lines.len();
        self.lines.retain(|line| {
            !matches!(line, CredentialLine::Record { username, .. } if usernames.contains(username))
        });
        before - self.lines.len()
    }

    fn serialize(&self) -> String {
        if self.lines.is_empty() { return String::new(); }
        let mut output = self.lines.iter().map(|line| match line {
            CredentialLine::Record { raw, .. } | CredentialLine::Other(raw) => raw.as_str(),
        }).collect::<Vec<_>>().join("\n");
        output.push('\n');
        output
    }
}

#[derive(Debug, Clone)]
pub struct CredentialStore {
    path: PathBuf,
    lock_path: PathBuf,
}

impl CredentialStore {
    pub fn new(path: PathBuf) -> Self {
        let lock_path = sibling_lock_path(&path);
        Self { path, lock_path }
    }

    pub fn usernames(&self) -> Result<HashSet<String>, StoreError> {
        let _lock = FileLock::shared(&self.lock_path)?;
        Ok(self.read_document()?.usernames())
    }

    pub fn upsert_many(&self, records: Vec<(String, String)>) -> Result<(), StoreError> {
        for (username, record) in &records { validate_record(username, record)?; }
        let _lock = FileLock::exclusive(&self.lock_path)?;
        let mut document = self.read_document()?;
        for (username, record) in records { document.upsert(&username, record); }
        atomic_write(&self.path, document.serialize().as_bytes(), true)
    }

    pub fn upsert(&self, username: &str, record: String) -> Result<(), StoreError> {
        self.upsert_many(vec![(username.to_owned(), record)])
    }

    pub fn remove(&self, usernames: &HashSet<String>) -> Result<usize, StoreError> {
        let _lock = FileLock::exclusive(&self.lock_path)?;
        let mut document = self.read_document()?;
        let removed = document.remove(usernames);
        if removed > 0 { atomic_write(&self.path, document.serialize().as_bytes(), true)?; }
        Ok(removed)
    }

    fn read_document(&self) -> Result<CredentialDocument, StoreError> {
        let mut content = String::new();
        File::open(&self.path)?.read_to_string(&mut content)?;
        CredentialDocument::parse(&content)
    }
}

#[derive(Debug, Clone)]
pub struct AuthorizationStore {
    path: PathBuf,
    lock_path: PathBuf,
}

impl AuthorizationStore {
    pub fn new(path: PathBuf) -> Self {
        let lock_path = sibling_lock_path(&path);
        Self { path, lock_path }
    }

    pub fn load(&self) -> Result<BTreeMap<String, Vec<String>>, StoreError> {
        let _lock = FileLock::shared(&self.lock_path)?;
        let content = fs::read_to_string(&self.path)?;
        parse_groups(&content)
    }

    pub fn save(&self, groups: &BTreeMap<String, Vec<String>>) -> Result<(), StoreError> {
        validate_groups(groups)?;
        let _lock = FileLock::exclusive(&self.lock_path)?;
        atomic_write(&self.path, serialize_groups(groups).as_bytes(), true)
    }
}

fn parse_groups(content: &str) -> Result<BTreeMap<String, Vec<String>>, StoreError> {
    let mut groups = BTreeMap::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let (name, members) = line.split_once(':').ok_or(StoreError::CorruptAuthorization)?;
        if !valid_group_token(name) || groups.contains_key(name) {
            return Err(StoreError::CorruptAuthorization);
        }
        let members: Vec<String> = members.split_whitespace().map(str::to_owned).collect();
        let mut seen = HashSet::new();
        if members.iter().any(|member| !valid_group_token(member) || !seen.insert(member.clone())) {
            return Err(StoreError::CorruptAuthorization);
        }
        groups.insert(name.to_owned(), members);
    }
    Ok(groups)
}

fn validate_groups(groups: &BTreeMap<String, Vec<String>>) -> Result<(), StoreError> {
    for (name, members) in groups {
        let mut seen = HashSet::new();
        if !valid_group_token(name)
            || members.iter().any(|member| !valid_group_token(member) || !seen.insert(member))
        {
            return Err(StoreError::CorruptAuthorization);
        }
    }
    Ok(())
}

fn valid_group_token(value: &str) -> bool {
    !value.is_empty()
        && !value.chars().any(|ch| ch.is_control() || ch.is_whitespace() || ch == ':')
}

fn serialize_groups(groups: &BTreeMap<String, Vec<String>>) -> String {
    let mut output = String::new();
    for (name, members) in groups {
        output.push_str(name);
        output.push(':');
        if !members.is_empty() {
            output.push(' ');
            output.push_str(&members.join(" "));
        }
        output.push('\n');
    }
    output
}

#[derive(Debug, Clone)]
pub struct MetadataStore {
    path: PathBuf,
    lock_path: PathBuf,
}

impl MetadataStore {
    pub fn new(path: PathBuf) -> Self {
        let lock_path = sibling_lock_path(&path);
        Self { path, lock_path }
    }

    pub fn load(&self) -> Result<Metadata, StoreError> {
        let _lock = FileLock::shared(&self.lock_path)?;
        if !self.path.exists() { return Ok(Metadata::default()); }
        let content = fs::read(&self.path)?;
        let metadata: Metadata = serde_json::from_slice(&content)
            .map_err(|_| StoreError::CorruptMetadata)?;
        if metadata.schema_version != SCHEMA_VERSION || !metadata.validate() {
            return Err(StoreError::CorruptMetadata);
        }
        Ok(metadata)
    }

    pub fn save(&self, metadata: &Metadata) -> Result<(), StoreError> {
        let _lock = FileLock::exclusive(&self.lock_path)?;
        let mut content = serde_json::to_vec_pretty(metadata)
            .map_err(|_| StoreError::CorruptMetadata)?;
        content.push(b'\n');
        atomic_write(&self.path, &content, self.path.exists())
    }
}

#[derive(Debug, Clone)]
pub struct ApplicationDirectories {
    root: PathBuf,
}

impl ApplicationDirectories {
    pub fn new(root: PathBuf) -> Self { Self { root } }

    pub fn ensure(&self, user_id: &str, application_id: &str) -> Result<PathBuf, StoreError> {
        ensure_existing_directory(&self.root)?;
        let user = ensure_child_directory(&self.root, user_id)?;
        ensure_child_directory(&user, application_id)
    }

    pub fn storage_path(&self, user_id: &str, application_id: &str) -> PathBuf {
        self.root.join(user_id).join(application_id)
    }
}

fn ensure_existing_directory(path: &Path) -> Result<(), StoreError> {
    let metadata = fs::symlink_metadata(path).map_err(StoreError::Io)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        Err(StoreError::UnsafeDataPath)
    } else {
        Ok(())
    }
}

fn ensure_child_directory(parent: &Path, name: &str) -> Result<PathBuf, StoreError> {
    ensure_existing_directory(parent)?;
    let path = parent.join(name);
    match fs::create_dir(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(StoreError::Io(error)),
    }
    ensure_existing_directory(&path)?;
    set_directory_permissions(&path)?;
    Ok(path)
}

#[cfg(unix)]
fn set_directory_permissions(path: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = fs::metadata(path)?.permissions().mode();
    if directory_mode_is_ready(mode) {
        return Ok(());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o2770))?;
    Ok(())
}

#[cfg(unix)]
fn directory_mode_is_ready(mode: u32) -> bool {
    mode & 0o7777 == 0o2770
}

#[cfg(not(unix))]
fn set_directory_permissions(_path: &Path) -> Result<(), StoreError> { Ok(()) }

struct FileLock(File);

impl FileLock {
    fn shared(path: &Path) -> Result<Self, StoreError> {
        let file = open_lock(path)?;
        file.lock_shared()?;
        Ok(Self(file))
    }

    fn exclusive(path: &Path) -> Result<Self, StoreError> {
        let file = open_lock(path)?;
        file.lock_exclusive()?;
        Ok(Self(file))
    }
}

impl Drop for FileLock {
    fn drop(&mut self) { let _ = self.0.unlock(); }
}

fn open_lock(path: &Path) -> Result<File, StoreError> {
    let mut options = OpenOptions::new();
    options.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

fn sibling_lock_path(path: &Path) -> PathBuf {
    let name = path.file_name().and_then(|name| name.to_str()).unwrap_or("davadmin");
    path.with_file_name(format!(".{name}.lock"))
}

fn validate_record(username: &str, record: &str) -> Result<(), StoreError> {
    if record.starts_with(&format!("{username}:")) && !record.contains(['\r', '\n']) {
        Ok(())
    } else {
        Err(StoreError::CorruptCredentials)
    }
}

pub(crate) fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn atomic_write(path: &Path, contents: &[u8], preserve_permissions: bool) -> Result<(), StoreError> {
    let parent = parent_dir(path);
    let existing = preserve_permissions.then(|| fs::metadata(path)).transpose()?;
    let mut temp = NamedTempFile::new_in(parent)?;
    temp.write_all(contents)?;
    temp.flush()?;
    if let Some(existing) = &existing {
        preserve_ownership(temp.as_file(), existing).map_err(|source| {
            StoreError::PreserveOwnership {
                path: path.to_path_buf(),
                owner: ownership_description(existing),
                source,
            }
        })?;
        set_preserved_permissions(temp.as_file(), existing)?;
    } else {
        set_private_permissions(temp.as_file())?;
    }
    temp.as_file().sync_all()?;
    let source = temp.into_temp_path().keep().map_err(|error| StoreError::Io(error.error))?;
    if let Err(error) = replace_file(&source, path) {
        let _ = fs::remove_file(&source);
        return Err(StoreError::Io(error));
    }
    if let Ok(directory) = File::open(parent) { let _ = directory.sync_all(); }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn preserve_ownership(file: &File, existing: &fs::Metadata) -> Result<(), std::io::Error> {
    use std::os::unix::fs::{MetadataExt, fchown};

    let current = file.metadata()?;
    let uid = (current.uid() != existing.uid()).then_some(existing.uid());
    let gid = (current.gid() != existing.gid()).then_some(existing.gid());
    if uid.is_some() || gid.is_some() {
        fchown(file, uid, gid)?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn preserve_ownership(_file: &File, _existing: &fs::Metadata) -> Result<(), std::io::Error> {
    Ok(())
}

#[cfg(unix)]
fn ownership_description(metadata: &fs::Metadata) -> String {
    use std::os::unix::fs::MetadataExt;
    format!("{}:{}", metadata.uid(), metadata.gid())
}

#[cfg(not(unix))]
fn ownership_description(_metadata: &fs::Metadata) -> String {
    String::from("unknown")
}

#[cfg(unix)]
fn set_preserved_permissions(file: &File, existing: &fs::Metadata) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(existing.permissions().mode() & 0o777))
}

#[cfg(not(unix))]
fn set_preserved_permissions(file: &File, existing: &fs::Metadata) -> Result<(), std::io::Error> {
    file.set_permissions(existing.permissions())
}

#[cfg(unix)]
fn set_private_permissions(file: &File) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_private_permissions(_file: &File) -> Result<(), std::io::Error> { Ok(()) }

#[cfg(not(windows))]
fn replace_file(source: &Path, destination: &Path) -> Result<(), std::io::Error> {
    fs::rename(source, destination)
}

#[cfg(windows)]
fn replace_file(source: &Path, destination: &Path) -> Result<(), std::io::Error> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let destination: Vec<u16> = destination.as_os_str().encode_wide().chain(Some(0)).collect();
    let result = unsafe {
        MoveFileExW(source.as_ptr(), destination.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
    };
    if result == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Application, DeviceCredential, PrimaryUser, UserDevice};

    #[test]
    fn parsing_deduplicates_and_preserves_comments() {
        let mut doc = CredentialDocument::parse(
            "# managed elsewhere\nalice:old\nbob:hash\nalice:duplicate\n",
        ).unwrap();
        doc.upsert("alice", "alice:new".into());
        assert_eq!(doc.serialize(), "# managed elsewhere\nalice:new\nbob:hash\n");
    }

    #[test]
    fn credential_store_updates_and_removes_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.htpasswd");
        fs::write(&path, "# note\nold:hash\n").unwrap();
        let store = CredentialStore::new(path.clone());
        store.upsert_many(vec![
            ("phone".into(), "phone:$2y$12$fake".into()),
            ("laptop".into(), "laptop:$2y$12$fake".into()),
        ]).unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("phone:$2y$12$fake"));
        assert!(contents.contains("laptop:$2y$12$fake"));
        store.remove(&HashSet::from(["old".to_owned()])).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("old:hash"));
    }

    #[test]
    fn authorization_store_round_trips_sorted_groups() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("apps.groups");
        fs::write(&path, "").unwrap();
        let store = AuthorizationStore::new(path.clone());
        let groups = BTreeMap::from([
            ("davadmin.alice.joplin".into(), vec!["alice.joplin.phone".into()]),
            ("davadmin.alice.infuse".into(), vec!["alice.infuse.phone".into()]),
        ]);
        store.save(&groups).unwrap();
        assert_eq!(store.load().unwrap(), groups);
        assert!(fs::read_to_string(path).unwrap().starts_with("davadmin.alice.infuse:"));
    }

    #[test]
    fn reconciliation_never_reactivates_missing_authorization() {
        let timestamp = "2026-01-01T00:00:00Z".to_owned();
        let mut metadata = Metadata {
            schema_version: SCHEMA_VERSION,
            users: vec![PrimaryUser {
                id: "alice".into(),
                display_name: "Alice".into(),
                created_at: timestamp.clone(),
                updated_at: timestamp.clone(),
                devices: vec![UserDevice {
                    id: "phone".into(),
                    display_name: "Phone".into(),
                    created_at: timestamp.clone(),
                    updated_at: timestamp.clone(),
                }],
                applications: vec![Application {
                    id: "joplin".into(),
                    display_name: "Joplin".into(),
                    credentials: vec![DeviceCredential {
                        device_id: "phone".into(),
                        username: "alice.joplin.phone".into(),
                        created_at: timestamp.clone(),
                        updated_at: timestamp.clone(),
                    }],
                    created_at: timestamp.clone(),
                    updated_at: timestamp,
                }],
            }],
        };
        let credentials = HashSet::from(["alice.joplin.phone".to_owned()]);
        assert_eq!(metadata.reconcile(&credentials, &BTreeMap::new()), 1);
        assert!(metadata.users[0].applications[0].credentials.is_empty());
    }

    #[test]
    fn application_directories_are_created_and_never_replaced() {
        let external_root = std::env::var_os("DAVADMIN_TEST_DATA_ROOT").map(PathBuf::from);
        let temporary = if external_root.is_none() {
            Some(tempfile::tempdir().unwrap())
        } else {
            None
        };
        let root = external_root
            .as_deref()
            .unwrap_or_else(|| temporary.as_ref().unwrap().path());
        #[cfg(unix)]
        if external_root.is_none() {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root, fs::Permissions::from_mode(0o2770)).unwrap();
        }
        let directories = ApplicationDirectories::new(root.to_owned());
        let path = directories.ensure("alice", "joplin").unwrap();
        assert!(path.is_dir());
        assert_eq!(directories.ensure("alice", "joplin").unwrap(), path);
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            assert!(directory_mode_is_ready(
                fs::metadata(path).unwrap().permissions().mode()
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn inherited_setgid_mode_skips_redundant_permission_change() {
        assert!(directory_mode_is_ready(0o2770));
        assert!(!directory_mode_is_ready(0o0770));
        assert!(!directory_mode_is_ready(0o2750));
    }

    #[test]
    fn io_errors_include_the_operating_system_cause() {
        let error = StoreError::Io(std::io::Error::from_raw_os_error(1)).to_string();
        assert!(error.contains("os error 1"));
    }

    #[test]
    fn corrupt_files_are_rejected_without_rewrite() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.htpasswd");
        fs::write(&path, "valid:hash\nthis line is broken\n").unwrap();
        let original = fs::read(&path).unwrap();
        let store = CredentialStore::new(path.clone());
        assert!(matches!(store.usernames(), Err(StoreError::CorruptCredentials)));
        assert!(matches!(store.upsert("new", "new:$2y$12$fake".into()), Err(StoreError::CorruptCredentials)));
        assert_eq!(fs::read(path).unwrap(), original);
    }

    #[test]
    fn concurrent_updates_do_not_lose_records() {
        use std::sync::{Arc, Barrier};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.htpasswd");
        fs::write(&path, "# shared\n").unwrap();
        let store = Arc::new(CredentialStore::new(path));
        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8).map(|index| {
            let store = store.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                let username = format!("device-{index}");
                store.upsert(&username, format!("{username}:$2y$12$fake")).unwrap();
            })
        }).collect();
        for handle in handles { handle.join().unwrap(); }
        assert_eq!(store.usernames().unwrap().len(), 8);
    }

    #[cfg(unix)]
    #[test]
    fn credential_permissions_and_ownership_are_preserved() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.htpasswd");
        fs::write(&path, "old:hash\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let before = fs::metadata(&path).unwrap();
        CredentialStore::new(path.clone()).upsert("new", "new:$2y$12$fake".into()).unwrap();
        let after = fs::metadata(&path).unwrap();
        assert_eq!(after.uid(), before.uid());
        assert_eq!(after.gid(), before.gid());
        assert_eq!(after.permissions().mode() & 0o777, 0o640);
        let lock_mode = fs::metadata(sibling_lock_path(&path))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(lock_mode, 0o600);
    }

    #[test]
    fn parent_dir_handles_bare_filenames() {
        assert_eq!(parent_dir(Path::new("users.htpasswd")), Path::new("."));
        assert_eq!(parent_dir(Path::new("/etc/webdav/users.htpasswd")), Path::new("/etc/webdav"));
    }

    #[test]
    fn metadata_load_rejects_invalid_or_duplicate_identifiers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("metadata.json");
        fs::write(
            &path,
            r#"{"schemaVersion":2,"users":[{"id":"../escape","displayName":"Bad","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z","devices":[],"applications":[]}]}"#,
        )
        .unwrap();
        assert!(matches!(MetadataStore::new(path.clone()).load(), Err(StoreError::CorruptMetadata)));

        fs::write(
            &path,
            r#"{"schemaVersion":2,"users":[{"id":"alice","displayName":"A","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z","devices":[],"applications":[]},{"id":"alice","displayName":"B","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z","devices":[],"applications":[]}]}"#,
        )
        .unwrap();
        assert!(matches!(MetadataStore::new(path).load(), Err(StoreError::CorruptMetadata)));
    }
}
