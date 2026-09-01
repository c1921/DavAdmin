use std::{
    collections::{BTreeSet, HashSet},
    fs,
    path::{Component, Path, PathBuf},
};

use serde::Serialize;

use crate::config::ValidatedConfig;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentReport {
    pub apache: ApacheReport,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApacheReport {
    pub config_directory: String,
    pub checked_files: Vec<String>,
    pub checks: Vec<ApacheCheck>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApacheCheck {
    pub id: &'static str,
    pub ok: bool,
    pub message: String,
}

#[derive(Default)]
struct ScanResult {
    checked_files: BTreeSet<PathBuf>,
    user_files: BTreeSet<PathBuf>,
    group_files: BTreeSet<PathBuf>,
    has_location_match: bool,
    has_require_group: bool,
    warnings: Vec<String>,
}

pub fn check_environment(config: &ValidatedConfig) -> EnvironmentReport {
    let config_directory = absolutize(&config.apache_config_dir, Path::new("."));
    let sites_enabled = config_directory.join("sites-enabled");
    let mut scan = ScanResult::default();
    let mut visited = HashSet::new();
    scan_path(
        &sites_enabled,
        &config_directory,
        false,
        &mut visited,
        &mut scan,
    );

    let expected_users = absolutize(&config.users_file, Path::new("."));
    let expected_groups = absolutize(&config.groups_file, Path::new("."));
    let users_ok = !scan.user_files.is_empty()
        && scan
            .user_files
            .iter()
            .all(|path| paths_equivalent(path, &expected_users));
    let groups_ok = !scan.group_files.is_empty()
        && scan
            .group_files
            .iter()
            .all(|path| paths_equivalent(path, &expected_groups));
    let authorization_ok = scan.has_location_match && scan.has_require_group;

    let users_message = if scan.user_files.is_empty() {
        "未找到 AuthUserFile —— WebDAV 认证未启用，面板凭据不会生效".to_owned()
    } else if users_ok {
        format!(
            "AuthUserFile 指向 DavAdmin 密码文件 {}",
            expected_users.display()
        )
    } else {
        format!(
            "AuthUserFile 指向 {}，不是 DavAdmin 管理的 {} —— 面板创建的凭据不会生效",
            display_paths(&scan.user_files),
            expected_users.display()
        )
    };
    let groups_message = if scan.group_files.is_empty() {
        "未找到 AuthGroupFile —— v2 应用分组授权未配置，新应用凭据无法访问 WebDAV".to_owned()
    } else if groups_ok {
        format!(
            "AuthGroupFile 指向 DavAdmin 授权组文件 {}",
            expected_groups.display()
        )
    } else {
        format!(
            "AuthGroupFile 指向 {}，不是 DavAdmin 管理的 {} —— 应用分组授权不会生效",
            display_paths(&scan.group_files),
            expected_groups.display()
        )
    };
    let authorization_message = if authorization_ok {
        "v2 通配授权（LocationMatch + Require group）已配置".to_owned()
    } else {
        "未找到 LocationMatch + Require group 模式 —— v2 通配授权未配置".to_owned()
    };

    let checks = vec![
        ApacheCheck {
            id: "authUserFile",
            ok: users_ok,
            message: users_message,
        },
        ApacheCheck {
            id: "authGroupFile",
            ok: groups_ok,
            message: groups_message,
        },
        ApacheCheck {
            id: "locationMatchRequireGroup",
            ok: authorization_ok,
            message: authorization_message,
        },
    ];
    let mut warnings = scan.warnings;
    warnings.extend(
        checks
            .iter()
            .filter(|check| !check.ok)
            .map(|check| check.message.clone()),
    );

    EnvironmentReport {
        apache: ApacheReport {
            config_directory: config_directory.display().to_string(),
            checked_files: scan
                .checked_files
                .into_iter()
                .map(|path| path.display().to_string())
                .collect(),
            checks,
            warnings,
        },
    }
}

fn scan_path(
    path: &Path,
    config_directory: &Path,
    optional: bool,
    visited: &mut HashSet<PathBuf>,
    result: &mut ScanResult,
) {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            if !optional {
                result
                    .warnings
                    .push(format!("无法读取 Apache 配置 {}：{error}", path.display()));
            }
            return;
        }
    };
    let identity = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(identity.clone()) {
        return;
    }

    if metadata.is_dir() {
        let entries = match fs::read_dir(path) {
            Ok(entries) => entries,
            Err(error) => {
                result.warnings.push(format!(
                    "无法读取 Apache 配置目录 {}：{error}",
                    path.display()
                ));
                return;
            }
        };
        let mut paths = Vec::new();
        for entry in entries {
            match entry {
                Ok(entry) => paths.push(entry.path()),
                Err(error) => result.warnings.push(format!(
                    "无法遍历 Apache 配置目录 {}：{error}",
                    path.display()
                )),
            }
        }
        paths.sort();
        for entry in paths {
            scan_path(&entry, config_directory, false, visited, result);
        }
        return;
    }
    if !metadata.is_file() {
        return;
    }

    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            result
                .warnings
                .push(format!("无法读取 Apache 配置 {}：{error}", path.display()));
            return;
        }
    };
    result.checked_files.insert(identity);
    let text = String::from_utf8_lossy(&bytes);
    for line in logical_lines(&text) {
        let Some((name, value)) = parse_directive(&line) else {
            continue;
        };
        if name.eq_ignore_ascii_case("AuthUserFile") {
            if let Some(value) = first_argument(value) {
                result
                    .user_files
                    .insert(absolutize(Path::new(&value), config_directory));
            }
        } else if name.eq_ignore_ascii_case("AuthGroupFile") {
            if let Some(value) = first_argument(value) {
                result
                    .group_files
                    .insert(absolutize(Path::new(&value), config_directory));
            }
        } else if name.eq_ignore_ascii_case("Require") {
            result.has_require_group |= first_argument(value)
                .is_some_and(|provider| provider.eq_ignore_ascii_case("group"));
        } else if name.eq_ignore_ascii_case("Include")
            || name.eq_ignore_ascii_case("IncludeOptional")
        {
            let include_optional = name.eq_ignore_ascii_case("IncludeOptional");
            if let Some(value) = first_argument(value) {
                let include = absolutize(Path::new(&value), config_directory);
                let matches = expand_include(&include);
                if matches.is_empty() {
                    if !include_optional {
                        result.warnings.push(format!(
                            "Apache Include 未匹配到配置：{}",
                            include.display()
                        ));
                    }
                } else {
                    for included in matches {
                        scan_path(
                            &included,
                            config_directory,
                            include_optional,
                            visited,
                            result,
                        );
                    }
                }
            }
        }
        result.has_location_match |= name.eq_ignore_ascii_case("<LocationMatch");
    }
}

fn logical_lines(text: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for raw in text.lines() {
        let clean = strip_comment(raw).trim();
        if clean.is_empty() {
            continue;
        }
        let continued = clean.ends_with('\\');
        current.push_str(clean.trim_end_matches('\\'));
        if continued {
            current.push(' ');
        } else {
            lines.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    for (index, ch) in line.char_indices() {
        match ch {
            '\'' | '"' if quote == Some(ch) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(ch),
            '#' if quote.is_none() => return &line[..index],
            _ => {}
        }
    }
    line
}

fn parse_directive(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    let split = line.find(char::is_whitespace).unwrap_or(line.len());
    let name = &line[..split];
    if name.is_empty() {
        return None;
    }
    Some((name, line[split..].trim()))
}

fn first_argument(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let first = value.chars().next()?;
    if first == '\'' || first == '"' {
        let rest = &value[first.len_utf8()..];
        let end = rest.find(first).unwrap_or(rest.len());
        Some(rest[..end].to_owned())
    } else {
        Some(value.split_whitespace().next()?.to_owned())
    }
}

fn expand_include(path: &Path) -> Vec<PathBuf> {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return Vec::new();
    };
    if !name.contains('*') && !name.contains('?') {
        return path
            .exists()
            .then(|| path.to_path_buf())
            .into_iter()
            .collect();
    }
    let Some(parent) = path.parent() else {
        return Vec::new();
    };
    let parent_text = parent.to_string_lossy();
    if parent_text.contains('*') || parent_text.contains('?') {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut matches: Vec<_> = entries
        .filter_map(Result::ok)
        .filter(|entry| wildcard_match(name, &entry.file_name().to_string_lossy()))
        .map(|entry| entry.path())
        .collect();
    matches.sort();
    matches
}

fn wildcard_match(pattern: &str, value: &str) -> bool {
    let pattern = pattern.as_bytes();
    let value = value.as_bytes();
    let (mut p, mut v, mut star, mut retry) = (0, 0, None, 0);
    while v < value.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == value[v]) {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            p += 1;
            retry = v;
        } else if let Some(position) = star {
            p = position + 1;
            retry += 1;
            v = retry;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

fn absolutize(path: &Path, base: &Path) -> PathBuf {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    normalize_path(&path)
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            _ => normalized.push(component.as_os_str()),
        }
    }
    normalized
}

fn paths_equivalent(left: &Path, right: &Path) -> bool {
    match (fs::canonicalize(left), fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => normalize_path(left) == normalize_path(right),
    }
}

fn display_paths(paths: &BTreeSet<PathBuf>) -> String {
    let values: Vec<_> = paths
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    format!("{{{}}}", values.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(directory: &Path) -> ValidatedConfig {
        let users_file = directory.join("users.htpasswd");
        let groups_file = directory.join("apps.groups");
        fs::write(&users_file, "").unwrap();
        fs::write(&groups_file, "").unwrap();
        ValidatedConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            base_path: "/dav-admin".into(),
            dav_base_url: "/dav".into(),
            users_file,
            groups_file,
            admin_file: directory.join("admin.htpasswd"),
            metadata_file: directory.join("metadata.json"),
            data_root: directory.join("data"),
            htpasswd_path: "htpasswd".into(),
            apache_config_dir: directory.join("apache2"),
            bcrypt_cost: 12,
            session_key: vec![0; 32],
            session_seconds: 3600,
            trust_proxy_headers: false,
            secure_cookie: false,
        }
    }

    #[test]
    fn correct_split_configuration_passes_all_checks() {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path());
        let sites = config.apache_config_dir.join("sites-enabled");
        let snippets = config.apache_config_dir.join("snippets");
        fs::create_dir_all(&sites).unwrap();
        fs::create_dir_all(&snippets).unwrap();
        fs::write(
            sites.join("webdav.conf"),
            format!(
                "AuthUserFile {}\nInclude snippets/authz.conf\nIncludeOptional snippets/missing-*.conf\n",
                config.users_file.display()
            ),
        ).unwrap();
        fs::write(
            snippets.join("authz.conf"),
            format!(
                "AuthGroupFile {}\n<LocationMatch \"^/dav/\">\nRequire group davadmin.example\n</LocationMatch>\n",
                config.groups_file.display()
            ),
        ).unwrap();

        let report = check_environment(&config).apache;
        assert_eq!(report.checked_files.len(), 2);
        assert!(report.checks.iter().all(|check| check.ok));
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn wrong_and_missing_directives_produce_explicit_warnings() {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path());
        let sites = config.apache_config_dir.join("sites-enabled");
        fs::create_dir_all(&sites).unwrap();
        fs::write(
            sites.join("legacy.conf"),
            "AuthUserFile /tmp/legacy.htpasswd\n",
        )
        .unwrap();

        let report = check_environment(&config).apache;
        assert!(!report.checks[0].ok);
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("面板创建的凭据不会生效"))
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("未找到 AuthGroupFile"))
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("LocationMatch + Require group"))
        );
    }

    #[test]
    fn include_globs_are_followed() {
        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path());
        let sites = config.apache_config_dir.join("sites-enabled");
        let snippets = config.apache_config_dir.join("conf-enabled");
        fs::create_dir_all(&sites).unwrap();
        fs::create_dir_all(&snippets).unwrap();
        fs::write(sites.join("webdav.conf"), "Include conf-enabled/*.conf\n").unwrap();
        fs::write(
            snippets.join("dav.conf"),
            format!(
                "AuthUserFile {}\nAuthGroupFile {}\n<LocationMatch x>\nRequire group x\n",
                config.users_file.display(),
                config.groups_file.display()
            ),
        )
        .unwrap();

        let report = check_environment(&config).apache;
        assert!(report.checks.iter().all(|check| check.ok));
    }

    #[cfg(unix)]
    #[test]
    fn site_and_managed_file_symlinks_are_resolved() {
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let config = config(directory.path());
        let sites_available = config.apache_config_dir.join("sites-available");
        let sites_enabled = config.apache_config_dir.join("sites-enabled");
        fs::create_dir_all(&sites_available).unwrap();
        fs::create_dir_all(&sites_enabled).unwrap();
        let users_alias = directory.path().join("users-alias.htpasswd");
        symlink(&config.users_file, &users_alias).unwrap();
        let available = sites_available.join("webdav.conf");
        fs::write(
            &available,
            format!(
                "AuthUserFile {}\nAuthGroupFile {}\n<LocationMatch x>\nRequire group x\n",
                users_alias.display(),
                config.groups_file.display()
            ),
        )
        .unwrap();
        symlink(&available, sites_enabled.join("webdav.conf")).unwrap();

        let report = check_environment(&config).apache;
        assert!(report.checks.iter().all(|check| check.ok));
        assert!(report.warnings.is_empty());
    }
}
