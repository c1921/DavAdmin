use std::path::{Path, PathBuf};

use async_trait::async_trait;
use thiserror::Error;
use tokio::{
    io::AsyncWriteExt,
    process::{Child, Command},
};

#[derive(Debug, Error)]
pub enum HtpasswdError {
    #[error("无法启动 htpasswd")]
    Spawn,
    #[error("无法向 htpasswd 写入标准输入")]
    Stdin,
    #[error("htpasswd 执行失败")]
    Failed,
    #[error("htpasswd 返回了无效记录")]
    InvalidOutput,
}

#[async_trait]
pub trait Htpasswd: Send + Sync {
    async fn hash(&self, username: &str, password: &str, cost: u8)
    -> Result<String, HtpasswdError>;
    async fn verify(
        &self,
        file: &Path,
        username: &str,
        password: &str,
    ) -> Result<bool, HtpasswdError>;
}

pub struct ProcessHtpasswd {
    executable: PathBuf,
}

impl ProcessHtpasswd {
    pub fn new(executable: PathBuf) -> Self {
        Self { executable }
    }

    async fn write_password(
        child: &mut Child,
        password: &str,
        allow_broken_pipe: bool,
    ) -> Result<(), HtpasswdError> {
        let mut stdin = child.stdin.take().ok_or(HtpasswdError::Stdin)?;
        for chunk in [password.as_bytes(), b"\n"] {
            if let Err(error) = stdin.write_all(chunk).await {
                if allow_broken_pipe && error.kind() == std::io::ErrorKind::BrokenPipe {
                    break;
                }
                return Err(HtpasswdError::Stdin);
            }
        }
        drop(stdin);
        Ok(())
    }
}

#[async_trait]
impl Htpasswd for ProcessHtpasswd {
    async fn hash(
        &self,
        username: &str,
        password: &str,
        cost: u8,
    ) -> Result<String, HtpasswdError> {
        let mut child = Command::new(&self.executable)
            .arg("-n")
            .arg("-i")
            .arg("-B")
            .arg("-C")
            .arg(cost.to_string())
            .arg(username)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| HtpasswdError::Spawn)?;
        Self::write_password(&mut child, password, false).await?;
        let output = child
            .wait_with_output()
            .await
            .map_err(|_| HtpasswdError::Failed)?;
        if !output.status.success() {
            return Err(HtpasswdError::Failed);
        }
        let record = String::from_utf8(output.stdout)
            .map_err(|_| HtpasswdError::InvalidOutput)?
            .trim_end_matches(['\r', '\n'])
            .to_owned();
        let expected = format!("{username}:$2");
        if !record.starts_with(&expected) || record.contains(['\r', '\n']) {
            return Err(HtpasswdError::InvalidOutput);
        }
        Ok(record)
    }

    async fn verify(
        &self,
        file: &Path,
        username: &str,
        password: &str,
    ) -> Result<bool, HtpasswdError> {
        let mut child = Command::new(&self.executable)
            .arg("-i")
            .arg("-v")
            .arg(file)
            .arg(username)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| HtpasswdError::Spawn)?;
        Self::write_password(&mut child, password, true).await?;
        let status = child.wait().await.map_err(|_| HtpasswdError::Failed)?;
        match status.code() {
            Some(0) => Ok(true),
            Some(3) | Some(6) => Ok(false),
            _ => Err(HtpasswdError::Failed),
        }
    }
}
