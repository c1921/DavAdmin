use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use time::OffsetDateTime;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Session {
    pub username: String,
    pub expires_at: i64,
    pub csrf: String,
    pub nonce: String,
}

#[derive(Clone)]
pub struct SessionManager {
    key: Vec<u8>,
    lifetime_seconds: i64,
}

impl SessionManager {
    pub fn new(key: Vec<u8>, lifetime_seconds: i64) -> Self {
        Self {
            key,
            lifetime_seconds,
        }
    }

    pub fn create(&self, username: String) -> Result<(String, Session), &'static str> {
        let session = Session {
            username,
            expires_at: OffsetDateTime::now_utc().unix_timestamp() + self.lifetime_seconds,
            csrf: random_token(24)?,
            nonce: random_token(16)?,
        };
        let payload = serde_json::to_vec(&session).map_err(|_| "会话编码失败")?;
        let encoded = URL_SAFE_NO_PAD.encode(payload);
        let signature = self.sign(encoded.as_bytes());
        Ok((
            format!("{encoded}.{}", URL_SAFE_NO_PAD.encode(signature)),
            session,
        ))
    }

    pub fn verify(&self, token: &str) -> Option<Session> {
        let (payload, signature) = token.split_once('.')?;
        let supplied = URL_SAFE_NO_PAD.decode(signature).ok()?;
        let expected = self.sign(payload.as_bytes());
        if supplied.len() != expected.len() || supplied.ct_eq(&expected).unwrap_u8() != 1 {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
        let session: Session = serde_json::from_slice(&bytes).ok()?;
        (session.expires_at > OffsetDateTime::now_utc().unix_timestamp()).then_some(session)
    }

    fn sign(&self, payload: &[u8]) -> Vec<u8> {
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("HMAC accepts any key size");
        mac.update(payload);
        mac.finalize().into_bytes().to_vec()
    }
}

pub fn random_password() -> Result<String, &'static str> {
    random_token(24)
}

pub fn random_token(bytes: usize) -> Result<String, &'static str> {
    let mut value = vec![0_u8; bytes];
    getrandom::fill(&mut value).map_err(|_| "安全随机数生成失败")?;
    Ok(URL_SAFE_NO_PAD.encode(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sessions_are_signed_and_expire() {
        let manager = SessionManager::new(vec![7; 32], 3600);
        let (token, original) = manager.create("admin".into()).unwrap();
        assert_eq!(manager.verify(&token), Some(original));
        let mut tampered = token.into_bytes();
        tampered[2] ^= 1;
        assert!(
            manager
                .verify(std::str::from_utf8(&tampered).unwrap())
                .is_none()
        );

        let expired = SessionManager::new(vec![7; 32], -1);
        let (token, _) = expired.create("admin".into()).unwrap();
        assert!(expired.verify(&token).is_none());
    }

    #[test]
    fn passwords_are_random_and_strong() {
        let first = random_password().unwrap();
        let second = random_password().unwrap();
        assert_eq!(first.len(), 32);
        assert_ne!(first, second);
    }
}
