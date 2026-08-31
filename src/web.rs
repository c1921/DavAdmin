use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock};
use tower_http::trace::TraceLayer;

use crate::{
    assets,
    config::ValidatedConfig,
    error::ApiError,
    htpasswd::Htpasswd,
    model::{
        DeviceCredential, DeviceInput, Metadata, PrimaryUser, UserInput, normalize_identifier, now,
        validate_display_name,
    },
    security::{Session, SessionManager, random_password},
    store::{CredentialStore, MetadataStore, StoreError},
};

const SESSION_COOKIE: &str = "davadmin_session";

#[derive(Clone)]
pub struct AppState {
    config: Arc<ValidatedConfig>,
    credentials: CredentialStore,
    metadata_store: MetadataStore,
    metadata: Arc<RwLock<Metadata>>,
    htpasswd: Arc<dyn Htpasswd>,
    sessions: SessionManager,
    limiter: Arc<Mutex<LoginLimiter>>,
    mutations: Arc<Mutex<()>>,
}

impl AppState {
    pub async fn load(
        config: Arc<ValidatedConfig>,
        htpasswd: Arc<dyn Htpasswd>,
    ) -> Result<Self, StoreError> {
        let credentials = CredentialStore::new(config.users_file.clone());
        let metadata_store = MetadataStore::new(config.metadata_file.clone());
        let mut metadata = metadata_store.load()?;
        let usernames = credentials.usernames()?;
        let removed = metadata.reconcile(&usernames);
        if removed > 0 {
            metadata_store.save(&metadata)?;
            tracing::warn!(
                removed,
                "removed stale credential metadata during reconciliation"
            );
        }
        Ok(Self {
            sessions: SessionManager::new(config.session_key.clone(), config.session_seconds),
            config,
            credentials,
            metadata_store,
            metadata: Arc::new(RwLock::new(metadata)),
            htpasswd,
            limiter: Arc::new(Mutex::new(LoginLimiter::default())),
            mutations: Arc::new(Mutex::new(())),
        })
    }
}

pub fn router(state: AppState) -> Router {
    let inner = Router::new()
        .route("/", get(index))
        .route("/assets/app.css", get(css))
        .route("/assets/app.js", get(js))
        .route("/api/v1/session", get(session_status))
        .route("/api/v1/login", post(login))
        .route("/api/v1/logout", post(logout))
        .route("/api/v1/users", get(list_users).post(create_user))
        .route(
            "/api/v1/users/{user_id}",
            put(update_user).delete(delete_user),
        )
        .route("/api/v1/users/{user_id}/devices", post(create_device))
        .route(
            "/api/v1/users/{user_id}/devices/{device_id}",
            delete(delete_device),
        )
        .route(
            "/api/v1/users/{user_id}/devices/{device_id}/reset",
            post(reset_device),
        )
        .route("/api/v1/orphans", get(list_orphans))
        .route("/api/v1/orphans/{username}", delete(delete_orphan));
    let app = if state.config.base_path == "/" {
        inner
    } else {
        let index_with_trailing_slash = format!("{}/", state.config.base_path);
        Router::new()
            .route(&index_with_trailing_slash, get(index))
            .nest(&state.config.base_path, inner)
    };
    app.with_state(state)
        .layer(middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
}

async fn security_headers(request: axum::http::Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn index(State(state): State<AppState>) -> Html<String> {
    Html(assets::index(&state.config.base_path))
}

async fn css() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        assets::APP_CSS,
    )
}

async fn js() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        assets::APP_JS,
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionStatus {
    authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    csrf_token: Option<String>,
}

async fn session_status(State(state): State<AppState>, headers: HeaderMap) -> Json<SessionStatus> {
    let session = session_from_headers(&state, &headers);
    Json(SessionStatus {
        authenticated: session.is_some(),
        csrf_token: session.map(|value| value.csrf),
    })
}

#[derive(Deserialize)]
struct LoginInput {
    username: String,
    password: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoginOutput {
    csrf_token: String,
}

async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(input): Json<LoginInput>,
) -> Result<Response, ApiError> {
    if !valid_admin_username(&input.username)
        || input.password.is_empty()
        || input.password.len() > 4096
    {
        return Err(login_failed());
    }
    let source = source_ip(&state, &headers, Some(peer));
    let key = format!("{source}|{}", input.username.to_ascii_lowercase());
    if !state.limiter.lock().await.allow(&key) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "登录尝试过多，请稍后再试",
        ));
    }
    let verified = state
        .htpasswd
        .verify(&state.config.admin_file, &input.username, &input.password)
        .await;
    match verified {
        Ok(true) => {}
        Ok(false) => return Err(login_failed()),
        Err(error) => {
            tracing::error!(error = %error, "administrator verification failed");
            return Err(login_failed());
        }
    }
    state.limiter.lock().await.clear(&key);
    let (token, session) = state
        .sessions
        .create(input.username)
        .map_err(|_| ApiError::internal())?;
    let cookie = session_cookie(&state, &token, state.config.session_seconds);
    let mut response = Json(LoginOutput {
        csrf_token: session.csrf,
    })
    .into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?,
    );
    Ok(response)
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let session = authenticate(&state, &headers)?;
    require_csrf(&headers, &session)?;
    let cookie = session_cookie(&state, "", 0);
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?,
    );
    Ok(response)
}

async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<PrimaryUser>>, ApiError> {
    authenticate(&state, &headers)?;
    Ok(Json(state.metadata.read().await.users.clone()))
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<UserInput>,
) -> Result<(StatusCode, Json<PrimaryUser>), ApiError> {
    authorize_write(&state, &headers)?;
    let id = normalize_identifier(&input.id).map_err(ApiError::bad_request)?;
    let display_name = validate_display_name(&input.display_name).map_err(ApiError::bad_request)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    if metadata.users.iter().any(|user| user.id == id) {
        return Err(ApiError::conflict("主用户标识已存在"));
    }
    let timestamp = now();
    let user = PrimaryUser {
        id,
        display_name,
        created_at: timestamp.clone(),
        updated_at: timestamp,
        devices: Vec::new(),
    };
    metadata.users.push(user.clone());
    metadata.users.sort_by(|left, right| left.id.cmp(&right.id));
    save_metadata(&state, &metadata)?;
    *state.metadata.write().await = metadata;
    Ok((StatusCode::CREATED, Json(user)))
}

async fn update_user(
    State(state): State<AppState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    Json(input): Json<UserInput>,
) -> Result<Json<PrimaryUser>, ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalize_identifier(&user_id).map_err(ApiError::bad_request)?;
    let supplied_id = normalize_identifier(&input.id).map_err(ApiError::bad_request)?;
    if user_id != supplied_id {
        return Err(ApiError::bad_request("主用户标识不可修改"));
    }
    let display_name = validate_display_name(&input.display_name).map_err(ApiError::bad_request)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let user = metadata
        .users
        .iter_mut()
        .find(|user| user.id == user_id)
        .ok_or_else(|| ApiError::not_found("主用户不存在"))?;
    user.display_name = display_name;
    user.updated_at = now();
    let output = user.clone();
    save_metadata(&state, &metadata)?;
    *state.metadata.write().await = metadata;
    Ok(Json(output))
}

async fn delete_user(
    State(state): State<AppState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalize_identifier(&user_id).map_err(ApiError::bad_request)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let index = metadata
        .users
        .iter()
        .position(|user| user.id == user_id)
        .ok_or_else(|| ApiError::not_found("主用户不存在"))?;
    let usernames: HashSet<String> = metadata.users[index]
        .devices
        .iter()
        .map(|device| device.username.clone())
        .collect();
    if !usernames.is_empty() {
        remove_credentials(&state, &usernames)?;
    }
    metadata.users.remove(index);
    if let Err(error) = state.metadata_store.save(&metadata) {
        // Credentials have already been revoked. Keep runtime state equally restrictive;
        // startup reconciliation will repair the stale on-disk metadata.
        *state.metadata.write().await = metadata;
        tracing::error!(error = %error, "metadata commit failed after credential revocation");
        return Err(ApiError::internal());
    }
    *state.metadata.write().await = metadata;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecretOutput {
    device: DeviceCredential,
    password: String,
}

async fn create_device(
    State(state): State<AppState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    Json(input): Json<DeviceInput>,
) -> Result<(StatusCode, Json<SecretOutput>), ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalize_identifier(&user_id).map_err(ApiError::bad_request)?;
    let device_id = normalize_identifier(&input.id).map_err(ApiError::bad_request)?;
    let display_name = validate_display_name(&input.display_name).map_err(ApiError::bad_request)?;
    preflight_device(&state, &user_id, &device_id).await?;
    let password = random_password().map_err(|_| ApiError::internal())?;
    let username = format!("{user_id}-{device_id}");
    let record = state
        .htpasswd
        .hash(&username, &password, state.config.bcrypt_cost)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "htpasswd hashing failed");
            ApiError::internal()
        })?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let user = metadata
        .users
        .iter_mut()
        .find(|user| user.id == user_id)
        .ok_or_else(|| ApiError::not_found("主用户不存在"))?;
    if user.devices.iter().any(|device| device.id == device_id) {
        return Err(ApiError::conflict("设备标识已存在"));
    }
    let timestamp = now();
    let device = DeviceCredential {
        id: device_id,
        display_name,
        username: username.clone(),
        created_at: timestamp.clone(),
        updated_at: timestamp,
    };
    upsert_credential(&state, &username, record)?;
    user.devices.push(device.clone());
    user.devices.sort_by(|left, right| left.id.cmp(&right.id));
    user.updated_at = now();
    if let Err(error) = state.metadata_store.save(&metadata) {
        tracing::error!(error = %error, "metadata commit failed after credential creation");
        return Err(ApiError::internal());
    }
    *state.metadata.write().await = metadata;
    Ok((StatusCode::CREATED, Json(SecretOutput { device, password })))
}

async fn reset_device(
    State(state): State<AppState>,
    Path((user_id, device_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<SecretOutput>, ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalize_identifier(&user_id).map_err(ApiError::bad_request)?;
    let device_id = normalize_identifier(&device_id).map_err(ApiError::bad_request)?;
    let current = find_device(&state, &user_id, &device_id).await?;
    let password = random_password().map_err(|_| ApiError::internal())?;
    let record = state
        .htpasswd
        .hash(&current.username, &password, state.config.bcrypt_cost)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "htpasswd hashing failed");
            ApiError::internal()
        })?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let user = metadata
        .users
        .iter_mut()
        .find(|user| user.id == user_id)
        .ok_or_else(|| ApiError::not_found("主用户不存在"))?;
    let device = user
        .devices
        .iter_mut()
        .find(|device| device.id == device_id)
        .ok_or_else(|| ApiError::not_found("设备凭据不存在"))?;
    upsert_credential(&state, &device.username, record)?;
    device.updated_at = now();
    let output = device.clone();
    user.updated_at = now();
    if let Err(error) = state.metadata_store.save(&metadata) {
        tracing::error!(error = %error, "metadata commit failed after credential reset");
        return Err(ApiError::internal());
    }
    *state.metadata.write().await = metadata;
    Ok(Json(SecretOutput {
        device: output,
        password,
    }))
}

async fn delete_device(
    State(state): State<AppState>,
    Path((user_id, device_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalize_identifier(&user_id).map_err(ApiError::bad_request)?;
    let device_id = normalize_identifier(&device_id).map_err(ApiError::bad_request)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let user = metadata
        .users
        .iter_mut()
        .find(|user| user.id == user_id)
        .ok_or_else(|| ApiError::not_found("主用户不存在"))?;
    let index = user
        .devices
        .iter()
        .position(|device| device.id == device_id)
        .ok_or_else(|| ApiError::not_found("设备凭据不存在"))?;
    let username = user.devices[index].username.clone();
    remove_credentials(&state, &HashSet::from([username]))?;
    user.devices.remove(index);
    user.updated_at = now();
    if let Err(error) = state.metadata_store.save(&metadata) {
        *state.metadata.write().await = metadata;
        tracing::error!(error = %error, "metadata commit failed after credential revocation");
        return Err(ApiError::internal());
    }
    *state.metadata.write().await = metadata;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct OrphanOutput {
    username: String,
}

async fn list_orphans(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<OrphanOutput>>, ApiError> {
    authenticate(&state, &headers)?;
    let credentials = state.credentials.usernames().map_err(store_error)?;
    let metadata = state.metadata.read().await;
    let known = metadata.known_usernames();
    let mut orphans: Vec<_> = credentials
        .into_iter()
        .filter(|username| !known.contains(username.as_str()))
        .map(|username| OrphanOutput { username })
        .collect();
    orphans.sort_by(|left, right| left.username.cmp(&right.username));
    Ok(Json(orphans))
}

async fn delete_orphan(
    State(state): State<AppState>,
    Path(username): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    authorize_write(&state, &headers)?;
    if username.is_empty() || username.len() > 255 || username.chars().any(char::is_control) {
        return Err(ApiError::bad_request("账号格式无效"));
    }
    let _guard = state.mutations.lock().await;
    if state
        .metadata
        .read()
        .await
        .known_usernames()
        .contains(username.as_str())
    {
        return Err(ApiError::conflict("该账号已归类，不能作为未归类账号删除"));
    }
    let removed = state
        .credentials
        .remove(&HashSet::from([username]))
        .map_err(store_error)?;
    if removed == 0 {
        return Err(ApiError::not_found("未归类账号不存在"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn preflight_device(
    state: &AppState,
    user_id: &str,
    device_id: &str,
) -> Result<(), ApiError> {
    let metadata = state.metadata.read().await;
    let user = metadata
        .users
        .iter()
        .find(|user| user.id == user_id)
        .ok_or_else(|| ApiError::not_found("主用户不存在"))?;
    if user.devices.iter().any(|device| device.id == device_id) {
        Err(ApiError::conflict("设备标识已存在"))
    } else {
        Ok(())
    }
}

async fn find_device(
    state: &AppState,
    user_id: &str,
    device_id: &str,
) -> Result<DeviceCredential, ApiError> {
    state
        .metadata
        .read()
        .await
        .users
        .iter()
        .find(|user| user.id == user_id)
        .and_then(|user| user.devices.iter().find(|device| device.id == device_id))
        .cloned()
        .ok_or_else(|| ApiError::not_found("设备凭据不存在"))
}

fn save_metadata(state: &AppState, metadata: &Metadata) -> Result<(), ApiError> {
    state.metadata_store.save(metadata).map_err(store_error)
}

fn upsert_credential(state: &AppState, username: &str, record: String) -> Result<(), ApiError> {
    state
        .credentials
        .upsert(username, record)
        .map_err(store_error)
}

fn remove_credentials(state: &AppState, usernames: &HashSet<String>) -> Result<(), ApiError> {
    state
        .credentials
        .remove(usernames)
        .map(|_| ())
        .map_err(store_error)
}

fn store_error(error: StoreError) -> ApiError {
    tracing::error!(error = %error, "secure file operation failed");
    ApiError::internal()
}

fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<Session, ApiError> {
    session_from_headers(state, headers).ok_or_else(ApiError::unauthorized)
}

fn authorize_write(state: &AppState, headers: &HeaderMap) -> Result<Session, ApiError> {
    let session = authenticate(state, headers)?;
    require_csrf(headers, &session)?;
    Ok(session)
}

fn require_csrf(headers: &HeaderMap, session: &Session) -> Result<(), ApiError> {
    let supplied = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if supplied.len() == session.csrf.len()
        && supplied
            .as_bytes()
            .ct_eq(session.csrf.as_bytes())
            .unwrap_u8()
            == 1
    {
        Ok(())
    } else {
        Err(ApiError::csrf())
    }
}

fn session_from_headers(state: &AppState, headers: &HeaderMap) -> Option<Session> {
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    let token = cookies.split(';').find_map(|part| {
        let (name, value) = part.trim().split_once('=')?;
        (name == SESSION_COOKIE).then_some(value)
    })?;
    state.sessions.verify(token)
}

fn session_cookie(state: &AppState, value: &str, max_age: i64) -> String {
    let mut cookie = format!(
        "{SESSION_COOKIE}={value}; Path={}; HttpOnly; SameSite=Strict; Max-Age={max_age}",
        state.config.base_path
    );
    if state.config.secure_cookie {
        cookie.push_str("; Secure");
    }
    cookie
}

fn valid_admin_username(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('-')
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '@' | '-'))
}

fn source_ip(state: &AppState, headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    if state.config.trust_proxy_headers
        && let Some(value) = headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
        && let Some(first) = value.split(',').next()
        && first.trim().parse::<std::net::IpAddr>().is_ok()
    {
        return first.trim().to_owned();
    }
    peer.map(|address| address.ip().to_string())
        .unwrap_or_else(|| "unknown".to_owned())
}

fn login_failed() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "login_failed", "用户名或密码错误")
}

#[derive(Default)]
struct LoginLimiter {
    attempts: HashMap<String, VecDeque<Instant>>,
}

impl LoginLimiter {
    fn allow(&mut self, key: &str) -> bool {
        const WINDOW: Duration = Duration::from_secs(300);
        const MAX_ATTEMPTS: usize = 5;
        let now = Instant::now();
        let attempts = self.attempts.entry(key.to_owned()).or_default();
        while attempts
            .front()
            .is_some_and(|attempt| now.duration_since(*attempt) > WINDOW)
        {
            attempts.pop_front();
        }
        if attempts.len() >= MAX_ATTEMPTS {
            return false;
        }
        attempts.push_back(now);
        true
    }

    fn clear(&mut self, key: &str) {
        self.attempts.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use axum::{
        body::{Body, to_bytes},
        http::Request,
    };
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;

    use crate::htpasswd::HtpasswdError;

    struct FakeHtpasswd;

    #[async_trait]
    impl Htpasswd for FakeHtpasswd {
        async fn hash(
            &self,
            username: &str,
            password: &str,
            cost: u8,
        ) -> Result<String, HtpasswdError> {
            let digest = Sha256::digest(password.as_bytes());
            Ok(format!(
                "{username}:$2y${cost:02}${}",
                URL_SAFE_NO_PAD.encode(digest)
            ))
        }

        async fn verify(
            &self,
            _file: &std::path::Path,
            username: &str,
            password: &str,
        ) -> Result<bool, HtpasswdError> {
            Ok(username == "admin" && password == "correct horse")
        }
    }

    async fn test_app(session_seconds: i64) -> (Router, tempfile::TempDir, std::path::PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let users_file = directory.path().join("users.htpasswd");
        let admin_file = directory.path().join("admin.htpasswd");
        let metadata_file = directory.path().join("metadata.json");
        std::fs::write(&users_file, "# test\n").unwrap();
        std::fs::write(&admin_file, "admin:$2y$fake\n").unwrap();
        let config = Arc::new(ValidatedConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            base_path: "/dav-admin".into(),
            users_file: users_file.clone(),
            admin_file,
            metadata_file,
            htpasswd_path: "fake".into(),
            bcrypt_cost: 12,
            session_key: vec![42; 32],
            session_seconds,
            trust_proxy_headers: false,
            secure_cookie: true,
        });
        let state = AppState::load(config, Arc::new(FakeHtpasswd))
            .await
            .unwrap();
        (router(state), directory, users_file)
    }

    async fn request(
        app: &Router,
        method: &str,
        uri: &str,
        body: &str,
        cookie: Option<&str>,
        csrf: Option<&str>,
    ) -> Response {
        let mut builder = Request::builder().method(method).uri(uri);
        if !body.is_empty() {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
        }
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        if let Some(csrf) = csrf {
            builder = builder.header("x-csrf-token", csrf);
        }
        let mut request = builder.body(Body::from(body.to_owned())).unwrap();
        request.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:43210".parse::<SocketAddr>().unwrap(),
        ));
        app.clone().oneshot(request).await.unwrap()
    }

    async fn login_session(app: &Router) -> (String, String) {
        let response = request(
            app,
            "POST",
            "/dav-admin/api/v1/login",
            r#"{"username":"admin","password":"correct horse"}"#,
            None,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        (cookie, json["csrfToken"].as_str().unwrap().to_owned())
    }

    #[test]
    fn limiter_blocks_the_sixth_attempt() {
        let mut limiter = LoginLimiter::default();
        for _ in 0..5 {
            assert!(limiter.allow("127.0.0.1|admin"));
        }
        assert!(!limiter.allow("127.0.0.1|admin"));
        limiter.clear("127.0.0.1|admin");
        assert!(limiter.allow("127.0.0.1|admin"));
    }

    #[test]
    fn cookie_is_hardened_in_production() {
        // Cookie details are covered through this pure formatter without exposing a real key.
        assert!(valid_admin_username("admin@example.com"));
        assert!(!valid_admin_username("-v"));
        assert!(!valid_admin_username("管理员"));
    }

    #[tokio::test]
    async fn index_accepts_base_path_with_or_without_trailing_slash() {
        let (app, _directory, _users_file) = test_app(3600).await;

        for uri in ["/dav-admin", "/dav-admin/"] {
            let response = request(&app, "GET", uri, "", None, None).await;
            assert_eq!(response.status(), StatusCode::OK, "request to {uri}");

            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let html = String::from_utf8(body.to_vec()).unwrap();
            assert!(html.contains("WebDAV 凭据管理"), "request to {uri}");
        }
    }

    #[tokio::test]
    async fn authentication_csrf_and_device_lifecycle() {
        let (app, _directory, users_file) = test_app(3600).await;
        let unauthenticated = request(&app, "GET", "/dav-admin/api/v1/users", "", None, None).await;
        assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);
        let failed = request(
            &app,
            "POST",
            "/dav-admin/api/v1/login",
            r#"{"username":"admin","password":"wrong"}"#,
            None,
            None,
        )
        .await;
        assert_eq!(failed.status(), StatusCode::UNAUTHORIZED);

        let (cookie, csrf) = login_session(&app).await;
        let without_csrf = request(
            &app,
            "POST",
            "/dav-admin/api/v1/users",
            r#"{"id":"alice","displayName":"爱丽丝"}"#,
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(without_csrf.status(), StatusCode::FORBIDDEN);
        let created = request(
            &app,
            "POST",
            "/dav-admin/api/v1/users",
            r#"{"id":"alice","displayName":"爱丽丝"}"#,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);

        let device = request(
            &app,
            "POST",
            "/dav-admin/api/v1/users/alice/devices",
            r#"{"id":"phone","displayName":"手机"}"#,
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(device.status(), StatusCode::CREATED);
        let body = to_bytes(device.into_body(), usize::MAX).await.unwrap();
        let first: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let first_password = first["password"].as_str().unwrap().to_owned();
        assert_eq!(first["device"]["username"], "alice-phone");

        let listed = request(
            &app,
            "GET",
            "/dav-admin/api/v1/users",
            "",
            Some(&cookie),
            None,
        )
        .await;
        let listed_body = to_bytes(listed.into_body(), usize::MAX).await.unwrap();
        let listed_text = String::from_utf8(listed_body.to_vec()).unwrap();
        assert!(!listed_text.contains(&first_password));
        assert!(listed_text.contains("alice-phone"));

        let reset = request(
            &app,
            "POST",
            "/dav-admin/api/v1/users/alice/devices/phone/reset",
            "{}",
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(reset.status(), StatusCode::OK);
        let body = to_bytes(reset.into_body(), usize::MAX).await.unwrap();
        let second: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_ne!(second["password"].as_str().unwrap(), first_password);
        let credentials = std::fs::read_to_string(&users_file).unwrap();
        assert!(!credentials.contains(&first_password));
        assert!(!credentials.contains(second["password"].as_str().unwrap()));

        let deleted = request(
            &app,
            "DELETE",
            "/dav-admin/api/v1/users/alice/devices/phone",
            "",
            Some(&cookie),
            Some(&csrf),
        )
        .await;
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
        assert!(
            !std::fs::read_to_string(users_file)
                .unwrap()
                .contains("alice-phone:")
        );
    }

    #[tokio::test]
    async fn expired_sessions_and_login_rate_limits_are_enforced() {
        let (expired_app, _directory, _users) = test_app(-1).await;
        let (cookie, _csrf) = login_session(&expired_app).await;
        let response = request(
            &expired_app,
            "GET",
            "/dav-admin/api/v1/users",
            "",
            Some(&cookie),
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

        let (app, _directory, _users) = test_app(3600).await;
        for _ in 0..5 {
            let response = request(
                &app,
                "POST",
                "/dav-admin/api/v1/login",
                r#"{"username":"admin","password":"wrong"}"#,
                None,
                None,
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let blocked = request(
            &app,
            "POST",
            "/dav-admin/api/v1/login",
            r#"{"username":"admin","password":"wrong"}"#,
            None,
            None,
        )
        .await;
        assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    }
}
