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
    apache::{EnvironmentReport, check_environment},
    assets,
    config::ValidatedConfig,
    error::ApiError,
    htpasswd::Htpasswd,
    model::{
        Application, ApplicationInput, DeviceCredential, DeviceIdsInput, DeviceInput, EntityInput,
        Metadata, PrimaryUser, UserDevice, UserInput, credential_username, normalize_device_ids,
        normalize_identifier, now, validate_display_name,
    },
    security::{Session, SessionManager, random_password},
    store::{ApplicationDirectories, AuthorizationStore, CredentialStore, MetadataStore, StoreError},
};

const SESSION_COOKIE: &str = "davadmin_session";

#[derive(Clone)]
pub struct AppState {
    config: Arc<ValidatedConfig>,
    credentials: CredentialStore,
    authorization: AuthorizationStore,
    metadata_store: MetadataStore,
    directories: ApplicationDirectories,
    metadata: Arc<RwLock<Metadata>>,
    htpasswd: Arc<dyn Htpasswd>,
    sessions: SessionManager,
    limiter: Arc<Mutex<LoginLimiter>>,
    mutations: Arc<Mutex<()>>,
}

impl AppState {
    pub async fn load(config: Arc<ValidatedConfig>, htpasswd: Arc<dyn Htpasswd>) -> Result<Self, StoreError> {
        let credentials = CredentialStore::new(config.users_file.clone());
        let authorization = AuthorizationStore::new(config.groups_file.clone());
        let metadata_store = MetadataStore::new(config.metadata_file.clone());
        let directories = ApplicationDirectories::new(config.data_root.clone());
        let mut metadata = metadata_store.load()?;
        let usernames = credentials.usernames()?;
        let groups = authorization.load()?;
        let removed = metadata.reconcile(&usernames, &groups);
        if removed > 0 {
            metadata_store.save(&metadata)?;
            tracing::warn!(removed, "removed inactive credential metadata during reconciliation");
        }
        let expected_groups = metadata.authorization_groups();
        if groups != expected_groups {
            authorization.save(&expected_groups)?;
            tracing::warn!("removed stale WebDAV authorization group entries");
        }
        Ok(Self {
            sessions: SessionManager::new(config.session_key.clone(), config.session_seconds),
            config,
            credentials,
            authorization,
            metadata_store,
            directories,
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
        .route("/api/v1/environment", get(environment))
        .route("/api/v1/login", post(login))
        .route("/api/v1/logout", post(logout))
        .route("/api/v1/users", get(list_users).post(create_user))
        .route("/api/v1/users/{user_id}", put(update_user).delete(delete_user))
        .route("/api/v1/users/{user_id}/devices", post(create_user_device))
        .route("/api/v1/users/{user_id}/devices/{device_id}", put(update_user_device).delete(delete_user_device))
        .route("/api/v1/users/{user_id}/applications", post(create_application))
        .route("/api/v1/users/{user_id}/applications/{application_id}", put(update_application).delete(delete_application))
        .route("/api/v1/users/{user_id}/applications/{application_id}/devices", post(add_application_devices))
        .route("/api/v1/users/{user_id}/applications/{application_id}/devices/{device_id}", delete(remove_application_device))
        .route("/api/v1/users/{user_id}/applications/{application_id}/devices/{device_id}/reset", post(reset_application_device))
        .route("/api/v1/users/{user_id}/applications/{application_id}/credentials/revoke", post(revoke_application_credentials))
        .route("/api/v1/orphans", get(list_orphans))
        .route("/api/v1/orphans/{username}", delete(delete_orphan));
    let app = if state.config.base_path == "/" {
        inner
    } else {
        let slash = format!("{}/", state.config.base_path);
        Router::new().route(&slash, get(index)).nest(&state.config.base_path, inner)
    };
    app.with_state(state)
        .layer(middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
}

async fn security_headers(request: axum::http::Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    ));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn index(State(state): State<AppState>) -> Html<String> { Html(assets::index(&state.config.base_path)) }
async fn css() -> impl IntoResponse { ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], assets::APP_CSS) }
async fn js() -> impl IntoResponse { ([(header::CONTENT_TYPE, "text/javascript; charset=utf-8")], assets::APP_JS) }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SessionStatus {
    authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    csrf_token: Option<String>,
}

async fn session_status(State(state): State<AppState>, headers: HeaderMap) -> Json<SessionStatus> {
    let session = session_from_headers(&state, &headers);
    Json(SessionStatus { authenticated: session.is_some(), csrf_token: session.map(|value| value.csrf) })
}

async fn environment(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<EnvironmentReport>, ApiError> {
    authenticate(&state, &headers)?;
    Ok(Json(check_environment(&state.config)))
}

#[derive(Deserialize)]
struct LoginInput { username: String, password: String }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoginOutput { csrf_token: String }

async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(input): Json<LoginInput>,
) -> Result<Response, ApiError> {
    if !valid_admin_username(&input.username)
        || input.password.is_empty()
        || input.password.len() > 4096
        || input.password.contains(['\r', '\n', '\0'])
    {
        return Err(login_failed());
    }
    let source = source_ip(&state, &headers, Some(peer));
    let key = format!("{source}|{}", input.username.to_ascii_lowercase());
    if !state.limiter.lock().await.allow(&key) {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "登录尝试过多，请稍后再试"));
    }
    match state.htpasswd.verify(&state.config.admin_file, &input.username, &input.password).await {
        Ok(true) => {}
        Ok(false) => return Err(login_failed()),
        Err(error) => {
            tracing::error!(error = %error, "administrator verification failed");
            return Err(login_failed());
        }
    }
    state.limiter.lock().await.clear(&key);
    let (token, session) = state.sessions.create(input.username).map_err(|_| ApiError::internal())?;
    let cookie = session_cookie(&state, &token, state.config.session_seconds);
    let mut response = Json(LoginOutput { csrf_token: session.csrf }).into_response();
    response.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?);
    Ok(response)
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let session = authenticate(&state, &headers)?;
    require_csrf(&headers, &session)?;
    let cookie = session_cookie(&state, "", 0);
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?);
    Ok(response)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationOutput {
    id: String,
    display_name: String,
    credentials: Vec<DeviceCredential>,
    created_at: String,
    updated_at: String,
    dav_url: String,
    storage_path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct UserOutput {
    id: String,
    display_name: String,
    created_at: String,
    updated_at: String,
    devices: Vec<UserDevice>,
    applications: Vec<ApplicationOutput>,
}

fn application_output(state: &AppState, user_id: &str, app: &Application) -> ApplicationOutput {
    ApplicationOutput {
        id: app.id.clone(),
        display_name: app.display_name.clone(),
        credentials: app.credentials.clone(),
        created_at: app.created_at.clone(),
        updated_at: app.updated_at.clone(),
        dav_url: application_url(&state.config.dav_base_url, user_id, &app.id),
        storage_path: state.directories.storage_path(user_id, &app.id).display().to_string(),
    }
}

fn user_output(state: &AppState, user: &PrimaryUser) -> UserOutput {
    UserOutput {
        id: user.id.clone(),
        display_name: user.display_name.clone(),
        created_at: user.created_at.clone(),
        updated_at: user.updated_at.clone(),
        devices: user.devices.clone(),
        applications: user.applications.iter().map(|app| application_output(state, &user.id, app)).collect(),
    }
}

async fn list_users(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Vec<UserOutput>>, ApiError> {
    authenticate(&state, &headers)?;
    let metadata = state.metadata.read().await;
    Ok(Json(metadata.users.iter().map(|user| user_output(&state, user)).collect()))
}

async fn create_user(
    State(state): State<AppState>, headers: HeaderMap, Json(input): Json<UserInput>,
) -> Result<(StatusCode, Json<UserOutput>), ApiError> {
    authorize_write(&state, &headers)?;
    let id = normalize_identifier(&input.id).map_err(ApiError::bad_request)?;
    let display_name = validate_display_name(&input.display_name).map_err(ApiError::bad_request)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    if metadata.users.iter().any(|user| user.id == id) { return Err(ApiError::conflict("主用户标识已存在")); }
    let timestamp = now();
    let user = PrimaryUser {
        id, display_name, created_at: timestamp.clone(), updated_at: timestamp,
        devices: Vec::new(), applications: Vec::new(),
    };
    metadata.users.push(user.clone());
    metadata.users.sort_by(|a, b| a.id.cmp(&b.id));
    save_metadata(&state, &metadata)?;
    *state.metadata.write().await = metadata;
    Ok((StatusCode::CREATED, Json(user_output(&state, &user))))
}

async fn update_user(
    State(state): State<AppState>, Path(user_id): Path<String>, headers: HeaderMap, Json(input): Json<UserInput>,
) -> Result<Json<UserOutput>, ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalized_path_id(&user_id)?;
    require_unchanged_id(&user_id, &input.id, "主用户标识不可修改")?;
    let display_name = validate_display_name(&input.display_name).map_err(ApiError::bad_request)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let user = find_user_mut(&mut metadata, &user_id)?;
    user.display_name = display_name;
    user.updated_at = now();
    let output = user.clone();
    save_metadata(&state, &metadata)?;
    *state.metadata.write().await = metadata;
    Ok(Json(user_output(&state, &output)))
}

async fn delete_user(
    State(state): State<AppState>, Path(user_id): Path<String>, headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalized_path_id(&user_id)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let index = metadata.users.iter().position(|user| user.id == user_id)
        .ok_or_else(|| ApiError::not_found("主用户不存在"))?;
    let usernames = metadata.users[index].applications.iter().flat_map(|app| app.credentials.iter())
        .map(|credential| credential.username.clone()).collect();
    metadata.users.remove(index);
    commit_revocation(&state, metadata, usernames).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn create_user_device(
    State(state): State<AppState>, Path(user_id): Path<String>, headers: HeaderMap, Json(input): Json<DeviceInput>,
) -> Result<(StatusCode, Json<UserDevice>), ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalized_path_id(&user_id)?;
    let device_id = normalize_identifier(&input.id).map_err(ApiError::bad_request)?;
    let display_name = validate_display_name(&input.display_name).map_err(ApiError::bad_request)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let user = find_user_mut(&mut metadata, &user_id)?;
    if user.devices.iter().any(|device| device.id == device_id) { return Err(ApiError::conflict("设备标识已存在")); }
    let timestamp = now();
    let device = UserDevice { id: device_id, display_name, created_at: timestamp.clone(), updated_at: timestamp };
    user.devices.push(device.clone());
    user.devices.sort_by(|a, b| a.id.cmp(&b.id));
    user.updated_at = now();
    save_metadata(&state, &metadata)?;
    *state.metadata.write().await = metadata;
    Ok((StatusCode::CREATED, Json(device)))
}

async fn update_user_device(
    State(state): State<AppState>,
    Path((user_id, device_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<DeviceInput>,
) -> Result<Json<UserDevice>, ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalized_path_id(&user_id)?;
    let device_id = normalized_path_id(&device_id)?;
    require_unchanged_id(&device_id, &input.id, "设备标识不可修改")?;
    let display_name = validate_display_name(&input.display_name).map_err(ApiError::bad_request)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let user = find_user_mut(&mut metadata, &user_id)?;
    let device = user.devices.iter_mut().find(|device| device.id == device_id)
        .ok_or_else(|| ApiError::not_found("设备不存在"))?;
    device.display_name = display_name;
    device.updated_at = now();
    let output = device.clone();
    user.updated_at = now();
    save_metadata(&state, &metadata)?;
    *state.metadata.write().await = metadata;
    Ok(Json(output))
}

async fn delete_user_device(
    State(state): State<AppState>,
    Path((user_id, device_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalized_path_id(&user_id)?;
    let device_id = normalized_path_id(&device_id)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let user = find_user_mut(&mut metadata, &user_id)?;
    let index = user.devices.iter().position(|device| device.id == device_id)
        .ok_or_else(|| ApiError::not_found("设备不存在"))?;
    let timestamp = now();
    let mut usernames = HashSet::new();
    for app in &mut user.applications {
        let before = app.credentials.len();
        app.credentials.retain(|credential| {
            if credential.device_id == device_id {
                usernames.insert(credential.username.clone());
                false
            } else { true }
        });
        if app.credentials.len() != before {
            app.updated_at = timestamp.clone();
        }
    }
    user.devices.remove(index);
    user.updated_at = timestamp;
    commit_revocation(&state, metadata, usernames).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct IssuedCredential {
    device_id: String,
    username: String,
    password: String,
    dav_url: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplicationSecretOutput {
    application: ApplicationOutput,
    credentials: Vec<IssuedCredential>,
}

struct PreparedCredential {
    credential: DeviceCredential,
    password: String,
    record: String,
}

async fn prepare_credentials(
    state: &AppState, user_id: &str, application_id: &str, device_ids: &[String],
) -> Result<Vec<PreparedCredential>, ApiError> {
    let existing = state.credentials.usernames().map_err(store_error)?;
    let mut prepared = Vec::with_capacity(device_ids.len());
    for device_id in device_ids {
        let username = credential_username(user_id, application_id, device_id);
        if existing.contains(&username) {
            return Err(ApiError::conflict("生成的 WebDAV 账号已经存在；请先清理未归类账号"));
        }
        let password = random_password().map_err(|_| ApiError::internal())?;
        let record = state.htpasswd.hash(&username, &password, state.config.bcrypt_cost).await.map_err(|error| {
            tracing::error!(error = %error, "htpasswd hashing failed");
            ApiError::internal()
        })?;
        let timestamp = now();
        prepared.push(PreparedCredential {
            credential: DeviceCredential {
                device_id: device_id.clone(), username,
                created_at: timestamp.clone(), updated_at: timestamp,
            },
            password, record,
        });
    }
    Ok(prepared)
}

async fn create_application(
    State(state): State<AppState>, Path(user_id): Path<String>, headers: HeaderMap,
    Json(input): Json<ApplicationInput>,
) -> Result<(StatusCode, Json<ApplicationSecretOutput>), ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalized_path_id(&user_id)?;
    let application_id = normalize_identifier(&input.id).map_err(ApiError::bad_request)?;
    let display_name = validate_display_name(&input.display_name).map_err(ApiError::bad_request)?;
    let device_ids = normalize_device_ids(input.device_ids).map_err(ApiError::bad_request)?;
    {
        let metadata = state.metadata.read().await;
        validate_new_application(&metadata, &user_id, &application_id, &device_ids)?;
    }
    let prepared = prepare_credentials(&state, &user_id, &application_id, &device_ids).await?;
    let _guard = state.mutations.lock().await;
    let previous = state.metadata.read().await.clone();
    let mut metadata = previous.clone();
    validate_new_application(&metadata, &user_id, &application_id, &device_ids)?;
    ensure_no_existing_credentials(&state, &prepared)?;
    state.directories.ensure(&user_id, &application_id).map_err(store_error)?;
    let timestamp = now();
    let application = Application {
        id: application_id.clone(), display_name,
        credentials: prepared.iter().map(|item| item.credential.clone()).collect(),
        created_at: timestamp.clone(), updated_at: timestamp,
    };
    let user = find_user_mut(&mut metadata, &user_id)?;
    user.applications.push(application.clone());
    user.applications.sort_by(|a, b| a.id.cmp(&b.id));
    user.updated_at = now();
    let records = prepared.iter().map(|item| (item.credential.username.clone(), item.record.clone())).collect();
    commit_activation(&state, &previous, metadata, records).await?;
    let dav_url = application_url(&state.config.dav_base_url, &user_id, &application_id);
    let credentials = prepared.into_iter().map(|item| IssuedCredential {
        device_id: item.credential.device_id,
        username: item.credential.username,
        password: item.password,
        dav_url: dav_url.clone(),
    }).collect();
    Ok((StatusCode::CREATED, Json(ApplicationSecretOutput {
        application: application_output(&state, &user_id, &application),
        credentials,
    })))
}

async fn update_application(
    State(state): State<AppState>,
    Path((user_id, application_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<EntityInput>,
) -> Result<Json<ApplicationOutput>, ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalized_path_id(&user_id)?;
    let application_id = normalized_path_id(&application_id)?;
    require_unchanged_id(&application_id, &input.id, "应用标识不可修改")?;
    let display_name = validate_display_name(&input.display_name).map_err(ApiError::bad_request)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let user = find_user_mut(&mut metadata, &user_id)?;
    let app = find_application_mut(user, &application_id)?;
    app.display_name = display_name;
    app.updated_at = now();
    let output = app.clone();
    user.updated_at = now();
    save_metadata(&state, &metadata)?;
    *state.metadata.write().await = metadata;
    Ok(Json(application_output(&state, &user_id, &output)))
}

async fn delete_application(
    State(state): State<AppState>,
    Path((user_id, application_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalized_path_id(&user_id)?;
    let application_id = normalized_path_id(&application_id)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let user = find_user_mut(&mut metadata, &user_id)?;
    let index = user.applications.iter().position(|app| app.id == application_id)
        .ok_or_else(|| ApiError::not_found("应用不存在"))?;
    let usernames = user.applications[index].credentials.iter().map(|credential| credential.username.clone()).collect();
    user.applications.remove(index);
    user.updated_at = now();
    commit_revocation(&state, metadata, usernames).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn add_application_devices(
    State(state): State<AppState>,
    Path((user_id, application_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<DeviceIdsInput>,
) -> Result<(StatusCode, Json<Vec<IssuedCredential>>), ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalized_path_id(&user_id)?;
    let application_id = normalized_path_id(&application_id)?;
    let device_ids = normalize_device_ids(input.device_ids).map_err(ApiError::bad_request)?;
    {
        let metadata = state.metadata.read().await;
        validate_new_bindings(&metadata, &user_id, &application_id, &device_ids)?;
    }
    let prepared = prepare_credentials(&state, &user_id, &application_id, &device_ids).await?;
    let _guard = state.mutations.lock().await;
    let previous = state.metadata.read().await.clone();
    let mut metadata = previous.clone();
    validate_new_bindings(&metadata, &user_id, &application_id, &device_ids)?;
    ensure_no_existing_credentials(&state, &prepared)?;
    state.directories.ensure(&user_id, &application_id).map_err(store_error)?;
    let user = find_user_mut(&mut metadata, &user_id)?;
    let app = find_application_mut(user, &application_id)?;
    app.credentials.extend(prepared.iter().map(|item| item.credential.clone()));
    app.credentials.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    app.updated_at = now();
    user.updated_at = now();
    let records = prepared.iter().map(|item| (item.credential.username.clone(), item.record.clone())).collect();
    commit_activation(&state, &previous, metadata, records).await?;
    let dav_url = application_url(&state.config.dav_base_url, &user_id, &application_id);
    let output = prepared.into_iter().map(|item| IssuedCredential {
        device_id: item.credential.device_id, username: item.credential.username,
        password: item.password, dav_url: dav_url.clone(),
    }).collect();
    Ok((StatusCode::CREATED, Json(output)))
}

async fn remove_application_device(
    State(state): State<AppState>,
    Path((user_id, application_id, device_id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    authorize_write(&state, &headers)?;
    revoke_bindings(&state, &user_id, &application_id, vec![normalized_path_id(&device_id)?]).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_application_credentials(
    State(state): State<AppState>,
    Path((user_id, application_id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(input): Json<DeviceIdsInput>,
) -> Result<StatusCode, ApiError> {
    authorize_write(&state, &headers)?;
    let device_ids = normalize_device_ids(input.device_ids).map_err(ApiError::bad_request)?;
    revoke_bindings(&state, &user_id, &application_id, device_ids).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_bindings(
    state: &AppState, user_id: &str, application_id: &str, device_ids: Vec<String>,
) -> Result<(), ApiError> {
    let user_id = normalized_path_id(user_id)?;
    let application_id = normalized_path_id(application_id)?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let user = find_user_mut(&mut metadata, &user_id)?;
    let app = find_application_mut(user, &application_id)?;
    for device_id in &device_ids {
        if !app.credentials.iter().any(|credential| &credential.device_id == device_id) {
            return Err(ApiError::not_found("应用设备凭据不存在"));
        }
    }
    let selected: HashSet<_> = device_ids.into_iter().collect();
    let mut usernames = HashSet::new();
    app.credentials.retain(|credential| {
        if selected.contains(&credential.device_id) {
            usernames.insert(credential.username.clone());
            false
        } else { true }
    });
    app.updated_at = now();
    user.updated_at = now();
    commit_revocation(state, metadata, usernames).await
}

async fn reset_application_device(
    State(state): State<AppState>,
    Path((user_id, application_id, device_id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Result<Json<IssuedCredential>, ApiError> {
    authorize_write(&state, &headers)?;
    let user_id = normalized_path_id(&user_id)?;
    let application_id = normalized_path_id(&application_id)?;
    let device_id = normalized_path_id(&device_id)?;
    let username = {
        let metadata = state.metadata.read().await;
        let user = metadata.users.iter().find(|user| user.id == user_id)
            .ok_or_else(|| ApiError::not_found("主用户不存在"))?;
        let app = user.applications.iter().find(|app| app.id == application_id)
            .ok_or_else(|| ApiError::not_found("应用不存在"))?;
        app.credentials.iter().find(|credential| credential.device_id == device_id)
            .map(|credential| credential.username.clone())
            .ok_or_else(|| ApiError::not_found("应用设备凭据不存在"))?
    };
    let password = random_password().map_err(|_| ApiError::internal())?;
    let record = state.htpasswd.hash(&username, &password, state.config.bcrypt_cost).await.map_err(|error| {
        tracing::error!(error = %error, "htpasswd hashing failed");
        ApiError::internal()
    })?;
    let _guard = state.mutations.lock().await;
    let mut metadata = state.metadata.read().await.clone();
    let user = find_user_mut(&mut metadata, &user_id)?;
    let app = find_application_mut(user, &application_id)?;
    let credential = app.credentials.iter_mut()
        .find(|credential| credential.device_id == device_id && credential.username == username)
        .ok_or_else(|| ApiError::conflict("凭据已发生变化，请刷新后重试"))?;
    state.credentials.upsert(&username, record).map_err(store_error)?;
    credential.updated_at = now();
    app.updated_at = now();
    user.updated_at = now();
    if let Err(error) = state.metadata_store.save(&metadata) {
        tracing::error!(error = %error, "metadata timestamp commit failed after password reset");
    }
    *state.metadata.write().await = metadata;
    Ok(Json(IssuedCredential {
        device_id, username, password,
        dav_url: application_url(&state.config.dav_base_url, &user_id, &application_id),
    }))
}

#[derive(Serialize)]
struct OrphanOutput { username: String }

async fn list_orphans(
    State(state): State<AppState>, headers: HeaderMap,
) -> Result<Json<Vec<OrphanOutput>>, ApiError> {
    authenticate(&state, &headers)?;
    let credentials = state.credentials.usernames().map_err(store_error)?;
    let metadata = state.metadata.read().await;
    let known = metadata.known_usernames();
    let mut orphans: Vec<_> = credentials.into_iter()
        .filter(|username| !known.contains(username.as_str()))
        .map(|username| OrphanOutput { username }).collect();
    orphans.sort_by(|a, b| a.username.cmp(&b.username));
    Ok(Json(orphans))
}

async fn delete_orphan(
    State(state): State<AppState>, Path(username): Path<String>, headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    authorize_write(&state, &headers)?;
    if username.is_empty() || username.len() > 255 || username.chars().any(char::is_control) {
        return Err(ApiError::bad_request("账号格式无效"));
    }
    let _guard = state.mutations.lock().await;
    if state.metadata.read().await.known_usernames().contains(username.as_str()) {
        return Err(ApiError::conflict("该账号已归类，不能作为未归类账号删除"));
    }
    let removed = state.credentials.remove(&HashSet::from([username])).map_err(store_error)?;
    if removed == 0 { return Err(ApiError::not_found("未归类账号不存在")); }
    Ok(StatusCode::NO_CONTENT)
}

fn validate_new_application(
    metadata: &Metadata, user_id: &str, application_id: &str, device_ids: &[String],
) -> Result<(), ApiError> {
    let user = metadata.users.iter().find(|user| user.id == user_id)
        .ok_or_else(|| ApiError::not_found("主用户不存在"))?;
    if user.applications.iter().any(|app| app.id == application_id) {
        return Err(ApiError::conflict("应用标识已存在"));
    }
    validate_devices_exist(user, device_ids)
}

fn validate_new_bindings(
    metadata: &Metadata, user_id: &str, application_id: &str, device_ids: &[String],
) -> Result<(), ApiError> {
    let user = metadata.users.iter().find(|user| user.id == user_id)
        .ok_or_else(|| ApiError::not_found("主用户不存在"))?;
    validate_devices_exist(user, device_ids)?;
    let app = user.applications.iter().find(|app| app.id == application_id)
        .ok_or_else(|| ApiError::not_found("应用不存在"))?;
    if device_ids.iter().any(|id| app.credentials.iter().any(|credential| &credential.device_id == id)) {
        return Err(ApiError::conflict("所选设备中存在已经绑定到该应用的设备"));
    }
    Ok(())
}

fn validate_devices_exist(user: &PrimaryUser, device_ids: &[String]) -> Result<(), ApiError> {
    if device_ids.iter().all(|id| user.devices.iter().any(|device| &device.id == id)) {
        Ok(())
    } else { Err(ApiError::not_found("所选设备不存在")) }
}

fn find_user_mut<'a>(metadata: &'a mut Metadata, user_id: &str) -> Result<&'a mut PrimaryUser, ApiError> {
    metadata.users.iter_mut().find(|user| user.id == user_id)
        .ok_or_else(|| ApiError::not_found("主用户不存在"))
}

fn find_application_mut<'a>(user: &'a mut PrimaryUser, application_id: &str) -> Result<&'a mut Application, ApiError> {
    user.applications.iter_mut().find(|app| app.id == application_id)
        .ok_or_else(|| ApiError::not_found("应用不存在"))
}

fn require_unchanged_id(path_id: &str, supplied: &str, message: &'static str) -> Result<(), ApiError> {
    let supplied = normalize_identifier(supplied).map_err(ApiError::bad_request)?;
    if supplied == path_id { Ok(()) } else { Err(ApiError::bad_request(message)) }
}

fn normalized_path_id(value: &str) -> Result<String, ApiError> {
    normalize_identifier(value).map_err(ApiError::bad_request)
}

fn application_url(base: &str, user_id: &str, application_id: &str) -> String {
    format!("{base}/{user_id}/{application_id}/")
}

fn ensure_no_existing_credentials(
    state: &AppState,
    prepared: &[PreparedCredential],
) -> Result<(), ApiError> {
    let existing = state.credentials.usernames().map_err(store_error)?;
    if prepared
        .iter()
        .any(|item| existing.contains(&item.credential.username))
    {
        return Err(ApiError::conflict("生成的 WebDAV 账号已经存在；请先清理未归类账号"));
    }
    Ok(())
}

async fn commit_activation(
    state: &AppState, previous: &Metadata, metadata: Metadata, records: Vec<(String, String)>,
) -> Result<(), ApiError> {
    let added: HashSet<String> = records.iter().map(|(username, _)| username.clone()).collect();
    state.credentials.upsert_many(records).map_err(store_error)?;
    if let Err(error) = state.metadata_store.save(&metadata) {
        if let Err(rollback_err) = state.credentials.remove(&added) {
            tracing::error!(error = %rollback_err, "credential rollback failed after metadata save error");
        }
        return Err(store_error(error));
    }
    if let Err(error) = state.authorization.save(&metadata.authorization_groups()) {
        if let Err(rollback_err) = state.metadata_store.save(previous) {
            tracing::error!(error = %rollback_err, "metadata rollback failed after authorization save error");
        }
        if let Err(rollback_err) = state.credentials.remove(&added) {
            tracing::error!(error = %rollback_err, "credential rollback failed after authorization save error");
        }
        return Err(store_error(error));
    }
    *state.metadata.write().await = metadata;
    Ok(())
}

async fn commit_revocation(
    state: &AppState, metadata: Metadata, usernames: HashSet<String>,
) -> Result<(), ApiError> {
    state.authorization.save(&metadata.authorization_groups()).map_err(store_error)?;
    let credential_error = if usernames.is_empty() {
        None
    } else {
        state.credentials.remove(&usernames).err()
    };
    let metadata_error = state.metadata_store.save(&metadata).err();
    *state.metadata.write().await = metadata;
    if let Some(error) = credential_error {
        tracing::error!(error = %error, "credential removal failed after authorization revocation");
        if let Some(meta_error) = metadata_error {
            tracing::error!(error = %meta_error, "metadata commit also failed after authorization revocation");
        }
        return Err(ApiError::internal());
    }
    if let Some(error) = metadata_error {
        tracing::error!(error = %error, "metadata commit failed after credential revocation");
        return Err(ApiError::internal());
    }
    Ok(())
}

fn save_metadata(state: &AppState, metadata: &Metadata) -> Result<(), ApiError> {
    state.metadata_store.save(metadata).map_err(store_error)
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
    let supplied = headers.get("x-csrf-token").and_then(|value| value.to_str().ok()).unwrap_or("");
    if supplied.len() == session.csrf.len()
        && supplied.as_bytes().ct_eq(session.csrf.as_bytes()).unwrap_u8() == 1
    { Ok(()) } else { Err(ApiError::csrf()) }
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
    if state.config.secure_cookie { cookie.push_str("; Secure"); }
    cookie
}

fn valid_admin_username(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && !value.starts_with('-')
        && value.chars().all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '@' | '-'))
}

fn source_ip(state: &AppState, headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    if state.config.trust_proxy_headers {
        for value in headers.get_all("x-forwarded-for").iter().rev() {
            if let Ok(text) = value.to_str() {
                for candidate in text.rsplit(',') {
                    let candidate = candidate.trim();
                    if candidate.parse::<std::net::IpAddr>().is_ok() {
                        return candidate.to_owned();
                    }
                }
            }
        }
    }
    peer.map(|address| address.ip().to_string()).unwrap_or_else(|| "unknown".to_owned())
}

fn login_failed() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "login_failed", "用户名或密码错误")
}

#[derive(Default)]
struct LoginLimiter { attempts: HashMap<String, VecDeque<Instant>> }

impl LoginLimiter {
    const WINDOW: Duration = Duration::from_secs(300);
    const MAX_ATTEMPTS: usize = 5;
    const MAX_KEYS: usize = 4096;

    fn allow(&mut self, key: &str) -> bool {
        self.allow_at(key, Instant::now())
    }

    fn allow_at(&mut self, key: &str, now: Instant) -> bool {
        if !self.attempts.contains_key(key) && self.attempts.len() >= Self::MAX_KEYS {
            self.prune(now);
            if self.attempts.len() >= Self::MAX_KEYS
                && let Some(evict) = self
                    .attempts
                    .iter()
                    .min_by_key(|(_, entries)| (entries.len() >= Self::MAX_ATTEMPTS, entries.back().copied()))
                    .map(|(candidate, _)| candidate.clone())
            {
                self.attempts.remove(&evict);
            }
        }
        let attempts = self.attempts.entry(key.to_owned()).or_default();
        while attempts.front().is_some_and(|attempt| now.duration_since(*attempt) > Self::WINDOW) {
            attempts.pop_front();
        }
        if attempts.len() >= Self::MAX_ATTEMPTS { return false; }
        attempts.push_back(now);
        true
    }

    fn prune(&mut self, now: Instant) {
        self.attempts.retain(|_, entries| {
            while entries.front().is_some_and(|attempt| now.duration_since(*attempt) > Self::WINDOW) {
                entries.pop_front();
            }
            !entries.is_empty()
        });
    }

    fn clear(&mut self, key: &str) { self.attempts.remove(key); }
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
            Ok(format!("{username}:$2y$") + &format!("{cost:02}$")
                + &URL_SAFE_NO_PAD.encode(digest))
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

    struct TestApp {
        router: Router,
        _directory: tempfile::TempDir,
        users_file: std::path::PathBuf,
        groups_file: std::path::PathBuf,
        data_root: std::path::PathBuf,
        apache_config_file: std::path::PathBuf,
    }

    async fn test_app(session_seconds: i64) -> TestApp {
        let directory = tempfile::tempdir().unwrap();
        let users_file = directory.path().join("users.htpasswd");
        let groups_file = directory.path().join("apps.groups");
        let admin_file = directory.path().join("admin.htpasswd");
        let metadata_file = directory.path().join("metadata.json");
        let data_root = directory.path().join("data");
        let apache_config_dir = directory.path().join("apache2");
        let apache_sites = apache_config_dir.join("sites-enabled");
        let apache_config_file = apache_sites.join("webdav.conf");
        std::fs::create_dir(&data_root).unwrap();
        std::fs::create_dir_all(&apache_sites).unwrap();
        std::fs::write(&users_file, "# test\n").unwrap();
        std::fs::write(&groups_file, "").unwrap();
        std::fs::write(&admin_file, "admin:fake\n").unwrap();
        std::fs::write(&apache_config_file, format!(
            "AuthUserFile {}\nAuthGroupFile {}\n<LocationMatch x>\nRequire group davadmin.x\n</LocationMatch>\n",
            users_file.display(),
            groups_file.display(),
        )).unwrap();
        let config = Arc::new(ValidatedConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            base_path: "/dav-admin".into(),
            dav_base_url: "/dav".into(),
            users_file: users_file.clone(),
            groups_file: groups_file.clone(),
            admin_file,
            metadata_file,
            data_root: data_root.clone(),
            htpasswd_path: "fake".into(),
            apache_config_dir,
            bcrypt_cost: 12,
            session_key: vec![42; 32],
            session_seconds,
            trust_proxy_headers: false,
            secure_cookie: true,
        });
        let state = AppState::load(config, Arc::new(FakeHtpasswd)).await.unwrap();
        TestApp {
            router: router(state),
            _directory: directory,
            users_file,
            groups_file,
            data_root,
            apache_config_file,
        }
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
        if let Some(cookie) = cookie { builder = builder.header(header::COOKIE, cookie); }
        if let Some(csrf) = csrf { builder = builder.header("x-csrf-token", csrf); }
        let mut request = builder.body(Body::from(body.to_owned())).unwrap();
        request.extensions_mut().insert(ConnectInfo(
            "127.0.0.1:43210".parse::<SocketAddr>().unwrap(),
        ));
        app.clone().oneshot(request).await.unwrap()
    }

    async fn response_json(response: Response) -> serde_json::Value {
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    async fn login_session(app: &Router) -> (String, String) {
        let response = request(
            app,
            "POST",
            "/dav-admin/api/v1/login",
            r#"{"username":"admin","password":"correct horse"}"#,
            None,
            None,
        ).await;
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap()
            .split(';').next().unwrap().to_owned();
        let json = response_json(response).await;
        (cookie, json["csrfToken"].as_str().unwrap().to_owned())
    }

    #[test]
    fn limiter_blocks_the_sixth_attempt() {
        let mut limiter = LoginLimiter::default();
        for _ in 0..5 { assert!(limiter.allow("127.0.0.1|admin")); }
        assert!(!limiter.allow("127.0.0.1|admin"));
    }

    #[tokio::test]
    async fn authentication_csrf_and_three_level_lifecycle() {
        let test = test_app(3600).await;
        assert_eq!(
            request(&test.router, "GET", "/dav-admin/api/v1/users", "", None, None).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let (cookie, csrf) = login_session(&test.router).await;
        assert_eq!(
            request(
                &test.router,
                "POST",
                "/dav-admin/api/v1/users",
                r#"{"id":"alice","displayName":"爱丽丝"}"#,
                Some(&cookie),
                None,
            ).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            request(
                &test.router,
                "POST",
                "/dav-admin/api/v1/users",
                r#"{"id":"alice","displayName":"爱丽丝"}"#,
                Some(&cookie),
                Some(&csrf),
            ).await.status(),
            StatusCode::CREATED
        );

        for (id, name) in [("phone", "手机"), ("laptop", "电脑")] {
            let body = format!(r#"{{"id":"{id}","displayName":"{name}"}}"#);
            assert_eq!(
                request(
                    &test.router,
                    "POST",
                    "/dav-admin/api/v1/users/alice/devices",
                    &body,
                    Some(&cookie),
                    Some(&csrf),
                ).await.status(),
                StatusCode::CREATED
            );
        }

        let joplin = request(
            &test.router,
            "POST",
            "/dav-admin/api/v1/users/alice/applications",
            r#"{"id":"joplin","displayName":"Joplin","deviceIds":["phone","laptop"]}"#,
            Some(&cookie),
            Some(&csrf),
        ).await;
        assert_eq!(joplin.status(), StatusCode::CREATED);
        let joplin = response_json(joplin).await;
        assert_eq!(joplin["credentials"].as_array().unwrap().len(), 2);
        assert_eq!(joplin["application"]["davUrl"], "/dav/alice/joplin/");
        assert!(test.data_root.join("alice/joplin").is_dir());
        let first_password = joplin["credentials"][0]["password"].as_str().unwrap().to_owned();

        let infuse = request(
            &test.router,
            "POST",
            "/dav-admin/api/v1/users/alice/applications",
            r#"{"id":"infuse","displayName":"Infuse","deviceIds":["phone"]}"#,
            Some(&cookie),
            Some(&csrf),
        ).await;
        assert_eq!(infuse.status(), StatusCode::CREATED);
        assert!(std::fs::read_to_string(&test.groups_file).unwrap()
            .contains("davadmin.alice.infuse: alice.infuse.phone"));

        let listed = response_json(request(
            &test.router,
            "GET",
            "/dav-admin/api/v1/users",
            "",
            Some(&cookie),
            None,
        ).await).await.to_string();
        assert!(listed.contains("alice.joplin.phone"));
        assert!(!listed.contains(&first_password));

        assert_eq!(
            request(
                &test.router,
                "DELETE",
                "/dav-admin/api/v1/users/alice/applications/joplin/devices/phone",
                "",
                Some(&cookie),
                Some(&csrf),
            ).await.status(),
            StatusCode::NO_CONTENT
        );
        let credentials = std::fs::read_to_string(&test.users_file).unwrap();
        assert!(!credentials.contains("alice.joplin.phone:"));
        assert!(credentials.contains("alice.infuse.phone:"));

        let retained = test.data_root.join("alice/infuse/keep.txt");
        std::fs::write(&retained, "retained").unwrap();
        assert_eq!(
            request(
                &test.router,
                "DELETE",
                "/dav-admin/api/v1/users/alice/applications/infuse",
                "",
                Some(&cookie),
                Some(&csrf),
            ).await.status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(std::fs::read_to_string(retained).unwrap(), "retained");
        assert!(!std::fs::read_to_string(&test.users_file).unwrap()
            .contains("alice.infuse.phone:"));
    }

    #[tokio::test]
    async fn expired_sessions_are_rejected() {
        let test = test_app(-1).await;
        let (cookie, _) = login_session(&test.router).await;
        assert_eq!(
            request(
                &test.router,
                "GET",
                "/dav-admin/api/v1/users",
                "",
                Some(&cookie),
                None,
            ).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn environment_endpoint_rechecks_apache_configuration() {
        let test = test_app(3600).await;
        assert_eq!(
            request(
                &test.router,
                "GET",
                "/dav-admin/api/v1/environment",
                "",
                None,
                None,
            ).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let (cookie, _) = login_session(&test.router).await;
        let healthy = response_json(request(
            &test.router,
            "GET",
            "/dav-admin/api/v1/environment",
            "",
            Some(&cookie),
            None,
        ).await).await;
        assert_eq!(healthy["apache"]["checks"].as_array().unwrap().len(), 3);
        assert!(healthy["apache"]["warnings"].as_array().unwrap().is_empty());

        std::fs::write(
            &test.apache_config_file,
            "AuthUserFile /tmp/wrong.htpasswd\n",
        ).unwrap();
        let broken = response_json(request(
            &test.router,
            "GET",
            "/dav-admin/api/v1/environment",
            "",
            Some(&cookie),
            None,
        ).await).await;
        assert!(broken["apache"]["warnings"].as_array().unwrap().iter().any(
            |warning| warning.as_str().unwrap().contains("面板创建的凭据不会生效")
        ));
    }

    #[test]
    fn root_base_path_renders_valid_asset_and_api_paths() {
        let html = assets::index("/");
        assert!(html.contains(r#"<meta name="davadmin-base" content="">"#));
        assert!(html.contains(r#"href="/assets/app.css""#));
        assert!(html.contains(r#"src="/assets/app.js""#));
        assert!(!html.contains("//assets/"));
    }

    #[tokio::test]
    async fn source_ip_uses_rightmost_forwarded_ip() {
        let directory = tempfile::tempdir().unwrap();
        let users_file = directory.path().join("users.htpasswd");
        let groups_file = directory.path().join("apps.groups");
        let admin_file = directory.path().join("admin.htpasswd");
        let metadata_file = directory.path().join("metadata.json");
        let data_root = directory.path().join("data");
        std::fs::create_dir(&data_root).unwrap();
        std::fs::write(&users_file, "").unwrap();
        std::fs::write(&groups_file, "").unwrap();
        std::fs::write(&admin_file, "admin:fake\n").unwrap();
        let config = Arc::new(ValidatedConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            base_path: "/dav-admin".into(),
            dav_base_url: "/dav".into(),
            users_file,
            groups_file,
            admin_file,
            metadata_file,
            data_root,
            htpasswd_path: "fake".into(),
            apache_config_dir: directory.path().join("apache2"),
            bcrypt_cost: 12,
            session_key: vec![42; 32],
            session_seconds: 3600,
            trust_proxy_headers: true,
            secure_cookie: true,
        });
        let state = AppState::load(config, Arc::new(FakeHtpasswd)).await.unwrap();
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("5.6.7.8, 203.0.113.9"),
        );
        let peer = Some("127.0.0.1:12345".parse().unwrap());
        assert_eq!(source_ip(&state, &headers, peer), "203.0.113.9");
    }

    #[test]
    fn limiter_bounds_memory_and_preserves_blocked_keys() {
        let mut limiter = LoginLimiter::default();
        let start = Instant::now();
        for _ in 0..LoginLimiter::MAX_ATTEMPTS {
            assert!(limiter.allow_at("victim|admin", start));
        }
        assert!(!limiter.allow_at("victim|admin", start));
        for index in 0..(LoginLimiter::MAX_KEYS + 32) {
            assert!(limiter.allow_at(&format!("flood-{index}|ghost"), start));
        }
        assert!(limiter.attempts.len() <= LoginLimiter::MAX_KEYS);
        assert!(!limiter.allow_at("victim|admin", start));
    }

    #[tokio::test]
    async fn orphan_conflict_does_not_create_stray_application_directory() {
        let test = test_app(3600).await;
        let (cookie, csrf) = login_session(&test.router).await;
        assert_eq!(
            request(&test.router, "POST", "/dav-admin/api/v1/users", r#"{"id":"alice","displayName":"Alice"}"#, Some(&cookie), Some(&csrf)).await.status(),
            StatusCode::CREATED
        );
        assert_eq!(
            request(&test.router, "POST", "/dav-admin/api/v1/users/alice/devices", r#"{"id":"phone","displayName":"Phone"}"#, Some(&cookie), Some(&csrf)).await.status(),
            StatusCode::CREATED
        );
        std::fs::write(&test.users_file, "alice.joplin.phone:$2y$12$existing\n").unwrap();
        assert_eq!(
            request(&test.router, "POST", "/dav-admin/api/v1/users/alice/applications", r#"{"id":"joplin","displayName":"Joplin","deviceIds":["phone"]}"#, Some(&cookie), Some(&csrf)).await.status(),
            StatusCode::CONFLICT
        );
        assert!(!test.data_root.join("alice/joplin").exists());
    }

    #[tokio::test]
    async fn revocation_commits_metadata_even_when_credential_removal_fails() {
        let test = test_app(3600).await;
        let (cookie, csrf) = login_session(&test.router).await;
        assert_eq!(
            request(&test.router, "POST", "/dav-admin/api/v1/users", r#"{"id":"alice","displayName":"Alice"}"#, Some(&cookie), Some(&csrf)).await.status(),
            StatusCode::CREATED
        );
        assert_eq!(
            request(&test.router, "POST", "/dav-admin/api/v1/users/alice/devices", r#"{"id":"phone","displayName":"Phone"}"#, Some(&cookie), Some(&csrf)).await.status(),
            StatusCode::CREATED
        );
        assert_eq!(
            request(&test.router, "POST", "/dav-admin/api/v1/users/alice/applications", r#"{"id":"joplin","displayName":"Joplin","deviceIds":["phone"]}"#, Some(&cookie), Some(&csrf)).await.status(),
            StatusCode::CREATED
        );
        // Corrupt users.htpasswd so credentials.remove fails after apps.groups already revoked access.
        std::fs::write(&test.users_file, "alice.joplin.phone:$2y$12$hash\ncorrupt line without colon\n").unwrap();
        assert_eq!(
            request(&test.router, "DELETE", "/dav-admin/api/v1/users/alice/applications/joplin", "", Some(&cookie), Some(&csrf)).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(!std::fs::read_to_string(&test.groups_file).unwrap().contains("davadmin.alice.joplin"));
        let users = response_json(
            request(&test.router, "GET", "/dav-admin/api/v1/users", "", Some(&cookie), None).await,
        ).await;
        assert!(users[0]["applications"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn activation_rolls_back_metadata_and_credentials_when_authorization_fails() {
        let test = test_app(3600).await;
        let (cookie, csrf) = login_session(&test.router).await;
        assert_eq!(
            request(&test.router, "POST", "/dav-admin/api/v1/users", r#"{"id":"alice","displayName":"Alice"}"#, Some(&cookie), Some(&csrf)).await.status(),
            StatusCode::CREATED
        );
        assert_eq!(
            request(&test.router, "POST", "/dav-admin/api/v1/users/alice/devices", r#"{"id":"phone","displayName":"Phone"}"#, Some(&cookie), Some(&csrf)).await.status(),
            StatusCode::CREATED
        );
        // Remove groups_file so authorization.save fails when reading existing permissions.
        std::fs::remove_file(&test.groups_file).unwrap();
        assert_eq!(
            request(&test.router, "POST", "/dav-admin/api/v1/users/alice/applications", r#"{"id":"joplin","displayName":"Joplin","deviceIds":["phone"]}"#, Some(&cookie), Some(&csrf)).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert!(!std::fs::read_to_string(&test.users_file).unwrap().contains("alice.joplin.phone:"));
        let metadata: Metadata = serde_json::from_slice(
            &std::fs::read(test._directory.path().join("metadata.json")).unwrap(),
        ).unwrap();
        assert!(metadata.users[0].applications.is_empty());
    }
}
