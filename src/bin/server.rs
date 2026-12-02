#[path = "../auth.rs"]
mod auth;

#[path = "../access_control.rs"]
mod access_control;

#[path = "../integrity.rs"]
mod integrity;

#[path = "../license.rs"]
mod license;

#[path = "../audit.rs"]
mod audit;

#[path = "../blockchain.rs"]
mod blockchain;

use blockchain::Blockchain;
use std::{fs, path::Path};
static CHAIN_LOCK: Mutex<()> = Mutex::new(());
const CHAIN_FILE: &str = "data/blockchain.json";

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};

use rand::{RngCore, rngs::OsRng};
use serde::Deserialize;
use serde_json::{Value, json};

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone)]
struct Session {
    user_id: u64,
    expires: Instant,
}

#[derive(Clone, Default)]
struct AppState {
    sessions: Arc<Mutex<HashMap<String, Session>>>,
    failed_attempts: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
}

#[derive(Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

type ApiResponse = (StatusCode, Json<Value>);

fn unauthorized() -> ApiResponse {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "Unauthorized"})),
    )
}

fn request_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn get_request_id(headers: &HeaderMap) -> &str {
    headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown")
}

async fn request_logger(mut request: Request, next: Next) -> Response {
    let id = request_id();
    let method = request.method().to_string();

    let path = match request.uri().path() {
        "/health" => "/health",
        "/auth/token" => "/auth/token",
        "/whoami" => "/whoami",
        "/api/admin" => "/api/admin",
        "/api/records" => "/api/records",
        "/api/chain/verify" => "/api/chain/verify",
        _ => "unknown_route",
    };

    request
        .headers_mut()
        .insert("x-request-id", id.parse().unwrap());

    let start = Instant::now();

    let mut response = next.run(request).await;

    let status = response.status();

    let level = if status.is_server_error() {
        "ERROR"
    } else if status.is_client_error() {
        "WARNING"
    } else {
        "INFO"
    };

    audit::log(
        level,
        "http_request",
        "unknown",
        &format!("{} {} request_id={}", method, path, id),
        &format!(
            "status={} duration_ms={}",
            status.as_u16(),
            start.elapsed().as_millis()
        ),
    );

    response
        .headers_mut()
        .insert("x-request-id", id.parse().unwrap());

    response
}

async fn health() -> Json<Value> {
    Json(json!({
        "service": "SecureVault",
        "status": "online"
    }))
}

async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(data): Json<LoginRequest>,
) -> ApiResponse {
    let id = get_request_id(&headers);
    let username = data.username.clone();

    if username.is_empty() || username.len() > 64 {
        audit::log(
            "WARNING",
            "login_failed",
            "unknown",
            &format!("authentication request_id={}", id),
            "invalid_username",
        );

        return unauthorized();
    }

    let user = match tokio::task::spawn_blocking(move || {
        auth::login(&data.username, &data.password)
    })
    .await
    {
        Ok(Ok(user)) => user,

        Ok(Err(_)) => {
            audit::log(
                "WARNING",
                "login_failed",
                &username,
                &format!("authentication request_id={}", id),
                "denied",
            );

            let mut attempts = state.failed_attempts.lock().unwrap();

            let now = Instant::now();

            attempts.retain(|_, (_, time)| now.duration_since(*time) < Duration::from_secs(60));

            if attempts.len() < 10000 || attempts.contains_key(&username) {
                let entry = attempts.entry(username.clone()).or_insert((0, now));

                entry.0 += 1;

                if entry.0 == 5 {
                    audit::log(
                        "WARNING",
                        "security_alert",
                        &username,
                        &format!("authentication request_id={}", id),
                        "5 failed login attempts within 60 seconds",
                    );

                    audit::monitor_failed_attempts(entry.0);
                }
            }

            return unauthorized();
        }

        Err(_) => {
            audit::log(
                "ERROR",
                "authentication_error",
                &username,
                &format!("authentication request_id={}", id),
                "internal_error",
            );

            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "Internal server error"})),
            );
        }
    };

    state.failed_attempts.lock().unwrap().remove(&username);

    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);

    let token = hex::encode(bytes);

    let session = Session {
        user_id: user.id,
        expires: Instant::now() + Duration::from_secs(1800),
    };

    {
        let mut sessions = state.sessions.lock().unwrap();

        sessions.retain(|_, s| s.expires > Instant::now());

        sessions.insert(token.clone(), session);
    }

    audit::log(
        "INFO",
        "login_success",
        &user.username,
        &format!("authentication request_id={}", id),
        "success",
    );

    (
        StatusCode::OK,
        Json(json!({
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": 1800
        })),
    )
}

fn authenticate(state: &AppState, headers: &HeaderMap) -> Option<auth::User> {
    let token = headers
        .get("Authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")?;

    let session = {
        let sessions = state.sessions.lock().ok()?;
        sessions.get(token)?.clone()
    };

    if session.expires <= Instant::now() {
        return None;
    }

    let users = match auth::load_users() {
        Ok(users) => users,
        Err(_) => {
            audit::log(
                "ERROR",
                "integrity_error",
                &session.user_id.to_string(),
                &format!("load_users request_id={}", get_request_id(headers)),
                "verification_or_read_failed",
            );

            return None;
        }
    };

    users
        .into_iter()
        .find(|u| u.id == session.user_id && u.active)
}

async fn whoami(State(state): State<AppState>, headers: HeaderMap) -> ApiResponse {
    let id = get_request_id(&headers);

    match authenticate(&state, &headers) {
        Some(user) => {
            audit::log(
                "INFO",
                "access_granted",
                &user.username,
                &format!("whoami request_id={}", id),
                "success",
            );

            (
                StatusCode::OK,
                Json(json!({
                    "id": user.id,
                    "username": user.username,
                    "role": user.role
                })),
            )
        }

        None => {
            audit::log(
                "WARNING",
                "access_denied",
                "unknown",
                &format!("whoami request_id={}", id),
                "401 Unauthorized",
            );

            unauthorized()
        }
    }
}

async fn admin(State(state): State<AppState>, headers: HeaderMap) -> ApiResponse {
    let id = get_request_id(&headers);

    let Some(user) = authenticate(&state, &headers) else {
        audit::log(
            "WARNING",
            "access_denied",
            "unknown",
            &format!("admin request_id={}", id),
            "401 Unauthorized",
        );

        return unauthorized();
    };

    if !access_control::check_access(Some(&user), access_control::Action::ManageUsers, None) {
        audit::log(
            "WARNING",
            "access_denied",
            &user.username,
            &format!("admin request_id={}", id),
            "403 Forbidden",
        );

        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "Access denied"})),
        );
    }

    audit::log(
        "INFO",
        "admin_access",
        &user.username,
        &format!("admin request_id={}", id),
        "success",
    );

    (
        StatusCode::OK,
        Json(json!({
            "message": "Admin access granted"
        })),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedRecord {
    version: u32,
    nonce: String,
    ciphertext: String,
}

fn load_chain() -> Result<Blockchain, String> {
    let bytes = fs::read(CHAIN_FILE).map_err(|e| e.to_string())?;
    let chain: Blockchain = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if !chain.verify() {
        return Err("Invalid blockchain".into());
    }
    Ok(chain)
}

fn save_chain(chain: &Blockchain) -> Result<(), String> {
    fs::create_dir_all("data").map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec_pretty(chain).map_err(|e| e.to_string())?;
    fs::write("data/blockchain.tmp", bytes).map_err(|e| e.to_string())?;
    fs::rename("data/blockchain.tmp", CHAIN_FILE).map_err(|e| e.to_string())
}

fn chain_error() -> ApiResponse {
    audit::log(
        "ERROR",
        "chain_error",
        "system",
        "blockchain",
        "verification_or_storage_failed",
    );
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error":"Blockchain unavailable or invalid"})),
    )
}

fn forbidden() -> ApiResponse {
    (
        StatusCode::FORBIDDEN,
        Json(json!({"error":"Access denied"})),
    )
}

async fn create_record(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(data): Json<EncryptedRecord>,
) -> ApiResponse {
    let Some(user) = authenticate(&state, &headers) else {
        return unauthorized();
    };
    if !matches!(user.role.as_str(), "Admin" | "Operator") {
        return forbidden();
    }
    if data.version != 1
        || data.nonce.len() != 24
        || hex::decode(&data.nonce).is_err()
        || data.ciphertext.len() < 32
        || data.ciphertext.len() > 131072
        || hex::decode(&data.ciphertext).is_err()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"Invalid encrypted payload"})),
        );
    }
    let Ok(_guard) = CHAIN_LOCK.lock() else {
        return chain_error();
    };
    let Ok(mut chain) = load_chain() else {
        return chain_error();
    };
    let record = json!({"owner_id":user.id,"version":data.version,"nonce":data.nonce,"ciphertext":data.ciphertext});
    let Ok(block) = chain.add(record.to_string()) else {
        return chain_error();
    };
    if save_chain(&chain).is_err() {
        return chain_error();
    }
    audit::log(
        "INFO",
        "encrypted_record_created",
        &user.username,
        &format!("request_id={}", get_request_id(&headers)),
        "success",
    );
    (
        StatusCode::CREATED,
        Json(json!({"index":block.index,"hash":block.hash})),
    )
}

async fn list_records(State(state): State<AppState>, headers: HeaderMap) -> ApiResponse {
    let Some(user) = authenticate(&state, &headers) else {
        return unauthorized();
    };
    if !matches!(user.role.as_str(), "Admin" | "Operator" | "Viewer") {
        return forbidden();
    }
    let Ok(_guard) = CHAIN_LOCK.lock() else {
        return chain_error();
    };
    let Ok(chain) = load_chain() else {
        return chain_error();
    };
    let mut records = Vec::new();
    for block in chain.blocks.iter().skip(1) {
        let Ok(mut record) = serde_json::from_str::<Value>(&block.data) else {
            return chain_error();
        };
        if record["owner_id"].as_u64() == Some(user.id) {
            record["index"] = json!(block.index);
            records.push(record);
        }
    }
    (StatusCode::OK, Json(json!({"records":records})))
}

async fn verify_chain(State(state): State<AppState>, headers: HeaderMap) -> ApiResponse {
    let Some(user) = authenticate(&state, &headers) else {
        return unauthorized();
    };
    if !access_control::check_access(Some(&user), access_control::Action::ManageUsers, None) {
        return forbidden();
    }
    let Ok(_guard) = CHAIN_LOCK.lock() else {
        return chain_error();
    };
    match load_chain() {
        Ok(chain) => (
            StatusCode::OK,
            Json(
                json!({"valid":true,"blocks":chain.blocks.len(),"head":chain.blocks.last().map(|b| &b.hash)}),
            ),
        ),
        Err(_) => {
            audit::log(
                "WARNING",
                "chain_verification_failed",
                &user.username,
                "verify_chain",
                "invalid_or_unreadable",
            );
            (
                StatusCode::CONFLICT,
                Json(json!({"valid":false,"error":"Invalid or unreadable blockchain"})),
            )
        }
    }
}

#[tokio::main]
async fn main() {
    audit::log(
        "INFO",
        "server_start",
        "system",
        "initialization",
        "started",
    );

    match license::verify_license() {
        Ok(lic)
            if lic.allows("authentication")
                && lic.allows("integrity_protection")
                && lic.allows("role_management") =>
        {
            println!("License verified");

            audit::log(
                "INFO",
                "license_verification",
                "system",
                "RSA-PSS",
                "success",
            );
        }

        _ => {
            audit::log(
                "CRITICAL",
                "license_verification",
                "system",
                "RSA-PSS",
                "failed",
            );

            println!("License validation failed");
            return;
        }
    }

    if auth::load_users().is_err() {
        audit::log(
            "CRITICAL",
            "integrity_error",
            "system",
            "load_users",
            "verification_or_read_failed",
        );

        println!("User integrity verification failed");
        return;
    }

    if !Path::new(CHAIN_FILE).exists() {
        if save_chain(&Blockchain::new()).is_err() {
            println!("Blockchain initialization failed");
            return;
        }
    }
    if load_chain().is_err() {
        eprintln!("WARNING: Blockchain invalid or unreadable");
    }
    let state = AppState::default();

    let app = Router::new()
        .route("/health", get(health))
        .route("/auth/token", post(login))
        .route("/whoami", get(whoami))
        .route("/api/admin", get(admin))
        .route("/api/records", get(list_records).post(create_record))
        .route("/api/chain/verify", get(verify_chain))
        .layer(middleware::from_fn(request_logger))
        .with_state(state);

    let listener = match tokio::net::TcpListener::bind("127.0.0.1:3000").await {
        Ok(listener) => listener,

        Err(_) => {
            audit::log("CRITICAL", "server_error", "system", "bind", "failed");

            return;
        }
    };

    audit::log(
        "INFO",
        "server_ready",
        "system",
        "127.0.0.1:3000",
        "success",
    );

    println!("SecureVault REST API");
    println!("http://127.0.0.1:3000");
    println!("Security logging enabled");
    println!("E2EE storage and blockchain enabled");

    let result = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;

    audit::log(
        if result.is_ok() { "INFO" } else { "ERROR" },
        "server_stop",
        "system",
        "shutdown",
        if result.is_ok() { "success" } else { "failed" },
    );
}
