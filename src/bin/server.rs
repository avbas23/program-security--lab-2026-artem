#[path = "../auth.rs"]
mod auth;

#[path = "../access_control.rs"]
mod access_control;

#[path = "../integrity.rs"]
mod integrity;

#[path = "../license.rs"]
mod license;

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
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

async fn health() -> Json<Value> {
    Json(json!({
        "service": "SecureVault",
        "status": "online"
    }))
}

async fn login(State(state): State<AppState>, Json(data): Json<LoginRequest>) -> ApiResponse {
    let user = match tokio::task::spawn_blocking(move || {
        auth::login(&data.username, &data.password)
    })
    .await
    {
        Ok(Ok(user)) => user,
        _ => return unauthorized(),
    };

    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);

    let token = hex::encode(bytes);

    let session = Session {
        user_id: user.id,
        expires: Instant::now() + Duration::from_secs(1800),
    };

    let mut sessions = state.sessions.lock().unwrap();
    sessions.retain(|_, s| s.expires > Instant::now());
    sessions.insert(token.clone(), session);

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

    auth::load_users()
        .ok()?
        .into_iter()
        .find(|u| u.id == session.user_id && u.active)
}

async fn whoami(State(state): State<AppState>, headers: HeaderMap) -> ApiResponse {
    match authenticate(&state, &headers) {
        Some(user) => (
            StatusCode::OK,
            Json(json!({
                "id": user.id,
                "username": user.username,
                "role": user.role
            })),
        ),
        None => unauthorized(),
    }
}

async fn admin(State(state): State<AppState>, headers: HeaderMap) -> ApiResponse {
    let Some(user) = authenticate(&state, &headers) else {
        return unauthorized();
    };

    if !access_control::check_access(Some(&user), access_control::Action::ManageUsers, None) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "Access denied"})),
        );
    }

    (
        StatusCode::OK,
        Json(json!({
            "message": "Admin access granted"
        })),
    )
}

#[tokio::main]
async fn main() {
    match license::verify_license() {
        Ok(lic)
            if lic.allows("authentication")
                && lic.allows("integrity_protection")
                && lic.allows("role_management") =>
        {
            println!("License verified");
        }
        _ => {
            println!("License validation failed");
            return;
        }
    }

    if auth::load_users().is_err() {
        println!("User integrity verification failed");
        return;
    }

    let state = AppState::default();

    let app = Router::new()
        .route("/health", get(health))
        .route("/auth/token", post(login))
        .route("/whoami", get(whoami))
        .route("/api/admin", get(admin))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .unwrap();

    println!("SecureVault REST API");
    println!("http://127.0.0.1:3000");

    axum::serve(listener, app).await.unwrap();
}
