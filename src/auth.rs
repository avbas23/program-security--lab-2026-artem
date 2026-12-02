use crate::integrity;
use bcrypt::{hash, verify};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;

const USERS_FILE: &str = "users.json";
const HMAC_FILE: &str = "users.hmac";
const COST: u32 = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: u64,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub active: bool,
}

pub fn load_users() -> Result<Vec<User>, String> {
    let key = integrity::load_key()?;

    let data = match fs::read(USERS_FILE) {
        Ok(data) => data,

        Err(e) if e.kind() == ErrorKind::NotFound => {
            if fs::exists(HMAC_FILE).map_err(|e| e.to_string())? {
                return Err("Users file missing".into());
            }

            return Ok(Vec::new());
        }

        Err(e) => return Err(e.to_string()),
    };

    let signature = fs::read_to_string(HMAC_FILE).map_err(|_| "HMAC signature missing")?;

    if !integrity::verify(&key, &data, &signature) {
        return Err("Users integrity verification failed".into());
    }

    serde_json::from_slice(&data).map_err(|e| e.to_string())
}

fn save_users(users: &[User]) -> Result<(), String> {
    let key = integrity::load_key()?;

    let data = serde_json::to_vec_pretty(users).map_err(|e| e.to_string())?;

    let signature = integrity::sign(&key, &data);

    fs::write(USERS_FILE, &data).map_err(|e| e.to_string())?;

    fs::write(HMAC_FILE, signature).map_err(|e| e.to_string())?;

    Ok(())
}

pub fn register(username: &str, password: &str) -> Result<(), String> {
    let username = username.trim();

    if username.is_empty() || username.len() > 64 {
        return Err("Invalid username".into());
    }

    if password.chars().count() < 8 {
        return Err("Minimum password length: 8 characters".into());
    }

    if password.len() > 72 {
        return Err("Maximum password length: 72 bytes".into());
    }

    let mut users = load_users()?;

    if users.iter().any(|u| u.username == username) {
        return Err("Username already exists".into());
    }

    let password_hash = hash(password, COST).map_err(|e| e.to_string())?;

    let id = users
        .iter()
        .map(|u| u.id)
        .max()
        .unwrap_or(0)
        .checked_add(1)
        .ok_or("ID limit reached")?;

    let role = if users.is_empty() {
        "Admin"
    } else {
        "Operator"
    };

    users.push(User {
        id,
        username: username.to_string(),
        password_hash,
        role: role.to_string(),
        active: true,
    });

    save_users(&users)
}

pub fn login(username: &str, password: &str) -> Result<User, String> {
    if password.len() > 72 {
        return Err("Invalid credentials".into());
    }

    let users = load_users()?;

    for user in users {
        if user.username == username && user.active {
            if verify(password, &user.password_hash).unwrap_or(false) {
                return Ok(user);
            }
        }
    }

    Err("Invalid credentials".into())
}

pub fn change_role(actor: &User, username: &str, role: &str) -> Result<(), String> {
    use crate::access_control::{Action, check_access};

    let mut users = load_users()?;

    let current = users
        .iter()
        .find(|u| u.id == actor.id)
        .ok_or("Access denied")?;

    if !check_access(Some(current), Action::ManageUsers, None) {
        return Err("Access denied".into());
    }

    if !matches!(role, "Admin" | "Operator" | "Viewer") {
        return Err("Invalid role".into());
    }

    let target = users
        .iter_mut()
        .find(|u| u.username == username)
        .ok_or("User not found")?;

    if target.id == actor.id {
        return Err("Cannot change your own role".into());
    }

    target.role = role.to_string();

    save_users(&users)
}
