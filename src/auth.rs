use bcrypt::{hash, verify};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;

const USERS_FILE: &str = "users.json";
const COST: u32 = 12;

#[derive(Debug, Serialize, Deserialize)]
pub struct User {
    pub id: u64,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub active: bool,
}

pub fn load_users() -> Result<Vec<User>, String> {
    match fs::read_to_string(USERS_FILE) {
        Ok(data) => serde_json::from_str(&data).map_err(|e| e.to_string()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.to_string()),
    }
}

fn save_users(users: &[User]) -> Result<(), String> {
    let data = serde_json::to_string_pretty(users).map_err(|e| e.to_string())?;

    fs::write(USERS_FILE, data).map_err(|e| e.to_string())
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

    users.push(User {
        id,
        username: username.to_string(),
        password_hash,
        role: "Operator".to_string(),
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
