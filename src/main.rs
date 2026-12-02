mod access_control;
mod auth;
mod crypto;
mod integrity;
mod license;

use access_control::{Action, check_access};
use std::io::{self, Write};
use std::thread;
use std::time::Duration;

struct Record {
    id: u64,
    owner_id: u64,
    encrypted_content: Vec<u8>,
}

fn input(prompt: &str) -> String {
    print!("{}", prompt);
    io::stdout().flush().expect("Output error");

    let mut value = String::new();
    io::stdin().read_line(&mut value).expect("Input error");

    value.trim().to_string()
}

fn main() {
    let license = match license::verify_license() {
        Ok(license) => {
            println!("License signature verified");
            println!("License ID: {}", license.license_id);
            println!("Owner: {}", license.owner);
            println!("License type: {}", license.license_type);
            println!("Expires: {}", license.expires_at);
            license
        }
        Err(e) => {
            println!("License validation failed: {}", e);
            println!("SecureVault startup blocked");
            return;
        }
    };

    if !license.allows("integrity_protection") {
        println!("Required integrity protection feature missing");
        return;
    }

    let key = crypto::generate_key();
    let mut current_user: Option<auth::User> = None;
    let mut failed_attempts = 0;
    let mut records: Vec<Record> = Vec::new();
    let mut next_id = 1;

    println!("AES-256-GCM initialized");

    loop {
        if let Err(e) = license::verify_license() {
            println!("License validation failed: {}", e);
            break;
        }

        if let Some(user) = &current_user {
            current_user = auth::load_users()
                .ok()
                .and_then(|users| users.into_iter().find(|u| u.id == user.id && u.active));
        }

        println!("\n=== SecureVault ===");

        match &current_user {
            Some(user) => {
                println!("User: {}", user.username);
                println!("Role: {}", user.role);
            }
            None => println!("Not authenticated"),
        }

        println!("1. Register");
        println!("2. Login");
        println!("3. Create encrypted record");
        println!("4. Read record");
        println!("5. Update record");
        println!("6. Delete record");
        println!("7. Change user role");
        println!("8. Logout");
        println!("9. Show encrypted record");
        println!("0. Exit");

        let choice = input("Select: ");

        let required_feature = match choice.as_str() {
            "1" | "2" => Some("authentication"),
            "3" | "4" | "5" | "6" | "9" => Some("encrypted_records"),
            "7" => Some("role_management"),
            _ => None,
        };

        if let Some(feature) = required_feature {
            if !license.allows(feature) {
                println!("Feature not available in license");
                continue;
            }
        }

        match choice.as_str() {
            "1" => {
                if current_user.is_some() {
                    println!("Logout first");
                    continue;
                }

                let username = input("Username: ");
                let password =
                    rpassword::prompt_password("Password: ").expect("Password input error");

                match auth::register(&username, &password) {
                    Ok(_) => println!("Registration successful"),
                    Err(e) => println!("Error: {}", e),
                }
            }

            "2" => {
                if current_user.is_some() {
                    println!("Already authenticated");
                    continue;
                }

                let username = input("Username: ");
                let password =
                    rpassword::prompt_password("Password: ").expect("Password input error");

                match auth::login(&username, &password) {
                    Ok(user) => {
                        current_user = Some(user);
                        failed_attempts = 0;
                        println!("Login successful");
                    }

                    Err(_) => {
                        failed_attempts += 1;
                        println!("Invalid credentials");

                        if failed_attempts >= 5 {
                            println!("Wait 30 seconds");
                            thread::sleep(Duration::from_secs(30));
                            failed_attempts = 0;
                        }
                    }
                }
            }

            "3" => {
                if !check_access(current_user.as_ref(), Action::Create, None) {
                    println!("Access denied");
                    continue;
                }

                if let Some(user) = &current_user {
                    let content = input("Record content: ");

                    match crypto::encrypt(&key, content.as_bytes()) {
                        Ok(encrypted) => {
                            records.push(Record {
                                id: next_id,
                                owner_id: user.id,
                                encrypted_content: encrypted,
                            });

                            println!("Encryption successful");
                            println!("Record ID: {}", next_id);

                            next_id += 1;
                        }

                        Err(e) => println!("Error: {}", e),
                    }
                }
            }

            "4" | "5" | "6" | "9" => {
                let action = match choice.as_str() {
                    "4" | "9" => Action::Read,
                    "5" => Action::Update,
                    "6" => Action::Delete,
                    _ => unreachable!(),
                };

                let id = match input("Record ID: ").parse::<u64>() {
                    Ok(id) => id,
                    Err(_) => {
                        println!("Invalid ID");
                        continue;
                    }
                };

                let Some(index) = records.iter().position(|r| r.id == id) else {
                    println!("Access denied or record not found");
                    continue;
                };

                if !check_access(current_user.as_ref(), action, Some(records[index].owner_id)) {
                    println!("Access denied");
                    continue;
                }

                match choice.as_str() {
                    "4" => match crypto::decrypt(&key, &records[index].encrypted_content) {
                        Ok(data) => {
                            println!("Authentication successful");
                            println!("Decryption successful");
                            println!("Content: {}", String::from_utf8_lossy(&data));
                        }

                        Err(e) => println!("Error: {}", e),
                    },

                    "5" => {
                        let content = input("New content: ");

                        match crypto::encrypt(&key, content.as_bytes()) {
                            Ok(encrypted) => {
                                records[index].encrypted_content = encrypted;

                                println!("Record updated and encrypted");
                            }

                            Err(e) => println!("Error: {}", e),
                        }
                    }

                    "6" => {
                        records.remove(index);
                        println!("Record deleted");
                    }

                    "9" => {
                        let hex: String = records[index]
                            .encrypted_content
                            .iter()
                            .map(|b| format!("{:02x}", b))
                            .collect::<Vec<_>>()
                            .join("");

                        println!("Encrypted data (HEX):");
                        println!("{}", hex);
                    }

                    _ => {}
                }
            }

            "7" => {
                if !check_access(current_user.as_ref(), Action::ManageUsers, None) {
                    println!("Access denied");
                    continue;
                }

                if let Some(user) = &current_user {
                    let username = input("Target username: ");
                    let role = input("New role (Admin/Operator/Viewer): ");

                    match auth::change_role(user, &username, &role) {
                        Ok(_) => println!("Role updated"),
                        Err(e) => println!("Error: {}", e),
                    }
                }
            }

            "8" => {
                current_user = None;
                println!("Logged out");
            }

            "0" => {
                println!("SecureVault closed");
                break;
            }

            _ => println!("Invalid option"),
        }
    }
}
