mod access_control;
mod auth;

use access_control::{Action, check_access};
use std::io::{self, Write};
use std::thread;
use std::time::Duration;

struct Record {
    id: u64,
    owner_id: u64,
    content: String,
}

fn input(prompt: &str) -> String {
    print!("{}", prompt);
    io::stdout().flush().expect("Output error");

    let mut value = String::new();
    io::stdin().read_line(&mut value).expect("Input error");
    value.trim().to_string()
}

fn main() {
    let mut current_user: Option<auth::User> = None;
    let mut failed_attempts = 0;
    let mut records: Vec<Record> = Vec::new();
    let mut next_id = 1;

    loop {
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
        println!("3. Create record");
        println!("4. Read record");
        println!("5. Update record");
        println!("6. Delete record");
        println!("7. Change user role");
        println!("8. Logout");
        println!("0. Exit");

        match input("Select: ").as_str() {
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

                    records.push(Record {
                        id: next_id,
                        owner_id: user.id,
                        content,
                    });

                    println!("Record created. ID: {}", next_id);
                    next_id += 1;
                }
            }

            "4" | "5" | "6" => {
                // Handled below through a separate menu choice.
                println!("Select operation:");
                println!("1. Read");
                println!("2. Update");
                println!("3. Delete");

                let action = match input("Operation: ").as_str() {
                    "1" => Action::Read,
                    "2" => Action::Update,
                    "3" => Action::Delete,
                    _ => {
                        println!("Invalid operation");
                        continue;
                    }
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

                match action {
                    Action::Read => {
                        println!("Access granted");
                        println!("Content: {}", records[index].content);
                    }
                    Action::Update => {
                        records[index].content = input("New content: ");
                        println!("Record updated");
                    }
                    Action::Delete => {
                        records.remove(index);
                        println!("Record deleted");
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
