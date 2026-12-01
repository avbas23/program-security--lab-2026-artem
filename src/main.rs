mod auth;

use std::io::{self, Write};
use std::thread;
use std::time::Duration;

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

    loop {
        println!("\n=== SecureVault ===");

        match &current_user {
            Some(user) => {
                println!("Current user: {}", user.username);
                println!("Role: {}", user.role);
            }
            None => println!("Status: Not authenticated"),
        }

        println!("1. Register");
        println!("2. Login");
        println!("3. Protected operation");
        println!("4. Logout");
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
                        println!("Login successful");
                        current_user = Some(user);
                        failed_attempts = 0;
                    }
                    Err(_) => {
                        failed_attempts += 1;
                        println!("Invalid credentials");

                        if failed_attempts >= 5 {
                            println!("Too many attempts. Wait 30 seconds.");
                            thread::sleep(Duration::from_secs(30));
                            failed_attempts = 0;
                        }
                    }
                }
            }

            "3" => match &current_user {
                Some(user) if user.active && matches!(user.role.as_str(), "Admin" | "Operator") => {
                    println!("Access granted");
                    println!("Protected operation completed");
                }
                _ => println!("Access denied"),
            },

            "4" => {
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
