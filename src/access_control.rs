use crate::auth::User;

#[derive(Debug, Clone, Copy)]
pub enum Action {
    ManageUsers,
    Create,
    Read,
    Update,
    Delete,
}

pub fn check_access(user: Option<&User>, action: Action, owner_id: Option<u64>) -> bool {
    let Some(user) = user else {
        return false;
    };

    if !user.active {
        return false;
    }

    let is_owner = owner_id == Some(user.id);

    match user.role.as_str() {
        "Admin" => match action {
            Action::ManageUsers => true,
            Action::Read => is_owner,
            _ => false,
        },

        "Operator" => match action {
            Action::Create => owner_id.is_none(),
            Action::Read | Action::Update | Action::Delete => is_owner,
            Action::ManageUsers => false,
        },

        "Viewer" => match action {
            Action::Read => is_owner,
            _ => false,
        },

        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(role: &str) -> User {
        User {
            id: 1,
            username: "test".to_string(),
            password_hash: String::new(),
            role: role.to_string(),
            active: true,
        }
    }

    #[test]
    fn admin_can_manage_users() {
        assert!(check_access(
            Some(&user("Admin")),
            Action::ManageUsers,
            None
        ));
    }

    #[test]
    fn operator_can_create() {
        assert!(check_access(Some(&user("Operator")), Action::Create, None));
    }

    #[test]
    fn operator_can_update_own_record() {
        assert!(check_access(
            Some(&user("Operator")),
            Action::Update,
            Some(1)
        ));
    }

    #[test]
    fn operator_can_delete_own_record() {
        assert!(check_access(
            Some(&user("Operator")),
            Action::Delete,
            Some(1)
        ));
    }

    #[test]
    fn viewer_can_read_own_record() {
        assert!(check_access(Some(&user("Viewer")), Action::Read, Some(1)));
    }

    #[test]
    fn viewer_cannot_update() {
        assert!(!check_access(
            Some(&user("Viewer")),
            Action::Update,
            Some(1)
        ));
    }

    #[test]
    fn foreign_record_denied() {
        for role in ["Admin", "Operator", "Viewer"] {
            assert!(!check_access(Some(&user(role)), Action::Read, Some(2)));
        }
    }

    #[test]
    fn anonymous_access_denied() {
        assert!(!check_access(None, Action::Read, Some(1)));
    }

    #[test]
    fn inactive_user_denied() {
        let mut u = user("Operator");
        u.active = false;

        assert!(!check_access(Some(&u), Action::Read, Some(1)));
    }

    #[test]
    fn unknown_role_denied() {
        assert!(!check_access(Some(&user("Unknown")), Action::Read, Some(1)));
    }
}
