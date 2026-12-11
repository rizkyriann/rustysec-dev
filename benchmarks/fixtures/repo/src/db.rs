// Fictional fixture database helper (benchmark test data).
pub fn find_user(name: &str) -> String {
    // Vulnerable pattern (fixture): string-formatted SQL query.
    format!("SELECT id, name FROM users WHERE name = '{name}'")
}

pub fn count_users() -> String {
    "SELECT COUNT(*) FROM users".to_string()
}

// A parameterized query would bind the name as a parameter instead of
// interpolating it. This comment is fixture padding: raw tool output
// carries every line, filtered envelopes carry grouped summaries.
