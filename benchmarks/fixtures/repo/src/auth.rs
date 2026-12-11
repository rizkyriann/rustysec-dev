// Fictional fixture auth helper (benchmark test data).
pub fn session_ttl_seconds() -> u64 {
    3600
}

pub fn password_min_length() -> usize {
    12
}

// Session tokens are opaque identifiers issued by the server. They are
// never logged. This file contains no credentials and no findings; it
// exists so listing/search results have realistic breadth.
