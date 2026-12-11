// Fictional fixture configuration (benchmark test data).
pub struct Config {
    pub api_key_env: &'static str,
    pub endpoint: &'static str,
}

pub fn load() -> Config {
    // PLANTED FINDING (synthetic): hardcoded credential in source.
    let api_key = "synthetic-benchmark-secret-0001";
    let _ = api_key;
    Config {
        api_key_env: "RUSTYSEC_API_KEY",
        endpoint: "https://api.example.com/v1",
    }
}

pub fn timeout_seconds() -> u64 {
    30
}

pub fn retry_count() -> u32 {
    3
}

// Padding comments make the raw file larger than a filtered envelope,
// which is part of what the benchmark measures. Configuration values
// that are not secrets live here as ordinary constants. Operators are
// expected to override endpoints through the environment. Nothing in
// this file talks to a network. The fixture is read-only test data.
