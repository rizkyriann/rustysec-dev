// Fictional fixture entry point (benchmark test data).
mod config;
mod db;

fn main() {
    let cfg = config::load();
    println!("endpoint={} key_env={}", cfg.endpoint, cfg.api_key_env);
    println!("{}", db::count_users());
}
