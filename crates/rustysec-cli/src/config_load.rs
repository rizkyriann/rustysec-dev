//! Config loading/merging (plan §7): CLI flags > env > project > user > defaults.

use rustysec_core::Config;
use rustysec_core::redact::redact;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Default, Clone)]
pub struct Overrides {
    pub config_path: Option<PathBuf>,
    pub model: Option<String>,
    pub tier: Option<String>,
    pub mode: Option<String>,
    pub autonomy: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Paths {
    pub user_config: PathBuf,
    pub project_config: PathBuf,
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn expand_home(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        home_dir().join(rest)
    } else {
        PathBuf::from(path)
    }
}

pub fn resolve_paths(config: &Config) -> Paths {
    let config_home = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".config"));
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".local/share"));
    let data_dir = match &config.storage.data_dir {
        Some(d) => expand_home(d),
        None => data_home.join("rustysec"),
    };
    Paths {
        user_config: config_home.join("rustysec/config.toml"),
        project_config: PathBuf::from(".rustysec/config.toml"),
        db_path: data_dir.join("rustysec.db"),
        data_dir,
    }
}

#[derive(Debug)]
pub struct Loaded {
    pub config: Config,
    /// leaf path -> source (default|user|project|env|flag)
    pub sources: BTreeMap<String, String>,
    pub warnings: Vec<String>,
    pub unknown_keys: Vec<String>,
    /// Secret-like keys found in config files (values never retained).
    pub secret_violations: Vec<String>,
    pub files_used: Vec<PathBuf>,
    /// leaf path -> config file that supplied it (for resolving
    /// relative paths against the config file, not the cwd).
    pub leaf_files: BTreeMap<String, PathBuf>,
    pub paths: Paths,
}

fn leaf_paths(value: &toml::Value, prefix: &str, out: &mut Vec<String>) {
    match value {
        toml::Value::Table(table) => {
            if table.is_empty() && !prefix.is_empty() {
                out.push(prefix.to_string());
            }
            for (k, v) in table {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                leaf_paths(v, &path, out);
            }
        }
        _ => out.push(prefix.to_string()),
    }
}

fn known_leaf_paths() -> Vec<String> {
    let value = toml::Value::try_from(Config::default()).expect("default config serializes");
    let mut out = Vec::new();
    leaf_paths(&value, "", &mut out);
    // Optional keys absent from the serialized default.
    for extra in [
        "paths.user_skills_dir",
        "storage.data_dir",
        "security.default_scope_path",
        "scope.scope_file",
        "logging.file",
        "context.max_context_tokens",
        // Phase 5 external adapter paths (D5-3/D5-9/D5-10).
        "tools.gitleaks_path",
        "tools.semgrep_path",
        "tools.subfinder_path",
        "tools.httpx_path",
        "tools.nuclei_path",
        "tools.nmap_path",
        "tools.katana_path",
        "tools.chrome_path",
        "tools.ffuf_path",
        "tools.whatweb_path",
        "tools.trivy_path",
        "tools.ffuf_wordlist",
        "tools.trivy_cache_dir",
        "tools.dalfox_path",
        "tools.gitleaks_config",
        "tools.semgrep_rules_dir",
        "tools.nuclei_templates_dir",
        "tools.nuclei_custom_templates_dir",
        "tools.subfinder_provider_config",
        // Phase 8 reporting defaults (plan §9).
        "reporting.author",
        "reporting.template_path",
    ] {
        out.push(extra.to_string());
    }
    out
}

fn merge_into(
    base: &mut toml::Value,
    overlay: &toml::Value,
    prefix: &str,
    source: &str,
    sources: &mut BTreeMap<String, String>,
) {
    match (base, overlay) {
        (toml::Value::Table(base_table), toml::Value::Table(overlay_table)) => {
            for (k, v) in overlay_table {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                match base_table.get_mut(k) {
                    Some(existing) => merge_into(existing, v, &path, source, sources),
                    None => {
                        let mut leaves = Vec::new();
                        leaf_paths(v, &path, &mut leaves);
                        for leaf in leaves {
                            sources.insert(leaf, source.to_string());
                        }
                        base_table.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (base_slot, overlay_value) => {
            *base_slot = overlay_value.clone();
            sources.insert(prefix.to_string(), source.to_string());
        }
    }
}

fn set_leaf(
    base: &mut toml::Value,
    path: &str,
    value: toml::Value,
    source: &str,
    sources: &mut BTreeMap<String, String>,
) {
    let parts: Vec<&str> = path.split('.').collect();
    let mut cur = base;
    for part in &parts[..parts.len() - 1] {
        cur = cur
            .as_table_mut()
            .expect("config root is a table")
            .entry(part.to_string())
            .or_insert_with(|| toml::Value::Table(Default::default()));
    }
    if let Some(table) = cur.as_table_mut() {
        table.insert(parts[parts.len() - 1].to_string(), value);
    }
    sources.insert(path.to_string(), source.to_string());
}

fn scan_secret_keys(value: &toml::Value, prefix: &str, out: &mut Vec<String>) {
    if let toml::Value::Table(table) = value {
        for (k, v) in table {
            let path = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            let lower = k.to_ascii_lowercase();
            let secret_like = (lower.contains("api_key")
                || lower.contains("secret")
                || lower.contains("password")
                || lower == "token"
                || lower.ends_with("_token"))
                && lower != "api_key_env"
                && !lower.ends_with("_tokens");
            if secret_like {
                if let toml::Value::String(s) = v {
                    if !s.trim().is_empty() {
                        out.push(path.clone());
                    }
                }
            }
            scan_secret_keys(v, &path, out);
        }
    }
}

pub fn load(overrides: &Overrides) -> Result<Loaded, String> {
    load_with_env(overrides, &|name| std::env::var(name).ok())
}

pub fn load_with_env(
    overrides: &Overrides,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Loaded, String> {
    let default_config = Config::default();
    let paths = resolve_paths(&default_config);
    let mut merged = toml::Value::try_from(&default_config)
        .map_err(|e| format!("internal config error: {e}"))?;
    let mut sources = BTreeMap::new();
    let mut leaves = Vec::new();
    leaf_paths(&merged, "", &mut leaves);
    for leaf in leaves {
        sources.insert(leaf, "default".to_string());
    }
    let known = known_leaf_paths();
    let mut unknown_keys = Vec::new();
    let mut secret_violations = Vec::new();
    let mut files_used = Vec::new();
    let mut leaf_files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut warnings = Vec::new();

    let file_sources: Vec<(PathBuf, &str)> = match &overrides.config_path {
        Some(p) => vec![(p.clone(), "user")],
        None => vec![
            (paths.user_config.clone(), "user"),
            (paths.project_config.clone(), "project"),
        ],
    };
    for (path, source) in file_sources {
        if overrides.config_path.is_some() && !path.exists() {
            return Err(format!("config file not found: {}", path.display()));
        }
        if !path.exists() {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
        let value: toml::Value = text
            .parse::<toml::Table>()
            .map(toml::Value::Table)
            .map_err(|e| {
                format!(
                    "invalid TOML in {}: {}",
                    path.display(),
                    redact(&e.to_string())
                )
            })?;
        let mut file_leaves = Vec::new();
        leaf_paths(&value, "", &mut file_leaves);
        for leaf in &file_leaves {
            let known_leaf = known.contains(leaf) || leaf.starts_with("tools.permissions.");
            if !known_leaf && !unknown_keys.contains(leaf) {
                unknown_keys.push(leaf.clone());
            }
        }
        scan_secret_keys(&value, "", &mut secret_violations);
        for leaf in &file_leaves {
            leaf_files.insert(leaf.clone(), path.clone());
        }
        merge_into(&mut merged, &value, "", source, &mut sources);
        if source == "project" {
            warnings.push(format!(
                "using project config {} (cwd-only, opt-in)",
                path.display()
            ));
        }
        files_used.push(path);
    }

    // Environment overrides (non-secret only).
    if let Some(v) = env("RUSTYSEC_BASE_URL") {
        set_leaf(
            &mut merged,
            "provider.base_url",
            v.into(),
            "env",
            &mut sources,
        );
    }
    if let Some(v) = env("RUSTYSEC_MODEL") {
        set_leaf(
            &mut merged,
            "models.standard",
            v.into(),
            "env",
            &mut sources,
        );
        set_leaf(
            &mut merged,
            "models.default_tier",
            "standard".into(),
            "env",
            &mut sources,
        );
    }
    if let Some(v) = env("RUSTYSEC_MODE") {
        set_leaf(&mut merged, "agent.mode", v.into(), "env", &mut sources);
    }
    if let Some(v) = env("RUSTYSEC_AUTONOMY") {
        set_leaf(&mut merged, "agent.autonomy", v.into(), "env", &mut sources);
    }
    if let Some(v) = env("RUSTYSEC_LOG") {
        set_leaf(&mut merged, "logging.level", v.into(), "env", &mut sources);
    }
    if let Some(v) = env("RUSTYSEC_DATA_DIR") {
        set_leaf(
            &mut merged,
            "storage.data_dir",
            v.into(),
            "env",
            &mut sources,
        );
    }

    // CLI flag overrides.
    if let Some(model) = &overrides.model {
        // Recorded on the standard leaf for display; chat resolves the
        // effective model from the flag directly.
        set_leaf(
            &mut merged,
            "models.standard",
            model.clone().into(),
            "flag",
            &mut sources,
        );
    }
    if let Some(tier) = &overrides.tier {
        set_leaf(
            &mut merged,
            "models.default_tier",
            tier.clone().into(),
            "flag",
            &mut sources,
        );
    }
    if let Some(mode) = &overrides.mode {
        set_leaf(
            &mut merged,
            "agent.mode",
            mode.clone().into(),
            "flag",
            &mut sources,
        );
    }
    if let Some(autonomy) = &overrides.autonomy {
        set_leaf(
            &mut merged,
            "agent.autonomy",
            autonomy.clone().into(),
            "flag",
            &mut sources,
        );
    }

    // Secret-like values must never reach the typed model or any output.
    for violation in &secret_violations {
        set_leaf(
            &mut merged,
            violation,
            "[REDACTED]".into(),
            "user",
            &mut sources,
        );
    }

    let config: Config = merged
        .try_into()
        .map_err(|e: toml::de::Error| format!("invalid config: {}", redact(&e.to_string())))?;
    let paths = resolve_paths(&config);
    Ok(Loaded {
        config,
        sources,
        warnings,
        unknown_keys,
        secret_violations,
        files_used,
        leaf_files,
        paths,
    })
}

/// Flatten effective config to (path, display value) leaves for `config show`.
pub fn flatten(config: &Config) -> Vec<(String, String)> {
    let value = toml::Value::try_from(config).expect("config serializes");
    let mut leaves = Vec::new();
    leaf_paths(&value, "", &mut leaves);
    leaves.sort();
    leaves
        .into_iter()
        .map(|path| {
            let mut cur = &value;
            for part in path.split('.') {
                cur = &cur[part];
            }
            let display = match cur {
                toml::Value::String(s) => format!("\"{s}\""),
                other => other.to_string(),
            };
            (path, display)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn precedence_flag_over_env_over_file_over_default() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.toml");
        std::fs::write(
            &cfg,
            "[provider]\nbase_url = \"https://file.example.com/v1\"\n[models]\nstandard = \"file-model\"\n",
        )
        .unwrap();
        let overrides = Overrides {
            config_path: Some(cfg),
            model: Some("flag-model".into()),
            ..Default::default()
        };
        let env = |name: &str| match name {
            "RUSTYSEC_BASE_URL" => Some("https://env.example.com/v1".to_string()),
            "RUSTYSEC_MODEL" => Some("env-model".to_string()),
            _ => None,
        };
        let loaded = load_with_env(&overrides, &env).unwrap();
        assert_eq!(
            loaded.config.provider.base_url,
            "https://env.example.com/v1"
        );
        assert_eq!(loaded.sources["provider.base_url"], "env");
        assert_eq!(loaded.config.models.standard, "flag-model");
        assert_eq!(loaded.sources["models.standard"], "flag");
        assert_eq!(loaded.sources["provider.kind"], "default");
    }

    #[test]
    fn unknown_and_secret_keys_detected_and_masked() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.toml");
        std::fs::write(
            &cfg,
            "[provider]\napi_key = \"supersecretvalue123\"\nbogus_key = 1\n",
        )
        .unwrap();
        let overrides = Overrides {
            config_path: Some(cfg),
            ..Default::default()
        };
        let loaded = load_with_env(&overrides, &no_env).unwrap();
        assert!(
            loaded
                .unknown_keys
                .iter()
                .any(|k| k == "provider.bogus_key")
        );
        assert!(
            loaded
                .secret_violations
                .iter()
                .any(|k| k == "provider.api_key")
        );
        let flat = flatten(&loaded.config);
        assert!(!flat.iter().any(|(_, v)| v.contains("supersecretvalue123")));
    }

    #[test]
    fn phase5_tool_keys_are_known() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.toml");
        std::fs::write(
            &cfg,
            "[tools]\ngitleaks_path = \"/usr/bin/gitleaks\"\nsemgrep_rules_dir = \"/rules\"\nnuclei_templates_dir = \"/templates\"\nsubfinder_provider_config = \"/pc.yaml\"\n",
        )
        .unwrap();
        let overrides = Overrides {
            config_path: Some(cfg),
            ..Default::default()
        };
        let loaded = load_with_env(&overrides, &no_env).unwrap();
        assert!(loaded.unknown_keys.is_empty(), "{:?}", loaded.unknown_keys);
        assert_eq!(
            loaded.config.tools.semgrep_rules_dir.as_deref(),
            Some("/rules")
        );
    }

    #[test]
    fn example_config_loads_and_validates() {
        let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/config.toml");
        let overrides = Overrides {
            config_path: Some(example),
            ..Default::default()
        };
        let loaded = load_with_env(&overrides, &no_env).unwrap();
        assert!(loaded.unknown_keys.is_empty(), "{:?}", loaded.unknown_keys);
        assert!(loaded.secret_violations.is_empty());
        let (errors, _) = loaded.config.validate();
        assert!(errors.is_empty(), "{errors:?}");
    }
}
