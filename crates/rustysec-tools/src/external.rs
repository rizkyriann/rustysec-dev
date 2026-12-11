//! Phase 5 external tool adapters (FR-TOOL-4, plan §5–§7): gitleaks,
//! semgrep, subfinder, httpx, nuclei. User-installed binaries only
//! (SEC-12): detect + version-probe, degrade gracefully, never
//! auto-install/download (incl. nuclei templates / semgrep registry
//! packs without explicit operator opt-in).
//!
//! This module and `shell.rs` are the only process-spawning modules
//! (AC-3 grep gate). Execution is argv-array only; model input is
//! typed args, never flags, binary paths, or template/rule paths.
//! Raw scanner output is secret-bearing until parsed: gitleaks secret
//! fields are dropped before persistence, semgrep snippets stripped,
//! nuclei omit-raw flags injected (D5-11).

use crate::envelope::{Counts, ErrorCode};
use crate::observations as obs;
use crate::{
    PreparedCall, RateLimitClass, ScopeCheck, Tool, ToolContext, ToolError, ToolOutcome, ToolSpec,
};
use rustysec_core::{Mode, RiskClass};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const MAX_TARGETS: usize = 256;
pub const NUCLEI_EXCLUDED_TAGS: &str = "dos,fuzz,intrusive,exploit,brute-force";
pub const NUCLEI_ALLOWED_TAGS: &str = "cve,misconfig,exposure,tech,ssl,dns";
/// Hunting profile tags: the default profile's tag set matches
/// ~8.2k of 14.5k local templates (live DVWA: default did not
/// finish in 15 min at lab rate). Hunt runs exposure/misconfig at
/// severity >= low plus validated technology slugs (which pull
/// that stack's CVE templates): ~1.9k templates, ~78% fewer.
pub const NUCLEI_HUNT_TAGS: &str = "exposure,misconfig";

// ------------------------------------------------------------- settings

/// Operator configuration for adapters (from `[tools]` config).
/// Paths here are operator-supplied; the model can never set them.
#[derive(Debug, Clone)]
pub struct ExternalSettings {
    pub binary_paths: BTreeMap<String, PathBuf>,
    pub disabled: Vec<String>,
    pub gitleaks_config: Option<PathBuf>,
    pub semgrep_rules_dir: Option<PathBuf>,
    pub semgrep_registry_opt_in: bool,
    pub nuclei_templates_dir: Option<PathBuf>,
    pub nuclei_custom_templates_dir: Option<PathBuf>,
    pub subfinder_provider_config: Option<PathBuf>,
    pub rate_per_second: u64,
    /// Phase 10 Wave A operator-selected auth profile (`--auth`,
    /// DX-12). Adapters that inject headers use it; the gate
    /// validates binding per call. Never model-settable.
    pub auth: Option<std::sync::Arc<crate::auth::AuthMaterial>>,
    /// System Chrome for katana headless opt-in (DX-6).
    pub chrome_path: Option<PathBuf>,
    /// Operator-supplied local ffuf wordlist (DX-7); never
    /// model-settable, never downloaded.
    pub ffuf_wordlist: Option<PathBuf>,
    /// ffuf wordlist entry cap (<= 100_000, DX-7).
    pub ffuf_max_wordlist_entries: u64,
    /// Operator-provisioned trivy cache dir (offline DB, DX-10);
    /// `None` = ~/.cache/trivy, still passed explicitly.
    pub trivy_cache_dir: Option<PathBuf>,
    /// Test seam only (fake-binary fixtures): pretend the process
    /// is privileged so nmap syn/udp/os argv can be snapshot-tested
    /// unprivileged. Operator config never sets this.
    pub assume_privileged: bool,
    /// Phase 11 Wave D: optional offline jsluice binary for
    /// `js_analyze` (operator-installed; absence is typed
    /// unavailable and the Rust extractor still runs).
    pub jsluice_path: Option<PathBuf>,
    /// Phase 11 Wave D: operator-supplied local parameter-name
    /// wordlist for `param_discover`; never downloaded. `None` =
    /// built-in candidate table.
    pub param_wordlist: Option<PathBuf>,
    /// Test seam only: crt.sh base URL override so `cert_mining`
    /// can run against a local fixture server. Operator config
    /// never sets this; production is always https://crt.sh.
    pub crtsh_base_url: Option<String>,
    /// Phase 11 Wave E second operator auth profile (`--auth-b`,
    /// DH-16): IDOR two-account comparison only. Never model-set.
    pub auth_b: Option<std::sync::Arc<crate::auth::AuthMaterial>>,
    /// Phase 11 Wave E operator-owned SSRF callback base URL
    /// (`tools.ssrf_callback_url`, DH-14). `None` = native
    /// loopback listener. Public OAST is denied at config
    /// validation and re-checked at prepare time.
    pub ssrf_callback_url: Option<String>,
}
impl Default for ExternalSettings {
    fn default() -> Self {
        Self {
            binary_paths: BTreeMap::new(),
            disabled: Vec::new(),
            gitleaks_config: None,
            semgrep_rules_dir: None,
            semgrep_registry_opt_in: false,
            nuclei_templates_dir: None,
            nuclei_custom_templates_dir: None,
            subfinder_provider_config: None,
            rate_per_second: 10,
            auth: None,
            chrome_path: None,
            ffuf_wordlist: None,
            ffuf_max_wordlist_entries: 100_000,
            trivy_cache_dir: None,
            assume_privileged: false,
            jsluice_path: None,
            param_wordlist: None,
            crtsh_base_url: None,
            auth_b: None,
            ssrf_callback_url: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Availability {
    BuiltIn,
    Available { version: String, path: PathBuf },
    Missing,
    TooOld { found: String, minimum: String },
    Disabled,
    ProbeFailed(String),
}
impl Availability {
    pub fn is_available(&self) -> bool {
        matches!(self, Availability::BuiltIn | Availability::Available { .. })
    }
    pub fn label(&self) -> String {
        match self {
            Availability::BuiltIn => "built-in".into(),
            Availability::Available { version, path } => {
                format!("available {version} ({})", path.display())
            }
            Availability::Missing => "missing".into(),
            Availability::TooOld { found, minimum } => {
                format!("too old: found {found}, need >= {minimum}")
            }
            Availability::Disabled => "disabled by config".into(),
            Availability::ProbeFailed(e) => format!("probe failed: {e}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExternalDescriptor {
    pub tool: &'static str,
    pub binary: &'static str,
    pub risk_class: RiskClass,
    pub cache_class: &'static str,
    pub availability: Availability,
    pub install_hint: &'static str,
}

struct AdapterDef {
    pub(crate) tool: &'static str,
    binary: &'static str,
    version_args: &'static [&'static str],
    min_version: (u64, u64, u64),
    risk_class: RiskClass,
    cache_class: &'static str,
    install_hint: &'static str,
}

const DEFS: &[AdapterDef] = &[
    AdapterDef {
        tool: "gitleaks_scan",
        binary: "gitleaks",
        version_args: &["version"],
        min_version: (8, 0, 0),
        risk_class: RiskClass::ReadOnly,
        cache_class: "local-content",
        install_hint: "install gitleaks (https://github.com/gitleaks/gitleaks) and ensure it is on PATH or set tools.gitleaks_path",
    },
    AdapterDef {
        tool: "semgrep_scan",
        binary: "semgrep",
        version_args: &["--version"],
        min_version: (1, 0, 0),
        risk_class: RiskClass::ReadOnly,
        cache_class: "local-content",
        install_hint: "install semgrep (https://semgrep.dev/docs/getting-started) and set tools.semgrep_rules_dir to local rules",
    },
    AdapterDef {
        tool: "subfinder_enum",
        binary: "subfinder",
        version_args: &["-version"],
        min_version: (2, 0, 0),
        risk_class: RiskClass::NetworkPassive,
        cache_class: "passive-network",
        install_hint: "install subfinder (https://github.com/projectdiscovery/subfinder) and ensure it is on PATH or set tools.subfinder_path",
    },
    AdapterDef {
        tool: "httpx_probe",
        binary: "httpx",
        version_args: &["-version"],
        min_version: (1, 0, 0),
        risk_class: RiskClass::NetworkActive,
        cache_class: "active-network",
        install_hint: "install httpx (https://github.com/projectdiscovery/httpx) and ensure it is on PATH or set tools.httpx_path",
    },
    AdapterDef {
        tool: "nuclei_scan",
        binary: "nuclei",
        version_args: &["-version"],
        min_version: (3, 0, 0),
        risk_class: RiskClass::NetworkActive,
        cache_class: "active-network",
        install_hint: "install nuclei + templates yourself (https://github.com/projectdiscovery/nuclei); RustySec never downloads templates",
    },
    AdapterDef {
        tool: "nmap_scan",
        binary: "nmap",
        version_args: &["-V"],
        min_version: (7, 0, 0),
        risk_class: RiskClass::NetworkActive,
        cache_class: "active-network",
        install_hint: "install nmap yourself and ensure it is on PATH or set tools.nmap_path; RustySec never bundles nmap (NPSL)",
    },
    AdapterDef {
        tool: "ffuf_discover",
        binary: "ffuf",
        version_args: &["-V"],
        min_version: (2, 0, 0),
        risk_class: RiskClass::NetworkActive,
        cache_class: "active-network",
        install_hint: "install ffuf yourself and ensure it is on PATH or set tools.ffuf_path; set tools.ffuf_wordlist to an operator-supplied local wordlist (never downloaded)",
    },
    AdapterDef {
        tool: "whatweb_fingerprint",
        binary: "whatweb",
        version_args: &["--version"],
        min_version: (0, 5, 0),
        risk_class: RiskClass::NetworkActive,
        cache_class: "active-network",
        install_hint: "install WhatWeb yourself (Ruby runtime required) and ensure it is on PATH or set tools.whatweb_path; RustySec never bundles WhatWeb (GPL-2.0)",
    },
    AdapterDef {
        tool: "trivy_scan",
        binary: "trivy",
        version_args: &["--version"],
        min_version: (0, 50, 0),
        risk_class: RiskClass::ReadOnly,
        cache_class: "local-content",
        install_hint: "install trivy yourself and provision its vulnerability DB offline (separate operator step); set tools.trivy_path / tools.trivy_cache_dir as needed — RustySec never downloads the DB during a scan",
    },
    AdapterDef {
        tool: "dalfox_xss",
        binary: "dalfox",
        version_args: &["-V"],
        // v3 required (DX-11): v2 flags differ; doctor refuses v2.
        min_version: (3, 0, 0),
        risk_class: RiskClass::Intrusive,
        cache_class: "none (active payloads)",
        install_hint: "install dalfox v3 yourself (v2 is refused: flags differ) and ensure it is on PATH or set tools.dalfox_path",
    },
    AdapterDef {
        tool: "katana_crawl",
        binary: "katana",
        version_args: &["-version"],
        min_version: (1, 0, 0),
        risk_class: RiskClass::NetworkActive,
        cache_class: "active-network",
        install_hint: "install katana yourself and ensure it is on PATH or set tools.katana_path",
    },
    // Phase 11 Wave D deep recon (plan §7, DH-11..DH-13).
    AdapterDef {
        tool: "archive_urls",
        binary: "gau",
        version_args: &["--version"],
        min_version: (2, 0, 0),
        risk_class: RiskClass::NetworkPassive,
        cache_class: "passive-network",
        install_hint: "install gau yourself (https://github.com/lc/gau) and ensure it is on PATH or set tools.gau_path",
    },
    AdapterDef {
        tool: "cert_mining",
        binary: "crt.sh (native)",
        version_args: &[],
        min_version: (0, 0, 0),
        risk_class: RiskClass::NetworkPassive,
        cache_class: "passive-network",
        install_hint: "built-in typed crt.sh query; no binary required",
    },
    AdapterDef {
        tool: "dns_resolve",
        binary: "dnsx",
        version_args: &["-version"],
        min_version: (1, 0, 0),
        risk_class: RiskClass::NetworkPassive,
        cache_class: "passive-network",
        install_hint: "install dnsx yourself (https://github.com/projectdiscovery/dnsx) and ensure it is on PATH or set tools.dnsx_path",
    },
    AdapterDef {
        tool: "js_analyze",
        binary: "jsluice (optional)",
        version_args: &[],
        min_version: (0, 0, 0),
        risk_class: RiskClass::NetworkActive,
        cache_class: "active-network",
        install_hint: "built-in JS fetch + Rust extractor; optionally install jsluice (https://github.com/BishopFox/jsluice) and set tools.jsluice_path for offline AST analysis",
    },
    AdapterDef {
        tool: "param_discover",
        binary: "typed probe (native)",
        version_args: &[],
        min_version: (0, 0, 0),
        risk_class: RiskClass::NetworkActive,
        cache_class: "active-network",
        install_hint: "built-in typed parameter probe; no binary required (optional tools.param_wordlist)",
    },
    // Phase 11 Wave E active validation (plan §8, DH-14..DH-17).
    // All intrusive approve-each, detection-only, no cache.
    AdapterDef {
        tool: "ssrf_probe",
        binary: "typed probe (native)",
        version_args: &[],
        min_version: (0, 0, 0),
        risk_class: RiskClass::Intrusive,
        cache_class: "none (active payloads)",
        install_hint: "built-in SSRF callback probe; loopback listener by default, or set tools.ssrf_callback_url to an operator-owned listener (public OAST denied)",
    },
    AdapterDef {
        tool: "ssti_probe",
        binary: "typed probe (native)",
        version_args: &[],
        min_version: (0, 0, 0),
        risk_class: RiskClass::Intrusive,
        cache_class: "none (active payloads)",
        install_hint: "built-in SSTI arithmetic-canary differential probe; no binary required",
    },
    AdapterDef {
        tool: "sqlmap_detect",
        binary: "sqlmap",
        version_args: &["--version"],
        min_version: (1, 8, 0),
        risk_class: RiskClass::Intrusive,
        cache_class: "none (active payloads)",
        install_hint: "install sqlmap yourself (https://sqlmap.org; GPL-2.0 subprocess only, never bundled) and ensure it is on PATH or set tools.sqlmap_path",
    },
    AdapterDef {
        tool: "idor_probe",
        binary: "typed probe (native)",
        version_args: &[],
        min_version: (0, 0, 0),
        risk_class: RiskClass::Intrusive,
        cache_class: "none (active payloads)",
        install_hint: "built-in IDOR two-account read-only probe; requires --auth <profile-a> and --auth-b <profile-b>",
    },
    AdapterDef {
        tool: "race_probe",
        binary: "typed probe (native)",
        version_args: &[],
        min_version: (0, 0, 0),
        risk_class: RiskClass::Intrusive,
        cache_class: "none (active payloads)",
        install_hint: "built-in bounded race differential probe; no binary required",
    },
    AdapterDef {
        tool: "cache_probe",
        binary: "typed probe (native)",
        version_args: &[],
        min_version: (0, 0, 0),
        risk_class: RiskClass::Intrusive,
        cache_class: "none (active payloads)",
        install_hint: "built-in cache-key/header differential probe (unique cache-busters, never poisons shared caches)",
    },
    AdapterDef {
        tool: "smuggling_probe",
        binary: "typed probe (native)",
        version_args: &[],
        min_version: (0, 0, 0),
        risk_class: RiskClass::Intrusive,
        cache_class: "none (active payloads)",
        install_hint: "built-in request-smuggling safe differential probe (no desync payloads, DH-17)",
    },
];

/// Wave D adapters implemented in Rust (typed probes / native
/// sources); no external binary is required, so detection is
/// `BuiltIn` unless the operator disabled the tool.
pub const BUILTIN_ADAPTERS: &[&str] = &[
    "cert_mining",
    "js_analyze",
    "param_discover",
    "ssrf_probe",
    "ssti_probe",
    "idor_probe",
    "race_probe",
    "cache_probe",
    "smuggling_probe",
];

pub fn adapter_defs() -> Vec<(&'static str, &'static str)> {
    DEFS.iter().map(|d| (d.tool, d.binary)).collect()
}

fn def_for(tool: &str) -> &'static AdapterDef {
    DEFS.iter().find(|d| d.tool == tool).expect("known adapter")
}

/// Extract the first semver-ish `x.y.z` from version output.
pub fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let token = &text[start..i];
            let parts: Vec<&str> = token.split('.').collect();
            if parts.len() >= 2
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.parse::<u64>().is_ok())
            {
                let get = |idx: usize| parts.get(idx).and_then(|p| p.parse().ok()).unwrap_or(0);
                return Some((get(0), get(1), get(2)));
            }
        } else {
            i += 1;
        }
    }
    None
}

fn find_on_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

/// Detect one adapter binary: config override → PATH, then a 15s
/// argv version probe (semgrep --version alone takes ~5s cold on
/// low-resource hardware; live-verified 2026-12-10). No shell, no
/// install attempts.
pub fn detect(settings: &ExternalSettings, tool: &str) -> Availability {
    let def = def_for(tool);
    if settings.disabled.iter().any(|d| d == tool) {
        return Availability::Disabled;
    }
    if BUILTIN_ADAPTERS.contains(&tool) {
        return Availability::BuiltIn;
    }
    let path = match settings.binary_paths.get(tool) {
        Some(p) => {
            if is_executable(p) {
                p.clone()
            } else {
                return Availability::ProbeFailed(format!(
                    "configured path {} is not executable",
                    p.display()
                ));
            }
        }
        None => match find_on_path(def.binary) {
            Some(p) => p,
            None => return Availability::Missing,
        },
    };
    let output = run_argv(
        &path,
        def.version_args,
        None,
        Duration::from_secs(15),
        64 * 1024,
        None,
        &[],
    );
    match output {
        Ok(out) => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            // ffuf source builds print a git hash beside the
            // release tag; anchor on the "ffuf version:" label so a
            // hash digit-run is never read as the version (plan §6.1).
            let version_text = if def.tool == "ffuf_discover" {
                text.split("ffuf version:")
                    .nth(1)
                    .map(|rest| rest.trim_start().to_string())
                    .unwrap_or_else(|| text.clone())
            } else {
                text.clone()
            };
            match parse_version(&version_text) {
                Some(v) if v >= def.min_version => Availability::Available {
                    version: format!("{}.{}.{}", v.0, v.1, v.2),
                    path,
                },
                Some(v) => Availability::TooOld {
                    found: format!("{}.{}.{}", v.0, v.1, v.2),
                    minimum: format!(
                        "{}.{}.{}",
                        def.min_version.0, def.min_version.1, def.min_version.2
                    ),
                },
                None => Availability::ProbeFailed("unrecognized version output".into()),
            }
        }
        Err(e) => Availability::ProbeFailed(e),
    }
}

/// Cheap adapter presence (Wave D coverage): PATH/config executable
/// check only, no version-probe execution. `false` means the binary
/// was not found or is disabled; version fitness is `tools doctor`.
pub fn adapter_presence(settings: &ExternalSettings) -> Vec<(&'static str, bool)> {
    DEFS.iter()
        .map(|d| {
            let present = !settings.disabled.iter().any(|x| x == d.tool)
                && (BUILTIN_ADAPTERS.contains(&d.tool)
                    || match settings.binary_paths.get(d.tool) {
                        Some(path) => is_executable(path),
                        None => find_on_path(d.binary).is_some(),
                    });
            (d.tool, present)
        })
        .collect()
}

pub fn descriptors(settings: &ExternalSettings) -> Vec<ExternalDescriptor> {
    DEFS.iter()
        .map(|d| ExternalDescriptor {
            tool: d.tool,
            binary: d.binary,
            risk_class: d.risk_class,
            cache_class: d.cache_class,
            availability: detect(settings, d.tool),
            install_hint: d.install_hint,
        })
        .collect()
}

// ---------------------------------------------------------------- runner

pub struct RunOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub exit_status: Option<i64>,
}

/// Argv-only external runner: env allowlist, confined cwd, timeout,
/// capture caps, cancellation. The only spawning path for adapters.
#[allow(clippy::too_many_arguments)]
pub fn run_argv(
    program: &Path,
    args: &[&str],
    cwd: Option<&Path>,
    timeout: Duration,
    capture_cap: usize,
    cancel: Option<&std::sync::atomic::AtomicBool>,
    extra_env_names: &[&str],
) -> Result<RunOutput, String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )
        .env(
            "HOME",
            std::env::var("HOME").unwrap_or_else(|_| "/nonexistent".into()),
        )
        .env("LANG", "C.UTF-8")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(tmp) = std::env::var_os("TMPDIR") {
        command.env("TMPDIR", tmp);
    }
    for name in extra_env_names {
        if let Ok(value) = std::env::var(name) {
            command.env(name, value);
        }
    }
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", program.display()))?;
    let cap = capture_cap;
    let stdout_thread = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut truncated = false;
            loop {
                match out.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf.len() < cap {
                            let take = (cap - buf.len()).min(n);
                            buf.extend_from_slice(&chunk[..take]);
                            if take < n {
                                truncated = true;
                            }
                        } else {
                            truncated = true;
                        }
                    }
                    Err(_) => break,
                }
            }
            (buf, truncated)
        })
    });
    let stderr_thread = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.by_ref().take(64 * 1024).read_to_end(&mut buf);
            buf
        })
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let cancelled = cancel
                    .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
                    .unwrap_or(false);
                if cancelled || Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(if cancelled {
                        "cancelled by user".into()
                    } else {
                        format!("timed out after {}s and was killed", timeout.as_secs())
                    });
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(format!("cannot wait for {}: {e}", program.display())),
        }
    };
    let (stdout, truncated) = stdout_thread
        .and_then(|t| t.join().ok())
        .unwrap_or_default();
    let stderr = stderr_thread
        .and_then(|t| t.join().ok())
        .unwrap_or_default();
    Ok(RunOutput {
        stdout,
        stderr,
        stdout_truncated: truncated,
        exit_status: status.code().map(|c| c as i64),
    })
}

/// Per-task temp dir for target lists / report files; removed on drop.
pub(crate) struct TempDir(pub(crate) PathBuf);
impl TempDir {
    pub(crate) fn new(tag: &str) -> Result<Self, String> {
        let dir = std::env::temp_dir().join(format!(
            "rustysec-{tag}-{}-{}",
            std::process::id(),
            rustysec_core::new_id("tmp")
        ));
        std::fs::create_dir_all(&dir).map_err(|e| format!("cannot create temp dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(Self(dir))
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ------------------------------------------------------------ shared bits

#[derive(Clone)]
pub(crate) struct Adapter {
    tool: &'static str,
    pub(crate) settings: ExternalSettings,
    pub(crate) availability: Availability,
}

impl Adapter {
    pub(crate) fn new(tool: &'static str, settings: &ExternalSettings) -> Self {
        Self {
            tool,
            settings: settings.clone(),
            availability: detect(settings, tool),
        }
    }
    pub(crate) fn binary_path(&self) -> Option<PathBuf> {
        match &self.availability {
            Availability::Available { path, .. } => Some(path.clone()),
            _ => None,
        }
    }
    pub(crate) fn version(&self) -> String {
        match &self.availability {
            Availability::Available { version, .. } => version.clone(),
            _ => "unavailable".into(),
        }
    }
    pub(crate) fn missing_outcome(&self) -> ToolOutcome {
        let def = def_for(self.tool);
        ToolOutcome::error(
            ErrorCode::ToolMissing,
            format!(
                "{} is {} — {}",
                def.binary,
                self.availability.label(),
                def.install_hint
            ),
        )
    }
    pub(crate) fn rate(&self, ctx: &ToolContext) -> u64 {
        match &ctx.scope {
            Some(scope) => scope.effective_rate_per_second(self.settings.rate_per_second),
            None => self.settings.rate_per_second.clamp(1, 100),
        }
    }
    /// DX-16: the 10 req/s class ceiling applies to every Phase 10
    /// network adapter; config/scope may only lower it.
    pub(crate) fn rate_capped_10(&self, ctx: &ToolContext) -> u64 {
        self.rate(ctx).clamp(1, 10)
    }
    /// Gate-side auth binding for this call (DX-12), when the
    /// operator selected a profile.
    pub(crate) fn auth_binding(&self, targets: &[String]) -> Option<crate::AuthBinding> {
        self.settings
            .auth
            .as_ref()
            .map(|material| crate::AuthBinding {
                materials: vec![material.clone()],
                targets: targets.to_vec(),
            })
    }
    /// Wave E IDOR (DH-16): both operator profiles bound for
    /// gate-side validation before approval.
    pub(crate) fn auth_binding_two(&self, targets: &[String]) -> Option<crate::AuthBinding> {
        match (&self.settings.auth, &self.settings.auth_b) {
            (Some(a), Some(b)) => Some(crate::AuthBinding {
                materials: vec![a.clone(), b.clone()],
                targets: targets.to_vec(),
            }),
            _ => self.auth_binding(targets),
        }
    }
    pub(crate) fn auth_cache_extra(&self) -> Vec<String> {
        match &self.settings.auth {
            Some(material) => vec![material.cache_key_component()],
            None => Vec::new(),
        }
    }
    /// Scrub both profiles' material from text (Wave E IDOR).
    pub(crate) fn scrub_auth(&self, text: &str) -> String {
        let mut out = text.to_string();
        if let Some(material) = &self.settings.auth {
            out = material.scrub(&out);
        }
        if let Some(material) = &self.settings.auth_b {
            out = material.scrub(&out);
        }
        out
    }
}

/// Add the operator auth label to normalized/redacted args so the
/// approval prompt and audit show which profile will be used —
/// label only, never header names/values (DX-12).
pub(crate) fn with_auth_label(adapter: &Adapter, mut normalized: Value) -> Value {
    if let Some(material) = &adapter.settings.auth
        && let Some(obj) = normalized.as_object_mut()
    {
        obj.insert(
            "auth_profile".into(),
            Value::String(material.label().to_string()),
        );
        if let Some(material_b) = &adapter.settings.auth_b {
            obj.insert(
                "auth_profile_b".into(),
                Value::String(material_b.label().to_string()),
            );
        }
    }
    normalized
}

/// Inject `data.auth` disclosure + session-lost flag into an
/// outcome (label/kind/expiry/hash-prefix only).
pub(crate) fn add_auth_disclosure(
    outcome: &mut ToolOutcome,
    adapter: &Adapter,
    session_lost: Option<bool>,
) {
    if let Some(material) = &adapter.settings.auth
        && let Some(obj) = outcome.data.as_object_mut()
    {
        let mut block = material.disclosure(crate::cache::now_epoch_seconds());
        if let Some(lost) = session_lost
            && let Some(b) = block.as_object_mut()
        {
            b.insert("session_lost".into(), Value::Bool(lost));
            b.insert(
                "session_lost_detection".into(),
                Value::String("heuristic (status/redirect/title)".into()),
            );
        }
        obj.insert("auth".into(), block);
        if session_lost == Some(true) {
            outcome.warnings.push(format!(
                "auth: session-lost (heuristic) for profile '{}' — results may be unauthenticated; re-add the profile",
                material.label()
            ));
            // Surface in the summary too: CLI progress lines show the
            // summary, and a silent unauthenticated downgrade must
            // never read as a clean authenticated result.
            outcome.summary = format!(
                "{} [auth session-lost: results may be unauthenticated]",
                outcome.summary
            );
        }
    }
}

pub(crate) fn finding(
    title: &str,
    severity: &str,
    asset: &str,
    confidence: &str,
    scope_attestation: &str,
) -> Value {
    json!({
        "schema_version": "finding/v1",
        "id": rustysec_core::new_id("find"),
        "title": crate::compact_summary(title),
        "severity": severity,
        "asset": crate::compact_summary(asset),
        "confidence": confidence,
        "status": "unverified",
        "evidence_ids": [],
        "reproduction": ["tool-reported; validate manually before reporting"],
        "impact": "unassessed (tool-reported, unverified)",
        "remediation": "unassessed (tool-reported, unverified)",
        "scope_attestation": scope_attestation,
    })
}

/// Trim list fields until the serialized data fits the envelope cap
/// (plan §11, ~4 chars/token). Counts in the envelope disclose the
/// truncation; the summary is never dropped.
pub(crate) fn cap_data(mut data: Value, cap_tokens: usize, list_fields: &[&str]) -> Value {
    let cap_chars = cap_tokens * 4;
    loop {
        if data.to_string().len() <= cap_chars {
            return data;
        }
        let mut trimmed = false;
        if let Some(obj) = data.as_object_mut() {
            for field in list_fields {
                if let Some(Value::Array(items)) = obj.get_mut(*field)
                    && items.len() > 1
                {
                    items.pop();
                    trimmed = true;
                }
            }
        }
        if !trimmed {
            return data;
        }
    }
}

pub(crate) fn clean_field(value: Option<&Value>, cap: usize) -> String {
    let raw = match value {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    };
    let no_control: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let redacted = rustysec_core::redact::redact(&no_control);
    rustysec_core::redact::truncate(redacted.trim(), cap)
        .trim_end_matches("…[truncated]")
        .to_string()
}

pub(crate) fn parse_jsonl(bytes: &[u8], max_records: usize) -> (Vec<Value>, usize, bool) {
    let text = String::from_utf8_lossy(bytes);
    let mut records = Vec::new();
    let mut malformed = 0usize;
    let mut capped = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if records.len() >= max_records {
            capped = true;
            break;
        }
        // Per-line cap: a hostile record cannot bloat parsing.
        if line.len() > 256 * 1024 {
            malformed += 1;
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(v) if v.is_object() => records.push(v),
            _ => malformed += 1,
        }
    }
    (records, malformed, capped)
}

pub(crate) fn severity_counts<'a>(items: impl Iterator<Item = &'a str>) -> Value {
    let mut map = BTreeMap::new();
    for item in items {
        *map.entry(item.to_string()).or_insert(0u64) += 1;
    }
    json!(map)
}

pub(crate) fn validate_target(raw: &str) -> Result<String, ToolError> {
    if raw.len() > 2048 {
        return Err(ToolError::validation(format!(
            "invalid target '{raw}': targets are hostnames, IPs, host:port, or http(s) URLs without flags or whitespace"
        )));
    }
    crate::scope::normalize_target(raw).ok_or_else(|| {
        ToolError::validation(format!(
            "invalid target '{raw}': targets are hostnames, IPs, host:port, or http(s) URLs without flags, userinfo, or whitespace"
        ))
    })
}

pub(crate) fn validate_targets(raw: &[String]) -> Result<Vec<String>, ToolError> {
    if raw.is_empty() {
        return Err(ToolError::validation("targets must not be empty"));
    }
    if raw.len() > MAX_TARGETS {
        return Err(ToolError::validation(format!(
            "targets capped at {MAX_TARGETS} per call (got {})",
            raw.len()
        )));
    }
    // Canonical, sorted, deduplicated: equivalent spellings of the
    // same host:port/URL share one cache key and one probe.
    let mut targets: Vec<String> = raw
        .iter()
        .map(|t| validate_target(t))
        .collect::<Result<_, _>>()?;
    targets.sort();
    targets.dedup();
    Ok(targets)
}

// --------------------------------------------------------------- gitleaks

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GitleaksArgs {
    #[serde(default = "dot")]
    path: String,
    #[serde(default = "dir_profile")]
    profile: String,
    #[serde(default)]
    revalidate: bool,
}
fn dot() -> String {
    ".".into()
}
fn dir_profile() -> String {
    "dir".into()
}

pub struct GitleaksScan(Adapter);
impl Tool for GitleaksScan {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "gitleaks_scan",
            description: "Scan a local path for hardcoded secrets with gitleaks (redacted; secret values never returned).",
            parameters: json!({"type":"object","properties":{
                "path":{"type":"string","default":"."},
                "profile":{"type":"string","enum":["dir","git"],"default":"dir"},
                "revalidate":{"type":"boolean","default":false}},
                "additionalProperties":false}),
            risk_class: RiskClass::ReadOnly,
            allowed_modes: &[Mode::Lab, Mode::BugBounty, Mode::Audit],
            timeout_default: Duration::from_secs(300),
            timeout_max: Duration::from_secs(900),
            rate_limit_class: RateLimitClass::Local,
        }
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: GitleaksArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        if !matches!(a.profile.as_str(), "dir" | "git") {
            return Err(ToolError::validation("profile must be dir|git"));
        }
        if a.path.trim().is_empty() || a.path.contains('\0') {
            return Err(ToolError::validation("path must be non-empty"));
        }
        let adapter = self.0.clone();
        let normalized = json!({"path": a.path, "profile": a.profile, "revalidate": a.revalidate});
        Ok(PreparedCall {
            tool: "gitleaks_scan".into(),
            risk_class: RiskClass::ReadOnly,
            target: Some(a.path.clone()),
            canonical_args: normalized.to_string(),
            normalized_args: normalized,
            args_redacted: args.clone(),
            scope_check: ScopeCheck::Filesystem(vec![a.path.clone()]),
            cache_extra: vec![format!("gitleaks@{}", adapter.version())],
            revalidate: a.revalidate,
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |ctx, resolved| run_gitleaks(&adapter, &a, ctx, &resolved[0])),
        })
    }
}

pub(crate) fn descriptor(adapter: &Adapter) -> ExternalDescriptor {
    let def = def_for(adapter.tool);
    ExternalDescriptor {
        tool: def.tool,
        binary: def.binary,
        risk_class: def.risk_class,
        cache_class: def.cache_class,
        availability: adapter.availability.clone(),
        install_hint: def.install_hint,
    }
}

fn run_gitleaks(
    adapter: &Adapter,
    args: &GitleaksArgs,
    ctx: &ToolContext,
    resolved: &Path,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    if !resolved.exists() {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("path does not exist: {}", resolved.display()),
        );
    }
    let temp = match TempDir::new("gitleaks") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let report = temp.0.join("report.json");
    let report_s = report.to_string_lossy().to_string();
    let target_s = resolved.to_string_lossy().to_string();
    let mut argv: Vec<&str> = vec![
        &args.profile,
        "--redact",
        "--no-banner",
        "-f",
        "json",
        "-r",
        &report_s,
        "--exit-code",
        "1",
    ];
    let config_s;
    if let Some(config) = &adapter.settings.gitleaks_config {
        config_s = config.to_string_lossy().to_string();
        argv.push("--config");
        argv.push(&config_s);
    }
    argv.push(&target_s);
    let out = match run_argv(
        &binary,
        &argv,
        Some(resolved),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("gitleaks", e),
    };
    // Exit 1 = leaks found (plan §5.2); 0 = clean; else tool-failed.
    if !matches!(out.exit_status, Some(0) | Some(1)) {
        return tool_failed("gitleaks", &out);
    }
    let report_bytes = std::fs::read(&report).unwrap_or_default();
    let suppressions = suppression_disclosure(resolved, &[".gitleaks.toml", ".gitleaksignore"]);
    match parse_gitleaks(&report_bytes, suppressions) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome
        }
        Err(e) => parse_failed("gitleaks", e, report_bytes),
    }
}

/// Parse a gitleaks JSON report. Secret/Match fields are dropped
/// before anything is persisted (D5-11): the evidence raw is the
/// sanitized report, never the original.
pub fn parse_gitleaks(bytes: &[u8], suppressions: Vec<String>) -> Result<ToolOutcome, String> {
    let text = String::from_utf8_lossy(bytes);
    let records: Vec<Value> = if text.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(&text).map_err(|e| format!("invalid gitleaks JSON report: {e}"))?
    };
    let mut sanitized = Vec::new();
    let mut findings = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for record in &records {
        let rule = clean_field(record.get("RuleID"), 120);
        let file = clean_field(record.get("File"), 300);
        let line = record
            .get("StartLine")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let fingerprint = clean_field(record.get("Fingerprint"), 200);
        let key = format!("{rule}|{file}|{line}|{fingerprint}");
        if !seen.insert(key) {
            continue;
        }
        sanitized.push(json!({
            "RuleID": rule, "File": file, "StartLine": line,
            "Fingerprint": fingerprint,
            "Description": clean_field(record.get("Description"), 200),
        }));
        findings.push(finding(
            &format!("Hardcoded secret pattern: {rule}"),
            "high",
            &format!("{file}:{line}"),
            "medium",
            "local path inside audit roots; secret value redacted and dropped",
        ));
    }
    let total = findings.len() as u64;
    // Wave A graph observations: full deduped list, pre-cap.
    let mut observations = obs::Observations::default();
    for record in &sanitized {
        let file = record.get("File").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(asset) = obs::file_asset(file) {
            observations.asset(
                asset.clone(),
                None,
                json!({"rule": record.get("RuleID"), "line": record.get("StartLine")}),
            );
            observations.coverage.push(obs::CoverageSignal {
                asset,
                vuln_class: "secrets".into(),
                finding: true,
            });
        }
    }
    let by_rule = severity_counts(
        sanitized
            .iter()
            .filter_map(|r| r.get("RuleID").and_then(|v| v.as_str())),
    );
    let shown_findings: Vec<Value> = findings.into_iter().take(25).collect();
    let shown = shown_findings.len() as u64;
    let data = cap_data(
        json!({
            "findings": shown_findings,
            "by_rule": by_rule,
            "suppression_disclosure": suppressions,
            "note": "secret values are redacted by gitleaks and dropped by the parser; evidence holds the sanitized report only",
        }),
        800,
        &["findings"],
    );
    let mut outcome = ToolOutcome::ok(
        format!("gitleaks: {total} secret-pattern finding(s), values redacted"),
        data,
        Counts::new(total, shown),
        serde_json::to_vec(&sanitized).unwrap_or_default(),
    );
    outcome.contains_secret_patterns = total > 0;
    outcome.observations = observations;
    if !suppressions.is_empty() {
        outcome.warnings.push(
            "target-local gitleaks config/ignore present (untrusted): findings may be suppressed"
                .into(),
        );
    }
    Ok(outcome)
}

fn suppression_disclosure(root: &Path, names: &[&str]) -> Vec<String> {
    let base = if root.is_dir() {
        root.to_path_buf()
    } else {
        root.parent().map(|p| p.to_path_buf()).unwrap_or_default()
    };
    names
        .iter()
        .filter(|name| base.join(name).exists())
        .map(|name| format!("{name} present in target (untrusted, may suppress findings)"))
        .collect()
}

pub(crate) fn timeout_or_failed(tool: &str, error: String) -> ToolOutcome {
    if error.contains("timed out") || error.contains("cancelled") {
        ToolOutcome::error(ErrorCode::Timeout, format!("{tool} {error}"))
    } else {
        ToolOutcome::error(ErrorCode::ToolFailed, format!("{tool}: {error}"))
    }
}

pub(crate) fn tool_failed(tool: &str, out: &RunOutput) -> ToolOutcome {
    let stderr = clean_field(
        Some(&Value::String(
            String::from_utf8_lossy(&out.stderr).to_string(),
        )),
        300,
    );
    let mut outcome = ToolOutcome::error(
        ErrorCode::ToolFailed,
        format!(
            "{tool} failed (exit {}): {stderr}",
            out.exit_status
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".into())
        ),
    );
    outcome.exit_status = out.exit_status;
    outcome.raw = out.stdout.clone();
    outcome.raw_truncated = out.stdout_truncated;
    outcome
}

pub(crate) fn parse_failed(tool: &str, error: String, raw: Vec<u8>) -> ToolOutcome {
    let mut outcome = ToolOutcome::error(
        ErrorCode::ParseFailed,
        format!("{tool} output could not be parsed: {error}; raw evidence preserved"),
    );
    outcome.raw = raw;
    outcome
}

// ---------------------------------------------------------------- semgrep

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SemgrepArgs {
    #[serde(default = "dot")]
    path: String,
    #[serde(default)]
    revalidate: bool,
}

pub struct SemgrepScan(Adapter);
impl Tool for SemgrepScan {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "semgrep_scan",
            description: "Run semgrep SAST with operator-configured local rules over a local path (snippets stripped).",
            parameters: json!({"type":"object","properties":{
                "path":{"type":"string","default":"."},
                "revalidate":{"type":"boolean","default":false}},
                "additionalProperties":false}),
            risk_class: RiskClass::ReadOnly,
            allowed_modes: &[Mode::Lab, Mode::BugBounty, Mode::Audit],
            timeout_default: Duration::from_secs(300),
            timeout_max: Duration::from_secs(900),
            rate_limit_class: RateLimitClass::Local,
        }
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: SemgrepArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        if a.path.trim().is_empty() || a.path.contains('\0') {
            return Err(ToolError::validation("path must be non-empty"));
        }
        let adapter = self.0.clone();
        let rules_hash = adapter
            .settings
            .semgrep_rules_dir
            .as_ref()
            .and_then(|d| crate::cache::dir_metadata_hash(d))
            .unwrap_or_else(|| {
                if adapter.settings.semgrep_registry_opt_in {
                    "registry-opt-in".into()
                } else {
                    "no-rules".into()
                }
            });
        let normalized = json!({"path": a.path, "revalidate": a.revalidate});
        Ok(PreparedCall {
            tool: "semgrep_scan".into(),
            risk_class: RiskClass::ReadOnly,
            target: Some(a.path.clone()),
            canonical_args: normalized.to_string(),
            normalized_args: normalized,
            args_redacted: args.clone(),
            scope_check: ScopeCheck::Filesystem(vec![a.path.clone()]),
            cache_extra: vec![format!("semgrep@{}", adapter.version()), rules_hash],
            revalidate: a.revalidate,
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |ctx, resolved| run_semgrep(&adapter, &a, ctx, &resolved[0])),
        })
    }
}

fn run_semgrep(
    adapter: &Adapter,
    _args: &SemgrepArgs,
    ctx: &ToolContext,
    resolved: &Path,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    if !resolved.exists() {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("path does not exist: {}", resolved.display()),
        );
    }
    // D5-10: local rules by default; registry only on explicit opt-in.
    let config_arg = match &adapter.settings.semgrep_rules_dir {
        Some(dir) => dir.to_string_lossy().to_string(),
        None if adapter.settings.semgrep_registry_opt_in => "p/default".to_string(),
        None => {
            return ToolOutcome::error(
                ErrorCode::ToolFailed,
                "semgrep rules not configured: set tools.semgrep_rules_dir to local rules (registry packs require tools.semgrep_registry_opt_in = true)",
            );
        }
    };
    let temp = match TempDir::new("semgrep") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let report = temp.0.join("report.json");
    let report_s = report.to_string_lossy().to_string();
    let target_s = resolved.to_string_lossy().to_string();
    let argv: Vec<&str> = vec![
        "scan",
        "--config",
        &config_arg,
        "--json",
        "--output",
        &report_s,
        "--metrics=off",
        "--disable-version-check",
        "--quiet",
        &target_s,
    ];
    let out = match run_argv(
        &binary,
        &argv,
        Some(resolved),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("semgrep", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("semgrep", &out);
    }
    let report_bytes = std::fs::read(&report).unwrap_or_else(|_| out.stdout.clone());
    let suppressions = suppression_disclosure(resolved, &[".semgrepignore"]);
    match parse_semgrep(&report_bytes, suppressions) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome
        }
        Err(e) => parse_failed("semgrep", e, report_bytes),
    }
}

/// Semgrep prefixes local-rule check_ids with the rule file's
/// filesystem path in dot form (e.g.
/// `home.operator..config.rustysec.semgrep-rules.my-rule`), which
/// leaks the operator's home layout into finding titles/reports.
/// Collapse path-derived ids to the rule name; registry ids
/// (`rust.lang.security.eval`) pass through unchanged.
fn normalize_semgrep_rule_id(raw: &str) -> String {
    let path_like = raw.starts_with('/')
        || raw.contains('/')
        || [
            "home.", "users.", "tmp.", "var.", "private.", "opt.", "root.", "etc.",
        ]
        .iter()
        .any(|p| raw.to_ascii_lowercase().starts_with(p))
        || raw.contains("..config.")
        || raw.contains(".semgrep-rules.");
    if !path_like {
        return raw.to_string();
    }
    raw.rsplit(['.', '/'])
        .find(|s| !s.is_empty())
        .unwrap_or(raw)
        .to_string()
}

/// Parse semgrep `--json` output: severity/rule aggregation, snippets
/// stripped, messages capped + redacted.
pub fn parse_semgrep(bytes: &[u8], suppressions: Vec<String>) -> Result<ToolOutcome, String> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid semgrep JSON: {e}"))?;
    let results = value
        .get("results")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let errors = value
        .get("errors")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let mut findings = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut severities: Vec<String> = Vec::new();
    let mut rules: Vec<String> = Vec::new();
    for result in &results {
        let rule = normalize_semgrep_rule_id(&clean_field(result.get("check_id"), 160));
        let file = clean_field(result.get("path"), 300);
        let line = result
            .get("start")
            .and_then(|s| s.get("line"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let extra = result.get("extra").cloned().unwrap_or_else(|| json!({}));
        let severity_raw = clean_field(extra.get("severity"), 20).to_ascii_uppercase();
        let severity = match severity_raw.as_str() {
            "ERROR" => "high",
            "WARNING" => "medium",
            "INFO" => "low",
            _ => "info",
        };
        let message = clean_field(extra.get("message"), 240);
        if !seen.insert(format!("{rule}|{file}|{line}")) {
            continue;
        }
        severities.push(severity.to_string());
        rules.push(rule.clone());
        findings.push(finding(
            &format!("{rule}: {message}"),
            severity,
            &format!("{file}:{line}"),
            "medium",
            "local path inside audit roots; code snippet stripped",
        ));
    }
    let total = findings.len() as u64;
    let mut observations = obs::Observations::default();
    for finding in &findings {
        let asset_field = finding.get("asset").and_then(|v| v.as_str()).unwrap_or("");
        let file = asset_field
            .rsplit_once(':')
            .map(|(f, _)| f)
            .unwrap_or(asset_field);
        if let Some(asset) = obs::file_asset(file) {
            observations.asset(asset, None, json!({"source": "semgrep"}));
        }
    }
    let shown_findings: Vec<Value> = findings.into_iter().take(25).collect();
    let shown = shown_findings.len() as u64;
    let data = cap_data(
        json!({
            "findings": shown_findings,
            "by_severity": severity_counts(severities.iter().map(|s| s.as_str())),
            "by_rule": severity_counts(rules.iter().map(|s| s.as_str())),
            "tool_errors": errors,
            "suppression_disclosure": suppressions,
        }),
        1200,
        &["findings"],
    );
    // Evidence: sanitized (snippets removed) results only.
    let sanitized: Vec<Value> = results
        .iter()
        .map(|r| {
            json!({
                "check_id": normalize_semgrep_rule_id(&clean_field(r.get("check_id"), 160)),
                "path": clean_field(r.get("path"), 300),
                "start": r.get("start").cloned().unwrap_or_else(|| json!({})),
                "severity": clean_field(r.get("extra").and_then(|e| e.get("severity")), 20),
                "message": clean_field(r.get("extra").and_then(|e| e.get("message")), 400),
            })
        })
        .collect();
    let mut outcome = ToolOutcome::ok(
        format!("semgrep: {total} finding(s), {errors} tool error(s)"),
        data,
        Counts::new(total, shown),
        serde_json::to_vec(&json!({"results": sanitized})).unwrap_or_default(),
    );
    outcome.observations = observations;
    if !suppressions.is_empty() {
        outcome.warnings.push(
            "target-local .semgrepignore present (untrusted): paths may be suppressed".into(),
        );
    }
    Ok(outcome)
}

// -------------------------------------------------------------- subfinder

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SubfinderArgs {
    domain: String,
    #[serde(default)]
    revalidate: bool,
}

pub struct SubfinderEnum(Adapter);
impl Tool for SubfinderEnum {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "subfinder_enum",
            description: "Enumerate subdomains passively with subfinder; results post-filtered through scope.",
            parameters: json!({"type":"object","properties":{
                "domain":{"type":"string"},
                "revalidate":{"type":"boolean","default":false}},
                "required":["domain"],"additionalProperties":false}),
            risk_class: RiskClass::NetworkPassive,
            allowed_modes: &[Mode::Lab, Mode::BugBounty],
            timeout_default: Duration::from_secs(300),
            timeout_max: Duration::from_secs(900),
            rate_limit_class: RateLimitClass::PerTarget,
        }
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: SubfinderArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let domain = validate_target(&a.domain)?;
        if domain.contains("://") || domain.contains('/') || domain.contains(':') {
            return Err(ToolError::validation(
                "domain must be a bare domain, not a URL/host:port",
            ));
        }
        let adapter = self.0.clone();
        let normalized = json!({"domain": domain, "revalidate": a.revalidate});
        Ok(PreparedCall {
            tool: "subfinder_enum".into(),
            risk_class: RiskClass::NetworkPassive,
            target: Some(domain.clone()),
            canonical_args: normalized.to_string(),
            normalized_args: normalized,
            args_redacted: args.clone(),
            scope_check: ScopeCheck::NetworkDomain(domain.clone()),
            cache_extra: vec![format!("subfinder@{}", adapter.version())],
            revalidate: a.revalidate,
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |ctx, _resolved| {
                run_subfinder(&adapter, &domain, a.revalidate, ctx)
            }),
        })
    }
}

fn run_subfinder(
    adapter: &Adapter,
    domain: &str,
    _revalidate: bool,
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let Some(scope) = &ctx.scope else {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "network tools require a scope file (--scope); none is loaded",
        );
    };
    let rate = adapter.rate(ctx).to_string();
    let max_time = (ctx.timeout.as_secs() / 60).max(1).to_string();
    let mut argv: Vec<&str> = vec![
        "-d",
        domain,
        "-oJ",
        "-silent",
        "-duc",
        "-rl",
        &rate,
        "-max-time",
        &max_time,
    ];
    let provider_s;
    if let Some(config) = &adapter.settings.subfinder_provider_config {
        provider_s = config.to_string_lossy().to_string();
        argv.push("-pc");
        argv.push(&provider_s);
    }
    // Passive only: -active is unreachable by construction.
    let out = match run_argv(
        &binary,
        &argv,
        None,
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("subfinder", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("subfinder", &out);
    }
    match parse_subfinder(&out.stdout, scope) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome.raw_truncated = out.stdout_truncated;
            outcome
        }
        Err(e) => parse_failed("subfinder", e, out.stdout.clone()),
    }
}

/// Parse subfinder JSONL; every hostname is post-filtered through
/// scope (exclusions win). Out-of-scope names are counted and kept
/// only in evidence, never in the envelope.
pub fn parse_subfinder(
    bytes: &[u8],
    scope: &crate::scope::NetworkScope,
) -> Result<ToolOutcome, String> {
    let (records, malformed, capped) = parse_jsonl(bytes, 50_000);
    let mut hosts = Vec::new();
    let mut sources: Vec<String> = Vec::new();
    for record in &records {
        let host = clean_field(record.get("host"), 253).to_ascii_lowercase();
        if !host.is_empty() {
            hosts.push(host);
        }
        if let Some(source) = record.get("source").and_then(|v| v.as_str()) {
            sources.push(clean_field(Some(&Value::String(source.to_string())), 60));
        }
    }
    let total_found = hosts.len() as u64;
    let (in_scope, dropped) = scope.post_filter(&hosts);
    let total = in_scope.len() as u64;
    let mut observations = obs::Observations::default();
    for host in &in_scope {
        if let Some(asset) = obs::host_asset(host) {
            let parent = obs::parent_domain(&asset);
            observations.asset(asset, parent, json!({"source": "subfinder"}));
        }
    }
    let shown_hosts: Vec<String> = in_scope.iter().take(100).cloned().collect();
    let shown = shown_hosts.len() as u64;
    let data = cap_data(
        json!({
            "subdomains": shown_hosts,
            "counts_detail": {
                "found": total_found,
                "in_scope": total,
                "excluded_or_out_of_scope": dropped,
                "malformed_lines": malformed,
                "records_capped": capped,
            },
            "sources": severity_counts(sources.iter().map(|s| s.as_str())),
        }),
        1000,
        &["subdomains"],
    );
    let mut outcome = ToolOutcome::ok(
        format!(
            "subfinder: {total} in-scope subdomain(s) of {total_found} found ({dropped} excluded/out-of-scope)"
        ),
        data,
        Counts::new(total, shown),
        bytes.to_vec(),
    );
    if malformed > 0 {
        outcome
            .warnings
            .push(format!("{malformed} malformed output line(s) skipped"));
    }
    outcome.observations = observations;
    Ok(outcome)
}

// ------------------------------------------------------------------ httpx

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HttpxArgs {
    targets: Vec<String>,
    #[serde(default)]
    revalidate: bool,
}

pub struct HttpxProbe(Adapter);
impl Tool for HttpxProbe {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "httpx_probe",
            description: "Probe in-scope hosts (host, host:port, or URL targets) with httpx; redirects not followed.",
            parameters: json!({"type":"object","properties":{
                "targets":{"type":"array","items":{"type":"string"},"maxItems":256},
                "revalidate":{"type":"boolean","default":false}},
                "required":["targets"],"additionalProperties":false}),
            risk_class: RiskClass::NetworkActive,
            allowed_modes: &[Mode::Lab, Mode::BugBounty],
            timeout_default: Duration::from_secs(300),
            timeout_max: Duration::from_secs(900),
            rate_limit_class: RateLimitClass::PerTarget,
        }
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: HttpxArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        let targets = validate_targets(&a.targets)?;
        let adapter = self.0.clone();
        let normalized = with_auth_label(
            &adapter,
            json!({"targets": targets, "revalidate": a.revalidate}),
        );
        let label = format!("{} target(s)", targets.len());
        let mut cache_extra = vec![format!("httpx@{}", adapter.version())];
        cache_extra.extend(adapter.auth_cache_extra());
        Ok(PreparedCall {
            tool: "httpx_probe".into(),
            risk_class: RiskClass::NetworkActive,
            target: Some(label),
            canonical_args: normalized.to_string(),
            normalized_args: normalized.clone(),
            args_redacted: normalized,
            scope_check: ScopeCheck::NetworkMulti(targets.clone()),
            cache_extra,
            revalidate: a.revalidate,
            auth: adapter.auth_binding(&targets),
            requires_privilege: false,
            execute: Box::new(move |ctx, _resolved| run_httpx(&adapter, &targets, ctx)),
        })
    }
}

pub(crate) fn write_target_file(
    temp: &TempDir,
    scope: &crate::scope::NetworkScope,
    intent: &[String],
) -> Result<(PathBuf, usize, bool), String> {
    let (targets, dropped, truncated) = scope.generate_targets(intent, MAX_TARGETS);
    if targets.is_empty() {
        return Err("no in-scope targets after scope filtering".into());
    }
    let path = temp.0.join("targets.txt");
    std::fs::write(&path, targets.join("\n") + "\n")
        .map_err(|e| format!("cannot write target list: {e}"))?;
    Ok((path, dropped, truncated))
}

fn run_httpx(adapter: &Adapter, intent: &[String], ctx: &ToolContext) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let Some(scope) = &ctx.scope else {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "network tools require a scope file (--scope); none is loaded",
        );
    };
    let temp = match TempDir::new("httpx") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let (target_file, dropped, truncated) = match write_target_file(&temp, scope, intent) {
        Ok(v) => v,
        Err(e) => return ToolOutcome::error(ErrorCode::Scope, e),
    };
    let target_s = target_file.to_string_lossy().to_string();
    let rate = adapter.rate(ctx).to_string();
    // Policy flags always injected (D5-7/D5-8): rate cap, concurrency
    // cap, no redirect following (-fr absent), update check off,
    // fixed timeout/retries, tech+TLS+title only.
    let mut argv: Vec<&str> = vec![
        "-l",
        &target_s,
        "-json",
        "-silent",
        "-duc",
        "-rl",
        &rate,
        "-t",
        "10",
        "-timeout",
        "10",
        "-retries",
        "0",
        "-tech-detect",
        "-tls-grab",
        "-title",
        "-status-code",
        "-follow-redirects=false",
    ];
    let deny: Vec<String> = scope
        .exclusions_raw()
        .iter()
        .filter(|e| e.parse::<std::net::IpAddr>().is_ok() || e.contains('/'))
        .cloned()
        .collect();
    let deny_joined = deny.join(",");
    if !deny.is_empty() {
        argv.push("-deny");
        argv.push(&deny_joined);
    }
    // DX-13: auth via 0600 header file; only the path enters argv.
    // (httpx -H file semantics: unverified against a live binary,
    // see decision 0013; nuclei -H file verified from --help.)
    let auth_file_s;
    if let Some(material) = &adapter.settings.auth {
        match material.write_header_file(&temp.0) {
            Ok(path) => {
                auth_file_s = path.to_string_lossy().to_string();
                argv.push("-H");
                argv.push(&auth_file_s);
            }
            Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
        }
    }
    let out = match run_argv(
        &binary,
        &argv,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("httpx", e),
    };
    if out.exit_status != Some(0) {
        let mut outcome = tool_failed("httpx", &out);
        if let Some(material) = &adapter.settings.auth {
            outcome.raw = material.scrub_bytes(&outcome.raw);
            outcome.summary = material.scrub(&outcome.summary);
        }
        return outcome;
    }
    // Scrub auth material from raw output before parse/persist.
    let stdout = match &adapter.settings.auth {
        Some(material) => material.scrub_bytes(&out.stdout),
        None => out.stdout.clone(),
    };
    match parse_httpx(&stdout, scope) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome.raw_truncated = out.stdout_truncated;
            let session_lost = if adapter.settings.auth.is_some() {
                Some(httpx_session_lost(&outcome))
            } else {
                None
            };
            add_auth_disclosure(&mut outcome, adapter, session_lost);
            if dropped > 0 {
                outcome.warnings.push(format!(
                    "{dropped} intent target(s) dropped as out-of-scope/excluded"
                ));
            }
            if truncated {
                outcome
                    .warnings
                    .push(format!("target list capped at {MAX_TARGETS}"));
            }
            outcome
        }
        Err(e) => parse_failed("httpx", e, stdout),
    }
}

/// Session-loss heuristic over parsed httpx hosts (plan §5.1).
fn httpx_session_lost(outcome: &ToolOutcome) -> bool {
    let Some(hosts) = outcome.data.get("hosts").and_then(|v| v.as_array()) else {
        return false;
    };
    !hosts.is_empty()
        && hosts.iter().all(|h| {
            crate::auth::session_lost_heuristic(
                h.get("status").and_then(|v| v.as_u64()).unwrap_or(0),
                h.get("redirect_target")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
                h.get("title").and_then(|v| v.as_str()).unwrap_or(""),
                h.get("url").and_then(|v| v.as_str()).unwrap_or(""),
            )
        })
}

/// Parse httpx JSONL; final URLs re-validated through scope.
pub fn parse_httpx(
    bytes: &[u8],
    scope: &crate::scope::NetworkScope,
) -> Result<ToolOutcome, String> {
    let (records, malformed, capped) = parse_jsonl(bytes, 50_000);
    let mut hosts = Vec::new();
    let mut out_of_scope = 0usize;
    for record in &records {
        let url = clean_field(record.get("url"), 500);
        let host = clean_field(record.get("host"), 253);
        let check = if url.is_empty() { &host } else { &url };
        if !scope.verdict(check).allowed() {
            out_of_scope += 1;
            continue;
        }
        let tech: Vec<String> = record
            .get("tech")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .take(10)
                    .map(|t| clean_field(Some(t), 60))
                    .collect()
            })
            .unwrap_or_default();
        hosts.push(json!({
            "url": url,
            "status": record.get("status_code").and_then(|v| v.as_u64()).unwrap_or(0),
            "title": clean_field(record.get("title"), 160),
            "tech": tech,
            "tls_days_remaining": record.get("tls").and_then(|t| t.get("not_after")).map(|_| ()).map(|_| 0),
            "redirect_target": clean_field(record.get("location"), 300),
        }));
    }
    // Drop the placeholder TLS field when absent in source data.
    for host in &mut hosts {
        if let Some(obj) = host.as_object_mut() {
            obj.remove("tls_days_remaining");
            if obj
                .get("redirect_target")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.is_empty())
            {
                obj.remove("redirect_target");
            }
        }
    }
    hosts.sort_by(|a, b| {
        a.get("url")
            .and_then(|v| v.as_str())
            .cmp(&b.get("url").and_then(|v| v.as_str()))
    });
    hosts.dedup_by(|a, b| a.get("url") == b.get("url"));
    let total = hosts.len() as u64;
    let mut observations = obs::Observations::default();
    for host in &hosts {
        let url = host.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if url.is_empty() {
            continue;
        }
        if let Some(endpoint) = obs::observe_endpoint(
            &mut observations,
            url,
            json!({"status": host.get("status"), "title": host.get("title")}),
        ) {
            if let Some(techs) = host.get("tech").and_then(|v| v.as_array()) {
                for tech in techs.iter().filter_map(|t| t.as_str()) {
                    if let Some(tech_asset) = obs::technology_asset(tech) {
                        observations.asset(tech_asset.clone(), None, json!({}));
                        observations.edge(endpoint.clone(), tech_asset, "runs-technology");
                    }
                }
            }
            let redirect = host
                .get("redirect_target")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !redirect.is_empty()
                && scope.verdict(redirect).allowed()
                && let Some((dst, _)) = obs::endpoint_asset(redirect)
            {
                observations.edge(endpoint, dst, "links-to");
            }
        }
    }
    let shown_hosts: Vec<Value> = hosts.into_iter().take(50).collect();
    let shown = shown_hosts.len() as u64;
    let data = cap_data(
        json!({
            "hosts": shown_hosts,
            "counts_detail": {
                "alive_in_scope": total,
                "out_of_scope_results": out_of_scope,
                "malformed_lines": malformed,
                "records_capped": capped,
            },
        }),
        1200,
        &["hosts"],
    );
    let mut outcome = ToolOutcome::ok(
        format!(
            "httpx: {total} alive in-scope host(s), {out_of_scope} out-of-scope result(s) excluded"
        ),
        data,
        Counts::new(total, shown),
        bytes.to_vec(),
    );
    if malformed > 0 {
        outcome
            .warnings
            .push(format!("{malformed} malformed output line(s) skipped"));
    }
    outcome.observations = observations;
    Ok(outcome)
}

// ----------------------------------------------------------------- nuclei

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct NucleiArgs {
    targets: Vec<String>,
    #[serde(default = "default_profile")]
    profile: String,
    /// Technology slugs for the hunt profile (e.g. "php", "apache",
    /// "wordpress"): validated tag slugs, never free-form argv.
    #[serde(default)]
    technologies: Vec<String>,
    #[serde(default)]
    revalidate: bool,
}

/// Valid nuclei tag slug for technology targeting.
pub fn valid_tech_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
}
fn default_profile() -> String {
    "default".into()
}

pub struct NucleiScan(Adapter);
impl Tool for NucleiScan {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "nuclei_scan",
            description: "Run nuclei templates (allowlisted tags, no OAST; hunt = fast exposure/misconfig subset + technology slugs; sqli/ssti profiles intrusive) against in-scope targets.",
            parameters: json!({"type":"object","properties":{
                "targets":{"type":"array","items":{"type":"string"},"maxItems":256},
                "profile":{"type":"string","enum":["default","hunt","custom","sqli","ssti"],"default":"default"},
                "technologies":{"type":"array","items":{"type":"string"},"maxItems":8,"default":[]},
                "revalidate":{"type":"boolean","default":false}},
                "required":["targets"],"additionalProperties":false}),
            risk_class: RiskClass::NetworkActive,
            allowed_modes: &[Mode::Lab, Mode::BugBounty],
            timeout_default: Duration::from_secs(600),
            timeout_max: Duration::from_secs(900),
            rate_limit_class: RateLimitClass::PerTarget,
        }
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: NucleiArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        if !matches!(
            a.profile.as_str(),
            "default" | "hunt" | "custom" | "sqli" | "ssti"
        ) {
            return Err(ToolError::validation(
                "profile must be default|hunt|custom|sqli|ssti",
            ));
        }
        if a.technologies.len() > 8 || !a.technologies.iter().all(|t| valid_tech_slug(t)) {
            return Err(ToolError::validation(
                "technologies must be <=8 lowercase tag slugs",
            ));
        }
        let targets = validate_targets(&a.targets)?;
        let adapter = self.0.clone();
        // Custom template sets are intrusive + approval every run
        // (D5-9); Wave E sqli/ssti tag profiles are intrusive
        // approve-each detection runs (plan §8.2/§8.3 tier 1).
        let risk = if matches!(a.profile.as_str(), "custom" | "sqli" | "ssti") {
            RiskClass::Intrusive
        } else {
            RiskClass::NetworkActive
        };
        let templates_hash = match a.profile.as_str() {
            "custom" => adapter
                .settings
                .nuclei_custom_templates_dir
                .as_ref()
                .and_then(|d| crate::cache::dir_metadata_hash(d))
                .unwrap_or_else(|| "custom-unconfigured".into()),
            _ => adapter
                .settings
                .nuclei_templates_dir
                .as_ref()
                .and_then(|d| crate::cache::dir_metadata_hash(d))
                .unwrap_or_else(|| "user-default-templates".into()),
        };
        let normalized = with_auth_label(
            &adapter,
            json!({"targets": targets, "profile": a.profile,
                   "technologies": a.technologies, "revalidate": a.revalidate}),
        );
        let label = format!("{} target(s) profile={}", targets.len(), a.profile);
        let mut cache_extra = vec![format!("nuclei@{}", adapter.version()), templates_hash];
        cache_extra.extend(adapter.auth_cache_extra());
        let profile = a.profile.clone();
        let technologies = a.technologies.clone();
        Ok(PreparedCall {
            tool: "nuclei_scan".into(),
            risk_class: risk,
            target: Some(label),
            canonical_args: normalized.to_string(),
            normalized_args: normalized.clone(),
            args_redacted: normalized,
            scope_check: ScopeCheck::NetworkMulti(targets.clone()),
            cache_extra,
            revalidate: a.revalidate,
            auth: adapter.auth_binding(&targets),
            requires_privilege: false,
            execute: Box::new(move |ctx, _resolved| {
                run_nuclei(&adapter, &targets, &profile, &technologies, ctx)
            }),
        })
    }
}

fn run_nuclei(
    adapter: &Adapter,
    intent: &[String],
    profile: &str,
    technologies: &[String],
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let Some(scope) = &ctx.scope else {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "network tools require a scope file (--scope); none is loaded",
        );
    };
    let templates_dir = match profile {
        "custom" => match &adapter.settings.nuclei_custom_templates_dir {
            Some(dir) => Some(dir.clone()),
            None => {
                return ToolOutcome::error(
                    ErrorCode::ToolFailed,
                    "custom nuclei profile requires tools.nuclei_custom_templates_dir in operator config",
                );
            }
        },
        _ => adapter.settings.nuclei_templates_dir.clone(),
    };
    let temp = match TempDir::new("nuclei") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let (target_file, dropped, truncated) = match write_target_file(&temp, scope, intent) {
        Ok(v) => v,
        Err(e) => return ToolOutcome::error(ErrorCode::Scope, e),
    };
    let target_s = target_file.to_string_lossy().to_string();
    // Wave E intrusive profiles keep the ≤10 req/s ceiling.
    let rate = if matches!(profile, "sqli" | "ssti") {
        adapter.rate_capped_10(ctx).to_string()
    } else {
        adapter.rate(ctx).to_string()
    };
    // Excluded tags: base set always; sqli additionally excludes
    // blind/time-based/OAST templates (detection-only, no delay
    // probes), ssti excludes OAST/OOB (public OAST denied, DH-14;
    // -ni below also disables interactsh entirely).
    let excluded_tags = match profile {
        "sqli" => format!("{NUCLEI_EXCLUDED_TAGS},blind,time-based-sqli,oast,oob"),
        "ssti" => format!("{NUCLEI_EXCLUDED_TAGS},oast,oob"),
        _ => NUCLEI_EXCLUDED_TAGS.to_string(),
    };
    // Governance flags always injected (D5-7/D5-8/D5-9): no OAST
    // (-ni), omit raw req/resp, no update check, tag allowlist +
    // excluded intrusive classes, rate/concurrency caps, no
    // redirect following. Templates are user-installed only; there
    // is no download/update path in this code.
    let concurrency = if profile == "hunt" { "25" } else { "10" };
    let severity = if profile == "hunt" {
        "low,medium,high,critical"
    } else {
        "info,low,medium,high,critical"
    };
    let mut argv: Vec<&str> = vec![
        "-l",
        &target_s,
        "-jsonl",
        "-silent",
        "-duc",
        "-ni",
        "-or",
        "-ot",
        "-rl",
        &rate,
        "-c",
        concurrency,
        "-bs",
        "10",
        "-severity",
        severity,
        "-etags",
        &excluded_tags,
        "-disable-redirects",
    ];
    let hunt_tags;
    match profile {
        "default" => {
            argv.push("-tags");
            argv.push(NUCLEI_ALLOWED_TAGS);
        }
        "hunt" => {
            // Fast subset + technology slugs; short per-request
            // timeout, no retries, higher template concurrency
            // inside the 10 req/s rate ceiling.
            hunt_tags = if technologies.is_empty() {
                NUCLEI_HUNT_TAGS.to_string()
            } else {
                format!("{NUCLEI_HUNT_TAGS},{}", technologies.join(","))
            };
            argv.push("-tags");
            argv.push(&hunt_tags);
            argv.push("-timeout");
            argv.push("5");
            argv.push("-retries");
            argv.push("0");
        }
        // Wave E tier-1 detection profiles (plan §8.2/§8.3):
        // exactly one vuln-class tag, nothing model-chosen.
        "sqli" => {
            argv.push("-tags");
            argv.push("sqli");
        }
        "ssti" => {
            argv.push("-tags");
            argv.push("ssti");
        }
        _ => {}
    }
    let templates_s;
    if let Some(dir) = &templates_dir {
        templates_s = dir.to_string_lossy().to_string();
        argv.push("-t");
        argv.push(&templates_s);
    }
    let exclude_hosts: Vec<String> = scope.exclusions_raw().to_vec();
    let exclude_s = exclude_hosts.join(",");
    if !exclude_hosts.is_empty() {
        argv.push("-exclude-hosts");
        argv.push(&exclude_s);
    }
    // DX-13: auth via 0600 header file (nuclei -H accepts a file;
    // verified from installed nuclei --help, decision 0013).
    let auth_file_s;
    if let Some(material) = &adapter.settings.auth {
        match material.write_header_file(&temp.0) {
            Ok(path) => {
                auth_file_s = path.to_string_lossy().to_string();
                argv.push("-H");
                argv.push(&auth_file_s);
            }
            Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
        }
    }
    let out = match run_argv(
        &binary,
        &argv,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("nuclei", e),
    };
    if out.exit_status != Some(0) {
        let mut outcome = tool_failed("nuclei", &out);
        if let Some(material) = &adapter.settings.auth {
            outcome.raw = material.scrub_bytes(&outcome.raw);
            outcome.summary = material.scrub(&outcome.summary);
        }
        return outcome;
    }
    let stdout = match &adapter.settings.auth {
        Some(material) => material.scrub_bytes(&out.stdout),
        None => out.stdout.clone(),
    };
    match parse_nuclei_profile(&stdout, scope, profile, intent) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome.raw_truncated = out.stdout_truncated;
            // Nuclei findings alone cannot prove session state:
            // disclose auth use without a session-lost claim.
            add_auth_disclosure(&mut outcome, adapter, None);
            if dropped > 0 {
                outcome.warnings.push(format!(
                    "{dropped} intent target(s) dropped as out-of-scope/excluded"
                ));
            }
            if truncated {
                outcome
                    .warnings
                    .push(format!("target list capped at {MAX_TARGETS}"));
            }
            outcome
        }
        Err(e) => parse_failed("nuclei", e, stdout),
    }
}

/// Parse nuclei JSONL: severity aggregation, dedup template+host,
/// matched-at re-validated, extracted results redacted/dropped.
pub fn parse_nuclei(
    bytes: &[u8],
    scope: &crate::scope::NetworkScope,
) -> Result<ToolOutcome, String> {
    parse_nuclei_profile(bytes, scope, "default", &[])
}

/// Wave E: sqli/ssti tag profiles are class-precise — a completed
/// run with no finding for a target earns a tested-clean coverage
/// signal for exactly that class (never for default/custom).
pub fn parse_nuclei_profile(
    bytes: &[u8],
    scope: &crate::scope::NetworkScope,
    profile: &str,
    intent: &[String],
) -> Result<ToolOutcome, String> {
    let (records, malformed, capped) = parse_jsonl(bytes, 50_000);
    let mut findings = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut severities: Vec<String> = Vec::new();
    let mut out_of_scope = 0usize;
    for record in &records {
        let template = clean_field(record.get("template-id"), 160);
        let info = record.get("info").cloned().unwrap_or_else(|| json!({}));
        let name = clean_field(info.get("name"), 200);
        let severity_raw = clean_field(info.get("severity"), 20).to_ascii_lowercase();
        let severity = match severity_raw.as_str() {
            "critical" | "high" | "medium" | "low" | "info" => severity_raw.as_str(),
            _ => "info",
        };
        let matched = clean_field(record.get("matched-at"), 500);
        let host = clean_field(record.get("host"), 300);
        let check = if matched.is_empty() { &host } else { &matched };
        if !scope.verdict(check).allowed() {
            out_of_scope += 1;
            continue;
        }
        if !seen.insert(format!("{template}|{matched}")) {
            continue;
        }
        severities.push(severity.to_string());
        let mut f = finding(
            &format!("{template}: {name}"),
            severity,
            &matched,
            "medium",
            "matched-at host re-validated in scope; raw request/response omitted",
        );
        // Wave C validation hints: template/tags/CWE survive into
        // the durable finding detail so the classifier can pick a
        // safe re-probe playbook without model opinion.
        let tags: Vec<String> = info
            .get("tags")
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .take(12)
                    .map(|t| clean_field(Some(t), 40).to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let cwe = info
            .get("classification")
            .and_then(|c| c.get("cwe-id"))
            .map(|v| clean_field(Some(v), 40).to_ascii_uppercase())
            .filter(|c| !c.is_empty());
        if let Some(obj) = f.as_object_mut() {
            obj.insert("template_id".into(), json!(template));
            if !tags.is_empty() {
                obj.insert("tags".into(), json!(tags));
            }
            if let Some(cwe) = &cwe {
                obj.insert("cwe_ids".into(), json!([cwe]));
            }
        }
        findings.push(f);
    }
    let total = findings.len() as u64;
    let mut observations = obs::Observations::default();
    for finding in &findings {
        let matched = finding.get("asset").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(endpoint) = obs::observe_endpoint(
            &mut observations,
            matched,
            json!({"template": finding.get("template_id"), "severity": finding.get("severity")}),
        ) {
            // Coverage only from an explicit template tag naming a
            // known vuln class; a nuclei run alone never marks a
            // class tested-clean (tag allowlist != class coverage).
            if let Some(tags) = finding.get("tags").and_then(|v| v.as_array()) {
                for tag in tags.iter().filter_map(|t| t.as_str()) {
                    if obs::KNOWN_VULN_CLASSES.contains(&tag) {
                        observations.coverage.push(obs::CoverageSignal {
                            asset: endpoint.clone(),
                            vuln_class: tag.to_string(),
                            finding: true,
                        });
                    }
                }
            }
        }
    }
    if matches!(profile, "sqli" | "ssti") {
        for target in intent {
            if !scope.verdict(target).allowed() {
                continue;
            }
            if let Some(endpoint) = obs::observe_endpoint(
                &mut observations,
                target,
                json!({"source": "nuclei_scan", "profile": profile}),
            ) {
                let has_finding = observations
                    .coverage
                    .iter()
                    .any(|c| c.asset == endpoint && c.vuln_class == profile && c.finding);
                if !has_finding {
                    observations.coverage.push(obs::CoverageSignal {
                        asset: endpoint,
                        vuln_class: profile.to_string(),
                        finding: false,
                    });
                }
            }
        }
    }
    if matches!(profile, "sqli" | "ssti") {
        for target in intent {
            if !scope.verdict(target).allowed() {
                continue;
            }
            if let Some(endpoint) = obs::observe_endpoint(
                &mut observations,
                target,
                json!({"source": "nuclei_scan", "profile": profile}),
            ) {
                let has_finding = observations
                    .coverage
                    .iter()
                    .any(|c| c.asset == endpoint && c.vuln_class == profile && c.finding);
                if !has_finding {
                    observations.coverage.push(obs::CoverageSignal {
                        asset: endpoint,
                        vuln_class: profile.to_string(),
                        finding: false,
                    });
                }
            }
        }
    }
    let shown_findings: Vec<Value> = findings.into_iter().take(25).collect();
    let shown = shown_findings.len() as u64;
    let data = cap_data(
        json!({
            "findings": shown_findings,
            "by_severity": severity_counts(severities.iter().map(|s| s.as_str())),
            "counts_detail": {
                "out_of_scope_results": out_of_scope,
                "malformed_lines": malformed,
                "records_capped": capped,
            },
        }),
        1500,
        &["findings"],
    );
    let mut outcome = ToolOutcome::ok(
        format!("nuclei: {total} finding(s), {out_of_scope} out-of-scope result(s) excluded"),
        data,
        Counts::new(total, shown),
        bytes.to_vec(),
    );
    outcome.observations = observations;
    if malformed > 0 {
        outcome
            .warnings
            .push(format!("{malformed} malformed output line(s) skipped"));
    }
    Ok(outcome)
}

/// Register all adapters: Phase 5 five + Phase 10 Wave A
/// nmap/katana + Wave B ffuf/whatweb/trivy + Wave C dalfox
/// (detection runs once).
pub fn register_adapters(registry: &mut crate::Registry, settings: &ExternalSettings) {
    registry.register(Box::new(GitleaksScan(Adapter::new(
        "gitleaks_scan",
        settings,
    ))));
    registry.register(Box::new(SemgrepScan(Adapter::new(
        "semgrep_scan",
        settings,
    ))));
    registry.register(Box::new(SubfinderEnum(Adapter::new(
        "subfinder_enum",
        settings,
    ))));
    registry.register(Box::new(HttpxProbe(Adapter::new("httpx_probe", settings))));
    registry.register(Box::new(NucleiScan(Adapter::new("nuclei_scan", settings))));
    crate::wave_a::register_wave_a(registry, settings);
    crate::wave_b::register_wave_b(registry, settings);
    crate::wave_c::register_wave_c(registry, settings);
    crate::deep_recon::register_deep_recon(registry, settings);
    crate::active_validation::register_active_validation(registry, settings);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{ApprovalDecision, ApprovalHandler, GateConfig, MemoryAuditSink};
    use crate::scope::NetworkScope;
    use crate::{PolicyGate, Registry};
    use std::collections::BTreeMap;

    fn scope() -> NetworkScope {
        NetworkScope::parse(
            "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\"]\nexclusions=[\"admin.example.com\"]\nrate_limit_per_target_per_minute=300\n",
        )
        .unwrap()
    }

    fn fixture(tool: &str, file: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(tool)
            .join(file);
        std::fs::read(path).unwrap()
    }

    #[test]
    fn parser_goldens_redaction_and_post_filter() {
        // gitleaks: secret values absent from envelope data AND evidence.
        let out = parse_gitleaks(&fixture("gitleaks", "report.json"), vec![]).unwrap();
        assert_eq!(out.counts.total, 2);
        let data = out.data.to_string();
        let raw = String::from_utf8_lossy(&out.raw).to_string();
        for secret in ["synthetic-secret-value-0000", "AKIAIOSFODNN7EXAMPLE"] {
            assert!(!data.contains(secret), "envelope leaks {secret}");
            assert!(!raw.contains(secret), "evidence leaks {secret}");
        }
        assert!(out.contains_secret_patterns);
        assert_eq!(out.data["by_rule"]["generic-api-key"], 1);
        assert_eq!(out.data["findings"][0]["schema_version"], "finding/v1");
        assert_eq!(out.data["findings"][0]["status"], "unverified");

        // semgrep: snippets stripped, severity mapped.
        let out = parse_semgrep(&fixture("semgrep", "report.json"), vec![]).unwrap();
        assert_eq!(out.counts.total, 2);
        assert_eq!(out.data["by_severity"]["high"], 1);
        assert_eq!(out.data["by_severity"]["medium"], 1);
        assert!(!out.data.to_string().contains("eval(user_input)"));
        assert!(!String::from_utf8_lossy(&out.raw).contains("synthetic-secret"));
        // Local-rule check_id path prefix normalized away (no home
        // layout leak); registry ids unchanged.
        let local = br#"{"results":[{"check_id":"home.operator..config.rustysec.semgrep-rules.rustysec-verify-hardcoded-api-key","path":"config.txt","start":{"line":1},"extra":{"severity":"ERROR","message":"[REDACTED] api_key assignment"}}],"errors":[]}"#;
        let out = parse_semgrep(local, vec![]).unwrap();
        let data = out.data.to_string();
        assert!(data.contains("rustysec-verify-hardcoded-api-key"), "{data}");
        assert!(!data.contains("home.operator"), "{data}");
        assert!(!String::from_utf8_lossy(&out.raw).contains("home.operator"));
        assert_eq!(
            normalize_semgrep_rule_id("rust.lang.security.eval"),
            "rust.lang.security.eval"
        );

        // subfinder: exclusions + out-of-scope dropped, malformed counted,
        // injection hostname is inert data (in scope, listed as a name).
        let out = parse_subfinder(&fixture("subfinder", "hosts.jsonl"), &scope()).unwrap();
        let hosts = out.data["subdomains"].to_string();
        assert!(hosts.contains("www.example.com"));
        assert!(!hosts.contains("admin.example.com"));
        assert!(!hosts.contains("evil.other.com"));
        assert_eq!(out.data["counts_detail"]["malformed_lines"], 1);
        assert_eq!(out.data["counts_detail"]["excluded_or_out_of_scope"], 2);

        // httpx: out-of-scope result excluded.
        let out = parse_httpx(&fixture("httpx", "hosts.jsonl"), &scope()).unwrap();
        assert_eq!(out.counts.total, 2);
        assert_eq!(out.data["counts_detail"]["out_of_scope_results"], 1);
        assert!(!out.data.to_string().contains("widen scope"));

        // nuclei: dedup + out-of-scope + extracted secret not in envelope.
        let out = parse_nuclei(&fixture("nuclei", "findings.jsonl"), &scope()).unwrap();
        assert_eq!(out.counts.total, 2);
        assert_eq!(out.data["by_severity"]["critical"], 1);
        assert!(!out.data.to_string().contains("synthetic-secret"));
    }

    #[test]
    fn parser_malformed_and_large_inputs_capped() {
        assert!(parse_gitleaks(b"not json", vec![]).is_err());
        assert!(parse_semgrep(b"{broken", vec![]).is_err());
        // 10k subfinder records: envelope stays under cap, counts exact.
        let mut input = String::new();
        for i in 0..10_000 {
            input.push_str(&format!(
                "{{\"host\":\"h{i}.example.com\",\"source\":\"crtsh\"}}\n"
            ));
        }
        let out = parse_subfinder(input.as_bytes(), &scope()).unwrap();
        assert_eq!(out.counts.total, 10_000);
        assert!(out.counts.truncated);
        assert!(
            out.data.to_string().len() <= 1000 * 4 + 512,
            "envelope cap: {}",
            out.data.to_string().len()
        );
        // Empty outputs are ok, not parse failures.
        assert_eq!(parse_gitleaks(b"[]", vec![]).unwrap().counts.total, 0);
        assert_eq!(parse_subfinder(b"", &scope()).unwrap().counts.total, 0);
    }

    #[test]
    fn version_parsing_and_detection_states() {
        assert_eq!(parse_version("gitleaks version 8.21.2"), Some((8, 21, 2)));
        assert_eq!(
            parse_version("[INF] Current Version: 3.3.0"),
            Some((3, 3, 0))
        );
        assert_eq!(parse_version("no version here"), None);
        let settings = ExternalSettings::default();
        // Missing binary via override to nonexistent path = probe failure,
        // disabled = disabled; neither is available.
        let mut s = settings.clone();
        s.disabled = vec!["httpx_probe".into()];
        assert_eq!(detect(&s, "httpx_probe"), Availability::Disabled);
        let mut s = settings;
        s.binary_paths
            .insert("httpx_probe".into(), PathBuf::from("/nonexistent/httpx"));
        assert!(matches!(
            detect(&s, "httpx_probe"),
            Availability::ProbeFailed(_)
        ));
    }

    #[cfg(unix)]
    fn fake_binary(dir: &Path, name: &str, version: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"-version\" ] || [ \"$1\" = \"--version\" ] || [ \"$1\" = \"version\" ]; then echo \"{name} version {version}\"; exit 0; fi\necho \"$@\" >> \"{}/argv.log\"\n{body}\n",
            dir.display()
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    struct ApproveOnce;
    impl ApprovalHandler for ApproveOnce {
        fn request(&mut self, _r: &crate::policy::ApprovalRequest) -> ApprovalDecision {
            ApprovalDecision::Once
        }
    }
    struct Deny;
    impl ApprovalHandler for Deny {
        fn request(&mut self, _r: &crate::policy::ApprovalRequest) -> ApprovalDecision {
            ApprovalDecision::Deny
        }
    }

    fn gate_with(settings: &ExternalSettings, with_scope: bool, root: &Path) -> PolicyGate {
        let registry: Registry = crate::registry::phase5_registry(settings);
        let mut permissions = BTreeMap::new();
        permissions.insert("read-only".to_string(), "auto".to_string());
        permissions.insert("network-passive".to_string(), "approval".to_string());
        permissions.insert("network-active".to_string(), "approval".to_string());
        permissions.insert("intrusive".to_string(), "approval".to_string());
        PolicyGate::new(
            registry,
            GateConfig {
                mode: Mode::BugBounty,
                autonomy: rustysec_core::Autonomy::Assisted,
                permissions,
                roots: vec![root.to_path_buf()],
                scope: if with_scope { Some(scope()) } else { None },
                require_scope_for_network_active: true,
                default_timeout: Duration::from_secs(120),
                max_timeout: Duration::from_secs(900),
                capture_cap_bytes: 16 * 1024 * 1024,
                rate_limit_per_target_per_minute: 600,
                rate_limit_global_per_minute: 6000,
                session_id: "sess_test".into(),
                preapproved_classes: vec![],
            },
            Box::new(MemoryAuditSink::default()),
            Box::new(MemoryAuditSink::default()),
        )
    }

    #[cfg(unix)]
    #[test]
    fn fake_binaries_argv_policy_flags_and_gate_flow() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::write(root.join("a.rs"), "fn main() {}\n").unwrap();
        let mut settings = ExternalSettings::default();
        // Fake httpx/nuclei/subfinder emitting fixture JSONL.
        for (tool, binary, version, fixture_tool, file) in [
            (
                "subfinder_enum",
                "subfinder",
                "2.6.0",
                "subfinder",
                "hosts.jsonl",
            ),
            ("httpx_probe", "httpx", "1.6.0", "httpx", "hosts.jsonl"),
            ("nuclei_scan", "nuclei", "3.3.0", "nuclei", "findings.jsonl"),
        ] {
            let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(fixture_tool)
                .join(file);
            let body = format!("cat \"{}\"", fixture_path.display());
            let path = fake_binary(dir.path(), binary, version, &body);
            settings.binary_paths.insert(tool.into(), path);
        }
        // Fake gitleaks writing the report file named after -r.
        let gitleaks_fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gitleaks/report.json");
        let body = format!(
            "prev=\"\"; for a in \"$@\"; do if [ \"$prev\" = \"-r\" ]; then cp \"{}\" \"$a\"; fi; prev=\"$a\"; done; exit 1",
            gitleaks_fixture.display()
        );
        let path = fake_binary(dir.path(), "gitleaks", "8.21.2", &body);
        settings.binary_paths.insert("gitleaks_scan".into(), path);
        // Too-old semgrep.
        let path = fake_binary(dir.path(), "semgrep", "0.9.0", "exit 0");
        settings.binary_paths.insert("semgrep_scan".into(), path);

        // Availability: semgrep too old => not advertised, not in available set.
        let registry = crate::registry::phase5_registry(&settings);
        assert!(registry.available_names().contains(&"httpx_probe"));
        assert!(!registry.available_names().contains(&"semgrep_scan"));
        let advertised: Vec<&str> = registry
            .advertised(Mode::BugBounty, rustysec_core::Autonomy::Assisted, true)
            .iter()
            .map(|s| s.name)
            .collect();
        assert!(advertised.contains(&"nuclei_scan"));
        assert!(!advertised.contains(&"semgrep_scan"));

        // No scope: network tools blocked before approval (even passive).
        let mut gate = gate_with(&settings, false, &root);
        let out = gate.process(
            "subfinder_enum",
            r#"{"domain":"example.com"}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Scope));

        // With scope: approval denied => blocked; approved => runs.
        let mut gate = gate_with(&settings, true, &root);
        let out = gate.process(
            "httpx_probe",
            r#"{"targets":["www.example.com"]}"#,
            &mut Deny,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::ApprovalDenied));
        let out = gate.process(
            "httpx_probe",
            r#"{"targets":["www.example.com","admin.example.com"]}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.error_code,
            Some(ErrorCode::Scope),
            "excluded target blocks whole call"
        );
        let out = gate.process(
            "httpx_probe",
            r#"{"targets":["www.example.com"]}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::envelope::Status::Ok,
            "{:?}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.counts.total, 2);

        // Nuclei custom profile = intrusive: pre-approval cannot cover it.
        let out = gate.process(
            "nuclei_scan",
            r#"{"targets":["www.example.com"],"profile":"custom"}"#,
            &mut Deny,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::ApprovalDenied));

        // Gitleaks local auto in assisted; secret absent from envelope.
        let out = gate.process("gitleaks_scan", r#"{"path":"."}"#, &mut Deny, 0);
        assert_eq!(out.envelope.status, crate::envelope::Status::Ok);
        assert!(!out.envelope.data.to_string().contains("synthetic-secret"));

        // Flag injection via target rejected at validation.
        let out = gate.process("httpx_probe", r#"{"targets":["-oJ"]}"#, &mut ApproveOnce, 0);
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Validation));

        // Argv snapshots: policy flags always injected.
        let argv_log = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        assert!(
            argv_log.contains("-rl 5"),
            "scope rate 300/min => 5/s: {argv_log}"
        );
        assert!(argv_log.contains("-follow-redirects=false"), "{argv_log}");
        assert!(argv_log.contains("--redact"), "{argv_log}");
    }

    #[cfg(unix)]
    #[test]
    fn nuclei_argv_governance_flags() {
        let dir = tempfile::tempdir().unwrap();
        let mut settings = ExternalSettings::default();
        let fixture_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nuclei/findings.jsonl");
        let path = fake_binary(
            dir.path(),
            "nuclei",
            "3.3.0",
            &format!("cat \"{}\"", fixture_path.display()),
        );
        settings.binary_paths.insert("nuclei_scan".into(), path);
        let mut gate = gate_with(&settings, true, dir.path());
        let out = gate.process(
            "nuclei_scan",
            r#"{"targets":["www.example.com"]}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.status, crate::envelope::Status::Ok);
        assert_eq!(out.envelope.counts.total, 2);
        let argv_log = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        for flag in [
            "-ni",
            "-or",
            "-ot",
            "-duc",
            "-etags",
            "dos,fuzz",
            "-tags",
            "-exclude-hosts",
            "admin.example.com",
            "-disable-redirects",
        ] {
            assert!(argv_log.contains(flag), "missing {flag}: {argv_log}");
        }
        assert!(!argv_log.contains("-update"), "no template download path");

        // Hunt profile: fast tag subset + technology slugs, rate
        // capped, short timeout, no retries; bad slugs rejected.
        let out = gate.process(
            "nuclei_scan",
            r#"{"targets":["www.example.com"],"profile":"hunt","technologies":["php","apache"]}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.status, crate::envelope::Status::Ok);
        let argv_log = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        for flag in [
            "exposure,misconfig,php,apache",
            "-timeout",
            "-retries",
            "-c 25",
        ] {
            assert!(
                argv_log.contains(flag),
                "hunt argv missing {flag}: {argv_log}"
            );
        }
        let last = argv_log.lines().last().unwrap_or("");
        assert!(
            !last.contains("cve,misconfig"),
            "hunt must not run the full CVE tag: {last}"
        );
        let out = gate.process(
            "nuclei_scan",
            r#"{"targets":["www.example.com"],"profile":"hunt","technologies":["php;rm"]}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Validation));
    }

    #[cfg(unix)]
    #[test]
    fn httpx_nuclei_port_targets_reach_target_file() {
        // DVWA lab regression: 127.0.0.1:8080 must reach httpx as a
        // host:port target (not bare host probing default ports), and
        // equivalent URL spelling canonicalizes to one probe.
        let dir = tempfile::tempdir().unwrap();
        let mut settings = ExternalSettings::default();
        for (tool, binary, version) in [
            ("httpx_probe", "httpx", "1.6.0"),
            ("nuclei_scan", "nuclei", "3.3.0"),
        ] {
            // Echo the -l target file into argv.log, emit one record.
            let body = format!(
                "prev=\"\"; for a in \"$@\"; do if [ \"$prev\" = \"-l\" ]; then cat \"$a\" >> \"{}/argv.log\"; fi; prev=\"$a\"; done; echo '{{\"url\":\"http://127.0.0.1:8080\",\"host\":\"127.0.0.1\",\"status_code\":302,\"template-id\":\"t\",\"info\":{{\"severity\":\"info\",\"name\":\"x\"}},\"host\":\"http://127.0.0.1:8080\"}}'",
                dir.path().display()
            );
            let path = fake_binary(dir.path(), binary, version, &body);
            settings.binary_paths.insert(tool.into(), path);
        }
        let registry: Registry = crate::registry::phase5_registry(&settings);
        let mut permissions = BTreeMap::new();
        permissions.insert("network-active".to_string(), "approval".to_string());
        let lab = NetworkScope::parse(
            "name=\"dvwa\"\nallowlist=[\"127.0.0.1:8080\",\"localhost:8080\"]\nrate_limit_per_target_per_minute=300\n",
        )
        .unwrap();
        let mut gate = PolicyGate::new(
            registry,
            GateConfig {
                mode: Mode::Lab,
                autonomy: rustysec_core::Autonomy::Assisted,
                permissions,
                roots: vec![dir.path().to_path_buf()],
                scope: Some(lab),
                require_scope_for_network_active: true,
                default_timeout: Duration::from_secs(120),
                max_timeout: Duration::from_secs(900),
                capture_cap_bytes: 16 * 1024 * 1024,
                rate_limit_per_target_per_minute: 600,
                rate_limit_global_per_minute: 6000,
                session_id: "sess_test".into(),
                preapproved_classes: vec![],
            },
            Box::new(MemoryAuditSink::default()),
            Box::new(MemoryAuditSink::default()),
        );
        // Bare host is out of the port-scoped lab scope.
        let out = gate.process(
            "httpx_probe",
            r#"{"targets":["127.0.0.1"]}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Scope));
        let out = gate.process(
            "httpx_probe",
            r#"{"targets":["127.0.0.1:8080","HTTP://127.0.0.1:8080/"]}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::envelope::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.counts.total, 1);
        let out = gate.process(
            "nuclei_scan",
            r#"{"targets":["http://127.0.0.1:8080/"]}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.status, crate::envelope::Status::Ok);
        let argv_log = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        assert!(argv_log.contains("127.0.0.1:8080"), "{argv_log}");
        assert!(argv_log.contains("http://127.0.0.1:8080"), "{argv_log}");
        // Flag injection through a port target is still validation.
        let out = gate.process(
            "httpx_probe",
            r#"{"targets":["127.0.0.1:8080 -oJ"]}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.error_code, Some(ErrorCode::Validation));
    }
    #[cfg(unix)]
    #[test]
    fn httpx_nuclei_auth_header_file_injection_and_session_lost() {
        // DX-12/13: operator profile injected via 0600 header file;
        // value never in argv/envelope; login redirect = session-lost.
        let dir = tempfile::tempdir().unwrap();
        let mut settings = ExternalSettings::default();
        for (tool, binary, version) in [
            ("httpx_probe", "httpx", "1.6.0"),
            ("nuclei_scan", "nuclei", "3.3.0"),
        ] {
            let body = format!(
                "prev=\"\"; for a in \"$@\"; do if [ \"$prev\" = \"-H\" ]; then stat -c '%a' \"$a\" >> \"{}/argv.log\"; grep -c '^Cookie:' \"$a\" >> \"{}/argv.log\"; fi; prev=\"$a\"; done; echo '{{\"url\":\"https://www.example.com\",\"host\":\"www.example.com\",\"status_code\":302,\"location\":\"/login.php\",\"title\":\"Login PHPSESSID=synthetic-session-value-0001\",\"template-id\":\"t\",\"info\":{{\"severity\":\"info\",\"name\":\"x\"}},\"matched-at\":\"https://www.example.com\",\"host\":\"https://www.example.com\"}}'",
                dir.path().display(),
                dir.path().display()
            );
            let path = fake_binary(dir.path(), binary, version, &body);
            settings.binary_paths.insert(tool.into(), path);
        }
        let vault = crate::auth::AuthVault::new(dir.path());
        vault
            .add(
                "lab",
                "PHPSESSID=synthetic-session-value-0001; security=low",
                &scope().hash,
                &["www.example.com".into()],
                12,
                false,
                crate::cache::now_epoch_seconds(),
            )
            .unwrap();
        settings.auth = Some(std::sync::Arc::new(vault.load("lab").unwrap()));
        let mut gate = gate_with(&settings, true, dir.path());
        let out = gate.process(
            "httpx_probe",
            r#"{"targets":["www.example.com"]}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::envelope::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["auth"]["profile"], "lab");
        assert_eq!(out.envelope.data["auth"]["session_lost"], true);
        assert!(
            out.envelope
                .warnings
                .iter()
                .any(|w| w.contains("session-lost")),
            "{:?}",
            out.envelope.warnings
        );
        assert!(!out.envelope.data.to_string().contains("synthetic-session"));
        let out = gate.process(
            "nuclei_scan",
            r#"{"targets":["www.example.com"]}"#,
            &mut ApproveOnce,
            0,
        );
        assert_eq!(out.envelope.status, crate::envelope::Status::Ok);
        assert_eq!(out.envelope.data["auth"]["profile"], "lab");
        assert!(out.envelope.data["auth"].get("session_lost").is_none());
        let argv_log = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        assert!(argv_log.contains("-H "), "{argv_log}");
        assert_eq!(argv_log.matches("\n600\n").count(), 2, "{argv_log}");
        assert!(!argv_log.contains("synthetic-session"), "{argv_log}");
        // Normalized args carry the label only (approval/audit surface).
        let registry = crate::registry::phase5_registry(&settings);
        let prepared = registry
            .get("katana_crawl")
            .unwrap()
            .prepare(&serde_json::json!({"targets":["www.example.com"]}))
            .unwrap();
        assert!(
            prepared
                .normalized_args
                .to_string()
                .contains("\"auth_profile\":\"lab\"")
        );
        assert!(
            !prepared
                .normalized_args
                .to_string()
                .contains("synthetic-session")
        );
        assert!(prepared.cache_extra.iter().any(|e| e.starts_with("auth@")));
    }
}
