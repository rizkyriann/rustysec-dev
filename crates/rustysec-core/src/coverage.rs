//! Coverage-ledger vocabulary shared by tools (parser signals),
//! storage (ledger + gap derivation), and CLI (Phase 11 Wave A).
//! Coverage is asset × vuln-class × auth-state; a cell is derived
//! from evidence-backed execution, never asserted by a model.

/// Canonical vuln classes for coverage cells. Intent proposals may
/// use other validated slugs; these are the classes the ledger
/// knows how to derive gaps for per asset kind.
pub const KNOWN_VULN_CLASSES: &[&str] = &[
    "xss",
    "sqli",
    "ssrf",
    "ssti",
    "idor",
    "csrf",
    "rce",
    "lfi",
    "open-redirect",
    "cors",
    "auth",
    "info-disclosure",
    "misconfig",
    "cve",
    "secrets",
    "subdomain-takeover",
    "race",
    "cache",
    "smuggling",
    "exposed-file",
];

/// Applicable coverage classes per asset kind (gap derivation).
/// Deliberately conservative: a gap means "not yet tested", never
/// "vulnerable"; tested-clean wording avoids "secure" claims.
pub fn applicable_vuln_classes(kind: &str) -> &'static [&'static str] {
    match kind {
        "endpoint" => &[
            "xss",
            "sqli",
            "ssrf",
            "ssti",
            "idor",
            "csrf",
            "open-redirect",
            "cors",
            "auth",
            "info-disclosure",
            "race",
            "cache",
            "smuggling",
        ],
        "parameter" => &["xss", "sqli", "ssrf", "ssti", "idor", "open-redirect"],
        "service" => &["cve", "misconfig", "info-disclosure"],
        "host" | "domain" | "subdomain" => &["subdomain-takeover", "misconfig", "info-disclosure"],
        "technology" | "package" => &["cve"],
        "file" => &["secrets", "info-disclosure"],
        _ => &[],
    }
}

/// Valid auth-state: `unauthenticated`, `authenticated`, or
/// `authenticated:<profile-label>` (label is operator-chosen,
/// never material).
pub fn valid_auth_state(s: &str) -> bool {
    if s == "unauthenticated" || s == "authenticated" {
        return true;
    }
    match s.strip_prefix("authenticated:") {
        Some(label) => {
            !label.is_empty()
                && label.len() <= 64
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        }
        None => false,
    }
}

/// Valid vuln-class slug (known classes plus operator extensions).
pub fn valid_vuln_class(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

// ---------------------------------------------------------- relevance
// Live-found (DVWA hunt verification): every endpoint — CSS, JS,
// README included — was multiplied by 13 classes × 2 auth-states,
// inflating the coverage denominator to 1,276 cells and making the
// planner propose idor/race/cache probes for static files. The
// functions below derive applicability from the asset itself:
// static assets carry no vuln-class cells, injection classes need
// parameters, idor needs an object reference, race needs a
// state-changing surface. Deterministic, zero tokens.

const STATIC_EXTENSIONS: &[&str] = &[
    "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "woff", "woff2", "ttf",
    "otf", "eot", "map", "mp4", "mp3", "wav", "pdf", "zip", "gz", "tar", "md", "txt", "xml", "rss",
    "atom", "bmp", "tif", "tiff",
];

fn path_of(canonical: &str) -> &str {
    let no_query = canonical.split(['?', '#']).next().unwrap_or(canonical);
    match no_query.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        },
        None => no_query,
    }
}

fn extension_of(canonical: &str) -> Option<String> {
    let path = path_of(canonical);
    let last = path.rsplit('/').next().unwrap_or("");
    last.rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .filter(|ext| !ext.is_empty() && ext.len() <= 8)
}

/// True for static content (styles, images, fonts, docs) that has
/// no testable vuln-class surface. JS is NOT static here: it gets
/// secrets/info-disclosure cells via js_analyze.
pub fn is_static_asset(canonical: &str) -> bool {
    match extension_of(canonical) {
        Some(ext) => STATIC_EXTENSIONS.contains(&ext.as_str()),
        None => {
            let path = path_of(canonical).to_ascii_lowercase();
            path.ends_with("/readme") || path.ends_with("/license") || path.ends_with("/robots")
        }
    }
}

pub fn is_js_asset(canonical: &str) -> bool {
    matches!(extension_of(canonical).as_deref(), Some("js" | "mjs"))
}

/// Query parameter names of an endpoint/parameter canonical.
/// Parameter assets are stored as `url#param` or `url?name=`.
fn param_names(canonical: &str) -> Vec<String> {
    let mut names = Vec::new();
    if let Some((_, query)) = canonical.split_once('?') {
        for pair in query.split('&') {
            let name = pair.split('=').next().unwrap_or("").trim();
            if !name.is_empty() {
                names.push(name.to_ascii_lowercase());
            }
        }
    }
    if let Some((_, frag)) = canonical.split_once('#')
        && !frag.is_empty()
        && !frag.contains('/')
    {
        names.push(frag.to_ascii_lowercase());
    }
    names
}

pub fn is_parameterized(kind: &str, canonical: &str) -> bool {
    kind == "parameter" || (kind == "endpoint" && canonical.contains('?'))
}

const ID_LIKE_PARAMS: &[&str] = &[
    "id",
    "uid",
    "user",
    "userid",
    "user_id",
    "account",
    "account_id",
    "order",
    "order_id",
    "invoice",
    "file",
    "file_id",
    "doc",
    "document",
    "record",
    "profile",
    "customer",
    "member",
    "ticket",
    "post",
    "page_id",
    "item",
    "object",
    "ref",
    "key",
    "uuid",
    "guid",
];

fn has_id_reference(canonical: &str) -> bool {
    if param_names(canonical)
        .iter()
        .any(|n| ID_LIKE_PARAMS.contains(&n.as_str()) || n.ends_with("_id"))
    {
        return true;
    }
    // Numeric or UUID path segment: /users/42, /orders/<uuid>.
    path_of(canonical).split('/').any(|seg| {
        (!seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()))
            || (seg.len() == 36 && seg.matches('-').count() == 4)
    })
}

const STATE_CHANGING_MARKERS: &[&str] = &[
    "login", "logout", "register", "signup", "password", "reset", "transfer", "payment",
    "checkout", "coupon", "redeem", "vote", "like", "follow", "upload", "delete", "update",
    "create", "edit", "settings", "profile", "admin", "order", "cart", "withdraw", "deposit",
    "claim", "apply", "submit", "approve", "invite",
];

fn is_state_changing(canonical: &str) -> bool {
    let lower = path_of(canonical).to_ascii_lowercase();
    STATE_CHANGING_MARKERS.iter().any(|m| lower.contains(m))
}

const AUTH_MARKERS: &[&str] = &[
    "login",
    "logout",
    "auth",
    "account",
    "profile",
    "admin",
    "dashboard",
    "settings",
    "user",
    "session",
    "token",
    "password",
    "register",
    "private",
    "internal",
    "api",
];

fn is_auth_surface(canonical: &str) -> bool {
    let lower = canonical.to_ascii_lowercase();
    AUTH_MARKERS.iter().any(|m| lower.contains(m))
}

const REDIRECT_PARAMS: &[&str] = &[
    "redirect",
    "return",
    "returnurl",
    "return_url",
    "next",
    "url",
    "goto",
    "dest",
    "destination",
    "continue",
    "callback",
    "target",
    "link",
    "out",
    "ref_url",
];

fn is_redirect_surface(canonical: &str) -> bool {
    param_names(canonical)
        .iter()
        .any(|n| REDIRECT_PARAMS.contains(&n.as_str()))
        || path_of(canonical).to_ascii_lowercase().contains("redirect")
}

/// Applicable vuln classes for one concrete asset (kind + canonical),
/// relevance-filtered. This is the denominator source for coverage
/// gaps and synthesis; `applicable_vuln_classes(kind)` remains the
/// coarse per-kind vocabulary.
pub fn applicable_classes_for(kind: &str, canonical: &str) -> Vec<&'static str> {
    match kind {
        "endpoint" | "parameter" => {
            if is_js_asset(canonical) {
                return vec!["secrets", "info-disclosure"];
            }
            if is_static_asset(canonical) {
                return Vec::new();
            }
            let parameterized = is_parameterized(kind, canonical);
            let mut classes: Vec<&'static str> = Vec::new();
            if parameterized {
                classes.extend(["xss", "sqli", "ssrf", "ssti"]);
                if is_redirect_surface(canonical) {
                    classes.push("open-redirect");
                }
            }
            if has_id_reference(canonical) {
                classes.push("idor");
            }
            if is_auth_surface(canonical) || is_state_changing(canonical) {
                classes.extend(["csrf", "auth"]);
            }
            if is_state_changing(canonical) {
                classes.push("race");
            }
            // Cache deception/poisoning needs an authenticated or
            // parameterized dynamic response; info-disclosure cells
            // only where disclosure is plausible (auth/API/param
            // surface) — host-level exposure is covered by the
            // service/host cells. Smuggling is service-level.
            if parameterized || is_auth_surface(canonical) {
                classes.push("cache");
                classes.push("info-disclosure");
            }
            classes
        }
        "service" => vec!["cve", "misconfig", "info-disclosure", "smuggling"],
        "host" | "domain" | "subdomain" => {
            vec!["subdomain-takeover", "misconfig", "info-disclosure"]
        }
        "technology" | "package" => vec!["cve"],
        "file" => vec!["secrets", "info-disclosure"],
        _ => Vec::new(),
    }
}

/// Whether one class is relevant for one concrete asset.
pub fn class_applicable(kind: &str, canonical: &str, class: &str) -> bool {
    applicable_classes_for(kind, canonical).contains(&class)
}

/// Auth-states that count in the coverage denominator for a class.
/// Both states only where auth changes the test (idor/csrf/auth/
/// race); other classes count once (unauthenticated) so the
/// denominator stays meaningful. Evidence recorded under an
/// authenticated state still satisfies the cell in gap derivation.
pub fn applicable_auth_states(class: &str) -> &'static [&'static str] {
    match class {
        "idor" | "csrf" | "auth" | "race" => &["unauthenticated", "authenticated"],
        _ => &["unauthenticated"],
    }
}

/// Applicable (class, auth-state) cells for one asset: the single
/// denominator definition shared by gaps, synthesis, benchmark.
pub fn applicable_cells(kind: &str, canonical: &str) -> Vec<(&'static str, &'static str)> {
    applicable_classes_for(kind, canonical)
        .into_iter()
        .flat_map(|class| {
            applicable_auth_states(class)
                .iter()
                .map(move |auth| (class, *auth))
        })
        .collect()
}

#[cfg(test)]
mod relevance_tests {
    use super::*;

    #[test]
    fn static_assets_have_no_cells() {
        for url in [
            "http://127.0.0.1:8080/dvwa/css/main.css",
            "http://h/logo.png",
            "http://h/README.md",
            "http://h/favicon.ico",
            "http://h/font.woff2",
        ] {
            assert!(is_static_asset(url), "{url}");
            assert!(applicable_cells("endpoint", url).is_empty(), "{url}");
        }
    }

    #[test]
    fn js_gets_secrets_cells_only() {
        let cells = applicable_classes_for("endpoint", "http://h/app.js?v=2");
        assert_eq!(cells, vec!["secrets", "info-disclosure"]);
    }

    #[test]
    fn parameterized_endpoint_gets_injection_classes() {
        let classes = applicable_classes_for(
            "endpoint",
            "http://127.0.0.1:8080/vulnerabilities/sqli/?id=1&Submit=Submit",
        );
        for expected in ["xss", "sqli", "ssrf", "ssti", "idor"] {
            assert!(classes.contains(&expected), "{expected} in {classes:?}");
        }
        assert!(!classes.contains(&"race"), "no race without state change");
        assert!(!classes.contains(&"smuggling"));
    }

    #[test]
    fn plain_endpoint_has_no_injection_or_idor() {
        let classes = applicable_classes_for("endpoint", "http://h/about");
        assert!(!classes.contains(&"xss"));
        assert!(!classes.contains(&"idor"));
        assert!(!classes.contains(&"race"));
        assert!(classes.is_empty(), "plain page: {classes:?}");
    }

    #[test]
    fn state_changing_auth_surface_gets_csrf_race_auth() {
        let classes = applicable_classes_for("endpoint", "http://h/login.php");
        for expected in ["csrf", "auth", "race"] {
            assert!(classes.contains(&expected), "{expected} in {classes:?}");
        }
        // Both auth-states count for auth-sensitive classes only.
        assert_eq!(applicable_auth_states("idor").len(), 2);
        assert_eq!(applicable_auth_states("xss").len(), 1);
    }

    #[test]
    fn numeric_path_segment_is_idor_surface() {
        assert!(class_applicable(
            "endpoint",
            "http://h/api/users/42",
            "idor"
        ));
        assert!(!class_applicable("endpoint", "http://h/api/users", "idor"));
    }
}
