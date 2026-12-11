//! Deterministic CVSS 3.1 base-score calculator (Phase 8, D8-10,
//! PRD §11.4: CVSS math is Rust code, never prose). Implements the
//! FIRST CVSS v3.1 specification base metrics and round-up.

use thiserror::Error;

#[derive(Debug, Error, PartialEq)]
pub enum CvssError {
    #[error("invalid CVSS vector: {0}")]
    Invalid(String),
}

/// Qualitative severity band for a base score (FIRST scale).
pub fn severity_band(score: f64) -> &'static str {
    if score <= 0.0 {
        "info"
    } else if score < 4.0 {
        "low"
    } else if score < 7.0 {
        "medium"
    } else if score < 9.0 {
        "high"
    } else {
        "critical"
    }
}

fn round_up(input: f64) -> f64 {
    // FIRST v3.1 Appendix A round-up with 5-decimal precision.
    let int_input = (input * 100_000.0).round() as i64;
    if int_input % 10_000 == 0 {
        int_input as f64 / 100_000.0
    } else {
        ((int_input / 10_000) + 1) as f64 / 10.0
    }
}

/// Parse a CVSS:3.1 base vector and compute its base score.
/// Only base metrics are accepted; temporal/environmental metrics
/// are rejected rather than silently ignored.
pub fn base_score(vector: &str) -> Result<f64, CvssError> {
    let invalid = |m: &str| CvssError::Invalid(format!("{m} in '{vector}'"));
    let rest = vector
        .strip_prefix("CVSS:3.1/")
        .ok_or_else(|| invalid("expected CVSS:3.1/ prefix (CVSS 4.0 deferred, D8-10)"))?;
    let mut av = None;
    let mut ac = None;
    let mut pr = None;
    let mut ui = None;
    let mut scope_changed = None;
    let mut c = None;
    let mut i = None;
    let mut a = None;
    for part in rest.split('/') {
        let (k, v) = part
            .split_once(':')
            .ok_or_else(|| invalid("malformed metric"))?;
        let slot = match k {
            "AV" => &mut av,
            "AC" => &mut ac,
            "PR" => &mut pr,
            "UI" => &mut ui,
            "S" => &mut scope_changed,
            "C" => &mut c,
            "I" => &mut i,
            "A" => &mut a,
            other => return Err(invalid(&format!("unsupported metric {other}"))),
        };
        if slot.is_some() {
            return Err(invalid(&format!("duplicate metric {k}")));
        }
        *slot = Some(v);
    }
    let av = match av {
        Some("N") => 0.85,
        Some("A") => 0.62,
        Some("L") => 0.55,
        Some("P") => 0.2,
        _ => return Err(invalid("AV must be N|A|L|P")),
    };
    let ac = match ac {
        Some("L") => 0.77,
        Some("H") => 0.44,
        _ => return Err(invalid("AC must be L|H")),
    };
    let scope_changed = match scope_changed {
        Some("U") => false,
        Some("C") => true,
        _ => return Err(invalid("S must be U|C")),
    };
    let pr = match (pr, scope_changed) {
        (Some("N"), _) => 0.85,
        (Some("L"), false) => 0.62,
        (Some("L"), true) => 0.68,
        (Some("H"), false) => 0.27,
        (Some("H"), true) => 0.5,
        _ => return Err(invalid("PR must be N|L|H")),
    };
    let ui = match ui {
        Some("N") => 0.85,
        Some("R") => 0.62,
        _ => return Err(invalid("UI must be N|R")),
    };
    let impact = |v: Option<&str>, name: &str| -> Result<f64, CvssError> {
        match v {
            Some("H") => Ok(0.56),
            Some("L") => Ok(0.22),
            Some("N") => Ok(0.0),
            _ => Err(invalid(&format!("{name} must be H|L|N"))),
        }
    };
    let c = impact(c, "C")?;
    let i = impact(i, "I")?;
    let a = impact(a, "A")?;

    let iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));
    let impact_sub = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powf(15.0)
    } else {
        6.42 * iss
    };
    if impact_sub <= 0.0 {
        return Ok(0.0);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let score = if scope_changed {
        round_up((1.08 * (impact_sub + exploitability)).min(10.0))
    } else {
        round_up((impact_sub + exploitability).min(10.0))
    };
    Ok((score * 10.0).round() / 10.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_reference_vectors() {
        // FIRST CVSS 3.1 examples / well-known vectors.
        let cases = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
            ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
            ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
            ("CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 4.3),
        ];
        for (v, expected) in cases {
            assert_eq!(base_score(v).unwrap(), expected, "{v}");
        }
    }

    #[test]
    fn rejects_invalid_vectors() {
        for v in [
            "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:N/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F",
            "not-a-vector",
        ] {
            assert!(base_score(v).is_err(), "{v}");
        }
    }

    #[test]
    fn severity_bands() {
        assert_eq!(severity_band(0.0), "info");
        assert_eq!(severity_band(3.9), "low");
        assert_eq!(severity_band(4.0), "medium");
        assert_eq!(severity_band(7.0), "high");
        assert_eq!(severity_band(9.0), "critical");
    }
}
