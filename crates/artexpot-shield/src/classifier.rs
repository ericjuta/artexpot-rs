//! Pure, deterministic URL canonicalizer and route classifier.
//!
//! Enforces strict real-route isolation (`RealRoutesNeverDiverted`):
//! - Public pages, write endpoints, `/.well-known/*`, and ingress-verified CDN
//!   bots (NEVER trusted via raw `User-Agent`) always pass straight through.
//! - Percent-encoded traversal (`%2e`, `%2f`, `%5c`), dot segments (`.` / `..`),
//!   and control characters are rejected before probe matching.

use crate::config::{ProbeMode, ShieldConfig};
use http::{HeaderMap, Method};
use percent_encoding::percent_decode_str;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RealRouteReason {
    VerifiedBot,
    WellKnown,
    WriteOrNonRead,
    InvalidOrTraversalPath,
    PublicRoute,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteDecision {
    PassReal(RealRouteReason),
    WatchSensor,
    HoneySourceMap,
    WatchBeacon,
    JourneyLead { subpath: String },
    DecoyProbe { canonical_path: String },
}

/// Canonicalize a raw request target path, rejecting traversal or control bytes.
pub fn canonicalize_path(raw_target: &str) -> Option<String> {
    let path_only = raw_target
        .split(['?', '#'])
        .next()
        .unwrap_or(raw_target);
    if !path_only.starts_with('/') {
        return None;
    }
    if path_only
        .bytes()
        .any(|b| b.is_ascii_control() || b == b'\\')
    {
        return None;
    }
    // Reject encoded traversal/slash/backslash/NUL before decoding
    let lower = path_only.to_ascii_lowercase();
    if lower.contains("%00")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
    {
        return None;
    }

    let decoded = percent_decode_str(path_only).decode_utf8().ok()?;
    if decoded
        .bytes()
        .any(|b| b.is_ascii_control() || b == b'\\')
    {
        return None;
    }

    // Collapse repeated slashes and reject any `.` or `..` path segment.
    let mut segments = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return None;
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        Some("/".to_string())
    } else {
        let mut out = String::with_capacity(decoded.len());
        for seg in segments {
            out.push('/');
            out.push_str(seg);
        }
        if decoded.ends_with('/') && out != "/" {
            out.push('/');
        }
        Some(out)
    }
}

/// Pure route classifier against a validated `ShieldConfig`.
pub struct RouteClassifier;

impl RouteClassifier {
    pub fn classify(
        cfg: &ShieldConfig,
        method: &Method,
        raw_path: &str,
        headers: &HeaderMap,
    ) -> RouteDecision {
        // 1. Trusted ingress verified-bot header (NEVER raw User-Agent)
        if let Some(ref hdr_name) = cfg.verified_bot_header
            && let Some(val) = headers.get(hdr_name.as_str()).and_then(|v| v.to_str().ok())
            && val.trim() == cfg.verified_bot_value
        {
            return RouteDecision::PassReal(RealRouteReason::VerifiedBot);
        }

        // 2. Canonicalize & reject traversal
        let Some(canonical) = canonicalize_path(raw_path) else {
            return RouteDecision::PassReal(RealRouteReason::InvalidOrTraversalPath);
        };

        // 3. /.well-known/* and /robots.txt are always real routes
        if canonical == "/.well-known"
            || canonical.starts_with("/.well-known/")
            || canonical == "/robots.txt"
        {
            return RouteDecision::PassReal(RealRouteReason::WellKnown);
        }

        // 4. Watch sensor beacon accepts POST only on exact beacon_path
        if *method == Method::POST && canonical == cfg.beacon_path {
            return RouteDecision::WatchBeacon;
        }

        // 5. All other non-GET/HEAD write methods never enter decoy sessions
        if *method != Method::GET && *method != Method::HEAD {
            return RouteDecision::PassReal(RealRouteReason::WriteOrNonRead);
        }

        // 6. Mode 1 Watch sensor JS and paired honey .js.map
        if canonical == cfg.sensor_path {
            return RouteDecision::WatchSensor;
        }
        if canonical == cfg.sensor_map_path {
            return RouteDecision::HoneySourceMap;
        }

        // 7. Edge decoy lead under journey_prefix/*
        if let Some(subpath) = canonical.strip_prefix(&cfg.journey_prefix)
            && !subpath.is_empty()
        {
            return RouteDecision::JourneyLead {
                subpath: subpath.to_string(),
            };
        }

        // 8. Attack-only probe_paths (Exact vs Path mode)
        for probe in &cfg.probe_paths {
            let matched = match cfg.probe_mode {
                ProbeMode::Exact => canonical == *probe,
                ProbeMode::Path => {
                    canonical == *probe
                        || canonical
                            .strip_prefix(probe.as_str())
                            .is_some_and(|rest| rest.starts_with('/'))
                }
            };
            if matched {
                return RouteDecision::DecoyProbe {
                    canonical_path: canonical,
                };
            }
        }

        RouteDecision::PassReal(RealRouteReason::PublicRoute)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn isolates_real_routes_well_known_writes_and_verified_bots() {
        let cfg = ShieldConfig::default();
        let empty = HeaderMap::new();

        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/", &empty),
            RouteDecision::PassReal(RealRouteReason::PublicRoute)
        );
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/pricing", &empty),
            RouteDecision::PassReal(RealRouteReason::PublicRoute)
        );
        assert_eq!(
            RouteClassifier::classify(
                &cfg,
                &Method::GET,
                "/.well-known/acme-challenge/token",
                &empty
            ),
            RouteDecision::PassReal(RealRouteReason::WellKnown)
        );
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::POST, "/.env", &empty),
            RouteDecision::PassReal(RealRouteReason::WriteOrNonRead)
        );

        // Raw User-Agent Googlebot is NOT trusted as a verified bot
        let mut fake_bot = HeaderMap::new();
        fake_bot.insert("user-agent", HeaderValue::from_static("Googlebot/2.1"));
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/.env", &fake_bot),
            RouteDecision::DecoyProbe {
                canonical_path: "/.env".into()
            }
        );

        // Configured ingress verified-bot header IS trusted
        let mut real_bot = HeaderMap::new();
        real_bot.insert("x-shield-verified-bot", HeaderValue::from_static("1"));
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/.env", &real_bot),
            RouteDecision::PassReal(RealRouteReason::VerifiedBot)
        );
    }

    #[test]
    fn canonicalization_rejects_traversal_and_enforces_exact_vs_path() {
        let mut cfg = ShieldConfig::default();
        let empty = HeaderMap::new();

        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/%2e%2e/.env", &empty),
            RouteDecision::PassReal(RealRouteReason::InvalidOrTraversalPath)
        );
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/foo/../.env", &empty),
            RouteDecision::PassReal(RealRouteReason::InvalidOrTraversalPath)
        );
        // Exact mode does not match subpaths
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/.env/extra", &empty),
            RouteDecision::PassReal(RealRouteReason::PublicRoute)
        );
        // Path mode matches subpaths cleanly
        cfg.probe_mode = ProbeMode::Path;
        assert_eq!(
            RouteClassifier::classify(&cfg, &Method::GET, "/.env/extra", &empty),
            RouteDecision::DecoyProbe {
                canonical_path: "/.env/extra".into()
            }
        );
    }
}
