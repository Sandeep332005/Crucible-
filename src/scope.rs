use regex::Regex;
use serde::Deserialize;
use std::fs;

#[derive(Deserialize, Default)]
struct Config {
    scope: Option<ScopeConfig>,
    origin: Option<OriginConfig>,
}

#[derive(Deserialize, Default)]
struct ScopeConfig {
    allowed: Vec<String>,
}

#[derive(Deserialize, Default)]
struct OriginConfig {
    markers: Vec<String>,
}

pub struct ScopeResult {
    pub allowed: bool,
    pub reason: String,
}

pub struct ScopePatterns {
    patterns: Vec<Regex>,
}

pub fn load_scope_config(config_path: &str) -> ScopePatterns {
    let config: Config = fs::read_to_string(config_path)
        .ok()
        .and_then(|s| toml::from_str(&s).ok())
        .unwrap_or_default();

    let patterns = config
        .scope
        .unwrap_or_default()
        .allowed
        .iter()
        .filter_map(|p| Regex::new(p).ok())
        .collect();

    ScopePatterns { patterns }
}

pub fn load_origin_markers(config_path: &str) -> Vec<String> {
    let config: Config = fs::read_to_string(config_path)
        .ok()
        .and_then(|s| toml::from_str(&s).ok())
        .unwrap_or_default();

    config
        .origin
        .unwrap_or_default()
        .markers
        .iter()
        .map(|s| s.to_lowercase())
        .collect()
}

pub fn check(scope: &ScopePatterns, url: &str) -> ScopeResult {
    if scope.patterns.is_empty() {
        return ScopeResult {
            allowed: false,
            reason: "no scope patterns configured".to_string(),
        };
    }

    for pattern in &scope.patterns {
        if pattern.is_match(url) {
            return ScopeResult {
                allowed: true,
                reason: format!("matched pattern: {}", pattern.as_str()),
            };
        }
    }

    ScopeResult {
        allowed: false,
        reason: "URL does not match any allowed scope pattern".to_string(),
    }
}
