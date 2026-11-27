//! Secret Shield (cahier §5.2). Mirrors apps/api/src/analysis/secret-scanner.ts.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::{AddedLine, Secret};

struct Pattern {
    kind: &'static str,
    regex: Regex,
    severity: &'static str,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    let p = |kind, re: &str, severity| Pattern {
        kind,
        regex: Regex::new(re).unwrap(),
        severity,
    };
    vec![
        p("aws_access_key_id", r"\bAKIA[0-9A-Z]{16}\b", "critical"),
        p(
            "stripe_secret_key",
            r"\bsk_(live|test)_[0-9a-zA-Z]{16,}\b",
            "critical",
        ),
        p(
            "openai_api_key",
            r"\bsk-(proj-)?[A-Za-z0-9_-]{20,}\b",
            "critical",
        ),
        p(
            "anthropic_api_key",
            r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
            "critical",
        ),
        p(
            "github_token",
            r"\b(ghp|gho|ghs|ghu)_[0-9A-Za-z]{36}\b",
            "critical",
        ),
        p(
            "github_pat",
            r"\bgithub_pat_[0-9A-Za-z_]{40,}\b",
            "critical",
        ),
        p("gitlab_token", r"\bglpat-[0-9A-Za-z_-]{20,}\b", "critical"),
        p("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b", "high"),
        p("slack_token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b", "high"),
        p(
            "sendgrid_api_key",
            r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b",
            "high",
        ),
        p("twilio_api_key", r"\bSK[0-9a-fA-F]{32}\b", "high"),
        p(
            "jwt",
            r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            "high",
        ),
        p(
            "private_key",
            r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----",
            "critical",
        ),
        p(
            "postgres_url",
            r"\bpostgres(?:ql)?://[^\s:@]+:[^\s:@]+@[^\s/]+",
            "high",
        ),
        p("mysql_url", r"\bmysql://[^\s:@]+:[^\s:@]+@[^\s/]+", "high"),
        p(
            "mongodb_url",
            r"\bmongodb(?:\+srv)://[^\s:@]+:[^\s:@]+@[^\s/]+",
            "high",
        ),
        p(
            "redis_url",
            r"\bredis(?:s)?://[^\s/@]+:[^\s/@]+@[^\s/]+",
            "high",
        ),
    ]
});

/// "key = 'value'" where the name hints at a secret.
static GENERIC_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret)\b\s*[:=]\s*['"]([^'"]{8,})['"]"#,
    )
    .unwrap()
});

/// A connection string to the machine itself, a CI service container or a
/// reserved example domain carries throwaway test credentials.
pub fn is_local_database_url(url: &str) -> bool {
    let after_creds = url.split_once('@').map_or(url, |(_, rest)| rest);
    let host = after_creds
        .split(|c| c == ':' || c == '/' || c == '?')
        .next()
        .unwrap_or("")
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "0.0.0.0") {
        return true;
    }
    // Reserved names (RFC 2606 / 6761) can never be a real server.
    [
        "example.com",
        "example.org",
        "example.net",
        "example",
        "test",
        "invalid",
        "localhost",
    ]
    .iter()
    .any(|tld| host == *tld || host.ends_with(&format!(".{tld}")))
}

fn is_ignored_file(file: &str) -> bool {
    let normalized = file.replace('\\', "/").to_ascii_lowercase();
    let basename = normalized.rsplit('/').next().unwrap_or("");
    let ignored_dirs = [
        "docs",
        "documentation",
        "test",
        "tests",
        "__tests__",
        "fixtures",
        "fixture",
        "mocks",
        "__mocks__",
    ];
    normalized.ends_with(".md")
        || normalized
            .split('/')
            .any(|part| ignored_dirs.contains(&part))
        || [".test.", ".spec."]
            .iter()
            .any(|marker| basename.contains(marker))
        || [".env.example", ".env.sample", ".env.template"]
            .iter()
            .any(|suffix| basename.ends_with(suffix))
        || [".example.", ".sample.", ".template."]
            .iter()
            .any(|marker| basename.contains(marker))
}

fn is_placeholder(value: &str) -> bool {
    let normalized: String = value
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    matches!(
        normalized.as_str(),
        "changeme"
            | "changemeplease"
            | "yourkeyhere"
            | "yourapikeyhere"
            | "xxxx"
            | "dummy"
            | "sample"
            | "example"
            | "placeholder"
            | "todo"
            | "test"
            | "localhost"
            | "127001"
            | "base64example"
            | "akiaiosfodnn7example"
    ) || (normalized.len() >= 4 && normalized.chars().all(|c| c == 'x'))
}

/// Shannon entropy in bits per character.
pub fn shannon_entropy(s: &str) -> f64 {
    let chars: Vec<char> = s.chars().collect();
    if chars.is_empty() {
        return 0.0;
    }
    let mut freq: HashMap<char, usize> = HashMap::new();
    for c in &chars {
        *freq.entry(*c).or_default() += 1;
    }
    let n = chars.len() as f64;
    freq.values().fold(0.0, |h, &count| {
        let p = count as f64 / n;
        h - p * p.log2()
    })
}

pub fn mask(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return "****".into();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail} ({} chars)", chars.len())
}

pub fn scan(lines: &[AddedLine]) -> Vec<Secret> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for l in lines {
        if is_ignored_file(&l.file) {
            continue;
        }
        let location = format!("{}:{}", l.file, l.line);
        let mut has_specific_match = false;
        for p in PATTERNS.iter() {
            if let Some(m) = p.regex.find(&l.content) {
                has_specific_match = true;
                if is_placeholder(m.as_str())
                    || (matches!(
                        p.kind,
                        "postgres_url" | "mysql_url" | "mongodb_url" | "redis_url"
                    ) && is_local_database_url(m.as_str()))
                {
                    continue;
                }
                if seen.insert(format!("{}:{location}", p.kind)) {
                    out.push(Secret {
                        secret_type: p.kind.into(),
                        location: location.clone(),
                        masked_preview: mask(m.as_str()),
                        severity: p.severity,
                    });
                }
            }
        }
        if let Some(c) = (!has_specific_match)
            .then(|| GENERIC_ASSIGN.captures(&l.content))
            .flatten()
        {
            let value = &c[2];
            if !is_placeholder(value)
                && shannon_entropy(value) >= 3.5
                && value.chars().count() >= 12
                && seen.insert(format!("generic:{location}"))
            {
                out.push(Secret {
                    secret_type: format!("generic_{}", c[1].to_lowercase().replace(['_', '-'], "")),
                    location,
                    masked_preview: mask(value),
                    severity: "high",
                });
            }
        }
    }
    out
}
