//! Opt-in secret redaction and environment scrubbing for headless execution.
//!
//! Zero extra dependencies: scans UTF-8 text in a single pass with strict prefix/length
//! thresholds so ordinary code, identifiers, and hashes are left intact.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsString;

pub const REDACTED: &str = "[REDACTED]";

/// Checks whether `FASTSH_REDACT` is set to a truthy value (`1`, `true`, `yes`).
pub fn env_redact_enabled() -> bool {
    std::env::var("FASTSH_REDACT")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Checks whether `FASTSH_ENV_SCRUB` is set to a truthy value (`1`, `true`, `yes`).
pub fn env_scrub_enabled() -> bool {
    std::env::var("FASTSH_ENV_SCRUB")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

/// Redacts high-confidence secrets from `input` without allocating when nothing matches.
pub fn redact_secrets(input: &str) -> Cow<'_, str> {
    if input.is_empty() {
        return Cow::Borrowed(input);
    }
    let mut current = redact_pem_blocks(input);
    for pass in [redact_auth_and_urls, redact_kv_assignments, redact_token_prefixes] {
        let next = match pass(&current) {
            Cow::Borrowed(_) => continue,
            Cow::Owned(s) => s,
        };
        current = Cow::Owned(next);
    }
    current
}

fn redact_pem_blocks(input: &str) -> Cow<'_, str> {
    const BEGIN: &str = "-----BEGIN ";
    const PRIV: &str = "PRIVATE KEY-----";
    if !input.contains(BEGIN) || !input.contains(PRIV) {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    let mut changed = false;
    while let Some(pos) = rest.find(BEGIN) {
        out.push_str(&rest[..pos]);
        let after_begin = &rest[pos..];
        let Some(header_end) = after_begin[BEGIN.len()..]
            .find("-----")
            .map(|i| BEGIN.len() + i + 5)
        else {
            out.push_str(after_begin);
            rest = "";
            break;
        };
        let header = &after_begin[..header_end];
        if !header.contains("PRIVATE KEY") {
            out.push_str(header);
            rest = &after_begin[header_end..];
            continue;
        }
        let body = &after_begin[header_end..];
        if let Some(end_idx) = body.find("-----END ") {
            let after_end_kw = &body[end_idx..];
            let end_line_len = after_end_kw[9..]
                .find("-----")
                .map(|i| 9 + i + 5)
                .unwrap_or(after_end_kw.len());
            out.push_str(REDACTED);
            changed = true;
            rest = &after_end_kw[end_line_len..];
        } else {
            // Unclosed PEM private key block: redact to end of input.
            out.push_str(REDACTED);
            changed = true;
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(input)
    }
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn redact_auth_and_urls(input: &str) -> Cow<'_, str> {
    let mut out = String::new();
    let mut changed = false;
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut last = 0usize;

    while i < bytes.len() {
        // Authorization: Bearer <tok> / Basic <tok>
        if i + 7 < bytes.len() {
            let tail = &bytes[i..];
            let scheme = if starts_with_ignore_ascii_case(tail, b"bearer ") {
                Some(7usize)
            } else if starts_with_ignore_ascii_case(tail, b"basic ")
                && i > 0
                && ends_with_auth_header(&bytes[..i])
            {
                Some(6usize)
            } else {
                None
            };
            if let Some(slen) = scheme {
                let prev_ok = i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b':' | b'"' | b'\'');
                if prev_ok {
                    let val_start = i + slen;
                    let mut val_end = val_start;
                    while val_end < bytes.len() && is_token_char(bytes[val_end]) {
                        val_end += 1;
                    }
                    let token = &input[val_start..val_end];
                    if token.len() >= 12 && token != REDACTED {
                        if !changed {
                            out.reserve(input.len());
                            changed = true;
                        }
                        out.push_str(&input[last..val_start]);
                        out.push_str(REDACTED);
                        last = val_end;
                        i = val_end;
                        continue;
                    }
                }
            }
        }
        // URL user:password@host credentials
        if bytes[i] == b':' && i + 2 < bytes.len() && bytes[i + 1] == b'/' && bytes[i + 2] == b'/' {
            let auth_start = i + 3;
            let mut scan = auth_start;
            let mut colon_pos = None;
            let mut at_pos = None;
            while scan < bytes.len() {
                match bytes[scan] {
                    b'@' => {
                        at_pos = Some(scan);
                        break;
                    }
                    b':' if colon_pos.is_none() => colon_pos = Some(scan),
                    b'/' | b'?' | b'#' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' => break,
                    _ => {}
                }
                scan += 1;
            }
            if let (Some(col), Some(at)) = (colon_pos, at_pos) {
                let pass = &input[col + 1..at];
                if !pass.is_empty() && pass != REDACTED {
                    if !changed {
                        out.reserve(input.len());
                        changed = true;
                    }
                    out.push_str(&input[last..col + 1]);
                    out.push_str(REDACTED);
                    last = at;
                    i = at + 1;
                    continue;
                }
            }
        }
        i += 1;
    }

    if !changed {
        return Cow::Borrowed(input);
    }
    out.push_str(&input[last..]);
    Cow::Owned(out)
}

fn starts_with_ignore_ascii_case(bytes: &[u8], prefix: &[u8]) -> bool {
    bytes.len() >= prefix.len() && bytes[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn ends_with_auth_header(bytes: &[u8]) -> bool {
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    let header = b"authorization:";
    end >= header.len() && bytes[end - header.len()..end].eq_ignore_ascii_case(header)
}

const KV_SENSITIVE_SUFFIXES: &[&str] = &[
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "API_KEY",
    "APIKEY",
    "ACCESS_KEY",
    "PRIVATE_KEY",
    "AUTH_TOKEN",
    "ACCESS_TOKEN",
    "REFRESH_TOKEN",
    "SESSION_TOKEN",
    "CLIENT_SECRET",
    "GITHUB_TOKEN",
    "GH_TOKEN",
];

fn is_sensitive_key_name(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    KV_SENSITIVE_SUFFIXES.iter().any(|s| {
        up == *s || up.ends_with(&format!("_{s}")) || up.ends_with(&format!("-{s}"))
    })
}

fn redact_kv_assignments(input: &str) -> Cow<'_, str> {
    let mut out = String::new();
    let mut changed = false;
    let mut offset = 0usize;

    for chunk in input.split_inclusive('\n') {
        let line_no_nl = chunk.strip_suffix('\n').unwrap_or(chunk);
        let nl = &chunk[line_no_nl.len()..];
        let trimmed_line = line_no_nl.strip_suffix('\r').unwrap_or(line_no_nl);
        let cr = &line_no_nl[trimmed_line.len()..];
        if let Some(redacted_line) = redact_kv_line(trimmed_line) {
            if !changed {
                out.reserve(input.len());
                out.push_str(&input[..offset]);
                changed = true;
            }
            out.push_str(&redacted_line);
            out.push_str(cr);
            out.push_str(nl);
        } else if changed {
            out.push_str(chunk);
        }
        offset += chunk.len();
    }

    if !changed {
        return Cow::Borrowed(input);
    }
    Cow::Owned(out)
}

fn redact_kv_line(line: &str) -> Option<String> {
    let sep_pos = line.find('=').or_else(|| {
        // Also handle simple `KEY: value` lines (YAML/headers) when the key looks sensitive.
        line.find(':').filter(|&p| line.as_bytes().get(p + 1) == Some(&b' '))
    })?;
    let key_part = line[..sep_pos].trim_end();
    // Extract the trailing identifier token on the left side (handles `export FOO_TOKEN=...`, JSON `"token":`).
    let key_token = key_part
        .trim_end_matches(['"', '\''])
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .next()?;
    if key_token.is_empty() || !is_sensitive_key_name(key_token) {
        return None;
    }
    let after_sep = &line[sep_pos + 1..];
    let ws_len = after_sep
        .bytes()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .count();
    let val_raw = &after_sep[ws_len..];
    let (quote, rest) = match val_raw.as_bytes().first().copied() {
        Some(q @ (b'"' | b'\'')) => (Some(q), &val_raw[1..]),
        _ => (None, val_raw),
    };
    let val_len = match quote {
        Some(q) => rest.find(q as char)?,
        None => rest
            .bytes()
            .take_while(|&b| !matches!(b, b' ' | b'\t' | b',' | b';' | b')' | b']' | b'}'))
            .count(),
    };
    let val = &rest[..val_len];
    // Skip short placeholders and already-redacted values.
    if val.len() < 8
        || val == REDACTED
        || val.starts_with('$')
        || val.starts_with("env:")
        || val.eq_ignore_ascii_case("true")
        || val.eq_ignore_ascii_case("false")
    {
        return None;
    }
    let val_start_abs = sep_pos + 1 + ws_len + usize::from(quote.is_some());
    let val_end_abs = val_start_abs + val_len;
    let mut replaced = String::with_capacity(line.len());
    replaced.push_str(&line[..val_start_abs]);
    replaced.push_str(REDACTED);
    replaced.push_str(&line[val_end_abs..]);
    Some(replaced)
}

/// `(prefix, minimum_total_length)` pairs for high-confidence provider secret formats.
const TOKEN_PREFIXES: &[(&str, usize)] = &[
    ("github_pat_", 30),
    ("ghp_", 24),
    ("gho_", 24),
    ("ghu_", 24),
    ("ghs_", 24),
    ("ghr_", 24),
    ("sk-ant-", 24),
    ("sk-proj-", 24),
    ("sk-", 24),
    ("AIza", 35),
    ("AKIA", 20),
    ("ASIA", 20),
    ("xoxb-", 24),
    ("xoxp-", 24),
    ("xoxa-", 24),
    ("xoxs-", 24),
    ("glpat-", 24),
    ("hf_", 24),
    ("npm_", 24),
];

fn is_secret_body_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn redact_token_prefixes(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let mut out = String::new();
    let mut changed = false;
    let mut last = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let prev_boundary = i == 0 || !is_secret_body_char(bytes[i - 1]);
        if prev_boundary {
            let mut matched_end = None;
            for &(prefix, min_len) in TOKEN_PREFIXES {
                if bytes[i..].starts_with(prefix.as_bytes()) {
                    let mut end = i + prefix.len();
                    while end < bytes.len() && is_secret_body_char(bytes[end]) {
                        end += 1;
                    }
                    let len = end - i;
                    // Require at least some digit or mixed-case entropy after `sk-` / `hf_` to avoid prose words.
                    let body = &bytes[i + prefix.len()..end];
                    let has_entropy = if matches!(prefix, "sk-" | "hf_" | "npm_") {
                        body.iter().any(|b| b.is_ascii_digit())
                            || (body.iter().any(|b| b.is_ascii_uppercase())
                                && body.iter().any(|b| b.is_ascii_lowercase()))
                    } else {
                        true
                    };
                    if len >= min_len && has_entropy {
                        matched_end = Some(end);
                        break;
                    }
                }
            }
            if let Some(end) = matched_end {
                if !changed {
                    out.reserve(input.len());
                    changed = true;
                }
                out.push_str(&input[last..i]);
                out.push_str(REDACTED);
                last = end;
                i = end;
                continue;
            }
        }
        i += 1;
    }

    if !changed {
        return Cow::Borrowed(input);
    }
    out.push_str(&input[last..]);
    Cow::Owned(out)
}

/// Exact environment variable names stripped when `env_scrub` is enabled.
const SCRUB_ENV_EXACT: &[&str] = &[
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AZURE_CLIENT_SECRET",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "PYPI_TOKEN",
    "HF_TOKEN",
    "SLACK_TOKEN",
    "SLACK_BOT_TOKEN",
    "BRAVE_API_KEY",
    "TAVILY_API_KEY",
    "EXA_API_KEY",
    "KEENABLE_API_KEY",
];

/// Returns `true` when an environment variable name is likely to carry credentials.
pub fn is_secret_env_name(name: &str) -> bool {
    let up = name.to_ascii_uppercase();
    SCRUB_ENV_EXACT.contains(&up.as_str()) || is_sensitive_key_name(&up)
}

/// Removes sensitive environment variables (and any explicit `strip_keys`) from `env`.
pub fn scrub_env(env: &mut HashMap<OsString, OsString>, scrub_defaults: bool, strip_keys: &[String]) {
    if !scrub_defaults && strip_keys.is_empty() {
        return;
    }
    env.retain(|k, _| {
        let ks = k.to_string_lossy();
        if scrub_defaults && is_secret_env_name(&ks) {
            return false;
        }
        if strip_keys.iter().any(|s| ks.eq_ignore_ascii_case(s)) {
            return false;
        }
        true
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_known_provider_tokens_without_touching_normal_identifiers() {
        let gh = format!("ghp_{}", "aB12cD34eF56gH78iJ90kL12mN34oP56");
        let oai = format!("sk-proj-{}", "aB12cD34eF56gH78iJ90kL12");
        let aws = "AKIAIOSFODNN7EXAMPLE";
        let benign = "sk-some-very-long-kebab-case-identifier";
        let text = format!("gh={gh} oai={oai} aws={aws} benign={benign}");
        let out = redact_secrets(&text);
        assert!(!out.contains(&gh), "{out}");
        assert!(!out.contains(&oai), "{out}");
        assert!(!out.contains(aws), "{out}");
        assert!(out.contains(benign), "{out}");
        assert!(out.contains(REDACTED));
    }

    #[test]
    fn redacts_bearer_urls_kv_and_pem_blocks() {
        let sample = concat!(
            "Authorization: Bearer abcDEF1234567890xyz\n",
            "https://alice:hunter2secret@example.com/repo\n",
            "export GITHUB_TOKEN=supersecretvalue123\n",
            "OPENAI_API_KEY=\"not-a-real-key-99999\"\n",
            "API_KEY=$MY_VAR\n",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
        );
        let out = redact_secrets(sample);
        assert!(!out.contains("abcDEF1234567890xyz"), "{out}");
        assert!(!out.contains("hunter2secret"), "{out}");
        assert!(out.contains("https://alice:[REDACTED]@example.com/repo"), "{out}");
        assert!(!out.contains("supersecretvalue123"), "{out}");
        assert!(!out.contains("not-a-real-key-99999"), "{out}");
        assert!(out.contains("API_KEY=$MY_VAR"), "{out}");
        assert!(!out.contains("MIIEowIBAAKCAQEA"), "{out}");
    }

    #[test]
    fn clean_text_borrows_without_allocation() {
        let plain = "running 42 tests\ntest result: ok. 42 passed; 0 failed\n";
        assert!(matches!(redact_secrets(plain), Cow::Borrowed(_)));
    }

    #[test]
    fn redacts_safely_with_multibyte_utf8() {
        let gh = format!("ghp_{}", "aB12cD34eF56gH78iJ90kL12mN34oP56");
        let sample = format!(
            "αβγ — · 你好 🚀\nAuthorization: Bearer abcDEF1234567890xyz\n日本語 Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\nαhttps://u:pw12345@example.com/p\n{gh}·done\n"
        );
        let out = redact_secrets(&sample);
        assert!(out.contains("αβγ — · 你好 🚀"), "{out}");
        assert!(!out.contains("abcDEF1234567890xyz"), "{out}");
        assert!(!out.contains("QWxhZGRpbjpvcGVuIHNlc2FtZQ=="), "{out}");
        assert!(!out.contains("pw12345"), "{out}");
        assert!(!out.contains(&gh), "{out}");
        assert!(out.contains("·done"), "{out}");
    }

    #[test]
    fn scrub_env_removes_secrets_and_explicit_keys() {
        let mut env = HashMap::new();
        env.insert(OsString::from("PATH"), OsString::from("C:\\Windows"));
        env.insert(OsString::from("OPENAI_API_KEY"), OsString::from("sk-123"));
        env.insert(OsString::from("MY_CUSTOM_SECRET"), OsString::from("xyz"));
        env.insert(OsString::from("DROP_ME"), OsString::from("1"));
        scrub_env(&mut env, true, &[String::from("drop_me")]);
        assert!(env.contains_key(&OsString::from("PATH")));
        assert!(!env.contains_key(&OsString::from("OPENAI_API_KEY")));
        assert!(!env.contains_key(&OsString::from("MY_CUSTOM_SECRET")));
        assert!(!env.contains_key(&OsString::from("DROP_ME")));
    }
}
