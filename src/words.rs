use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

struct Words {
    local: HashMap<String, String>,
    free: Vec<String>,
}

static TERMS: LazyLock<Mutex<Words>> = LazyLock::new(|| {
    let mut free = Vec::new();
    for a in 'A'..='Z' {
        for b in 'A'..='Z' {
            let code = format!("{a}{b}");
            if !matches!(code.as_str(), "SC" | "RC" | "SZ") {
                free.push(code);
            }
        }
    }
    Mutex::new(Words {
        local: HashMap::new(),
        free,
    })
});

fn boundary(b: u8) -> bool {
    b.is_ascii() && b != b'_' && !b.is_ascii_alphanumeric()
}

fn estimate(s: &str) -> usize {
    let b = s.as_bytes();
    1 + b
        .windows(2)
        .enumerate()
        .filter(|&(i, v)| {
            let (a, c) = (v[0], v[1]);
            (a.is_ascii_lowercase() && c.is_ascii_uppercase())
                || (a.is_ascii_uppercase()
                    && c.is_ascii_uppercase()
                    && b.get(i + 2).is_some_and(u8::is_ascii_lowercase))
                || (a.is_ascii_alphabetic() && c.is_ascii_digit())
                || (a == b'_' && c.is_ascii_alphanumeric())
        })
        .take(7)
        .count()
}

pub fn pack(s: &str) -> Option<String> {
    if s.len() < 96 || s.len() > 1_048_576 || s.contains("#w ") {
        return None;
    }
    let mut counts = HashMap::<&str, (usize, usize)>::new();
    let mut lit = HashSet::new();
    let mut pos = 0;
    for word in s.split(|c: char| c.is_ascii() && boundary(c as u8)) {
        if !word.is_empty() && word.len() <= 4 && word.is_ascii() {
            lit.insert(word.to_ascii_uppercase());
        }
        if (4..=64).contains(&word.len()) && word.is_ascii() {
            let (n, r) = counts.entry(word).or_default();
            *n += 1;
            if pos > 0 && matches!(s.as_bytes()[pos - 1], b'.' | b'(' | b'-') {
                *r += 1;
            }
        }
        pos += word.len() + 1;
    }
    let mut guard = TERMS.lock().ok()?;
    let db = &mut *guard;
    let mut candidates = Vec::new();
    for (&w, &(n, r)) in &counts {
        if n < 2
            || w.as_bytes()[0].is_ascii_digit()
            || (w.len() >= 8 && w.bytes().all(|b| b.is_ascii_hexdigit()))
            || w.as_bytes()
                .windows(7)
                .any(|v| v.iter().all(u8::is_ascii_digit))
        {
            continue;
        }
        let fixed = match w {
            "static_cast" => Some(("SC", 2)),
            "reinterpret_cast" => Some(("RC", 3)),
            "size_t" => Some(("SZ", 2)),
            _ => None,
        };
        let (code, cost) = if let Some(v) = fixed {
            v
        } else {
            let low = w.to_ascii_lowercase();
            if w.len() == 4
                || [
                    "passw",
                    "credential",
                    "secret",
                    "apikey",
                    "api_key",
                    "privatekey",
                    "cookie",
                    "bearer",
                    "token",
                ]
                .iter()
                .any(|k| low.contains(*k))
            {
                continue;
            }
            (
                db.local.get(w).map(String::as_str).unwrap_or(""),
                estimate(w),
            )
        };
        let penalty = if cost == 2 { r } else { 0 };
        let gain = ((cost - 1) * (n - 1)).saturating_sub(3 + penalty);
        let min = if cost >= 4 || w.len() >= 12 || fixed.is_some() {
            1
        } else {
            2
        };
        if gain >= min && (code.is_empty() || !lit.contains(&code.to_ascii_uppercase())) {
            candidates.push((std::cmp::Reverse(gain), w, code));
        }
    }
    candidates.sort_unstable();
    let mut free = db
        .free
        .iter()
        .map(String::as_str)
        .filter(|k| !lit.contains(&k.to_ascii_uppercase()));
    let mut codes = HashMap::new();
    let mut added = HashSet::new();
    let mut out = String::from("#w");
    let mut total = 0;
    for (std::cmp::Reverse(gain), word, code) in candidates {
        let k = if code.is_empty() {
            let Some(k) = free.next() else { continue };
            added.insert(k.to_owned());
            k
        } else {
            code
        };
        codes.insert(word, k);
        out.push(' ');
        out.push_str(k);
        out.push(' ');
        out.push_str(word);
        total += gain;
        if codes.len() == 32 {
            break;
        }
    }
    if total < 10 {
        return None;
    }
    out.push('\n');
    let mut start = 0;
    for (i, c) in s.char_indices() {
        if c.is_ascii() && boundary(c as u8) {
            let word = &s[start..i];
            out.push_str(codes.get(word).copied().unwrap_or(word));
            out.push(c);
            start = i + 1;
        }
    }
    let last = &s[start..];
    out.push_str(codes.get(last).copied().unwrap_or(last));
    if out.len() >= s.len() {
        return None;
    }
    if !added.is_empty() {
        let fresh: Vec<_> = codes
            .into_iter()
            .filter(|(_, k)| added.contains(*k))
            .map(|(word, k)| (word.to_owned(), k.to_owned()))
            .collect();
        db.free.retain(|k| !added.contains(k));
        db.local.extend(fresh);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverses_current_legend_without_replacing_literals() {
        let text = "AA aa SC static_cast longRepeatedNameWithParts 👋\n".repeat(30);
        let packed = pack(&text).unwrap();
        let (legend, body) = packed.split_once('\n').unwrap();
        let fields: Vec<_> = legend.split_whitespace().collect();
        assert_eq!(fields.len(), 3);
        assert_eq!(fields[0], "#w");
        assert_ne!(fields[1], "AA");
        assert_eq!(fields[2], "longRepeatedNameWithParts");
        assert_eq!(body.replace(fields[1], fields[2]), text);
        assert!(packed.len() < text.len() && pack(&packed).is_none());
    }

    #[test]
    fn skips_short_numeric_and_sensitive_identifiers() {
        assert!(pack("a short reply").is_none());
        assert!(
            pack(&"privateKeyWithParts 0123456789 uniqueTokenWithParts\n".repeat(24)).is_none()
        );
        assert!(pack(&"static_cast<int> ".repeat(40))
            .unwrap()
            .starts_with("#w SC static_cast\n"));
    }
}
