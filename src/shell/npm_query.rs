use super::fence::{ExecCtx, PathAccess};
use serde_json::Value;
use std::io::Read;
use std::path::Path;

/// Only an explicitly requested name and a validated version go into the
/// external query. Never send registry URLs, arbitrary lockfile fields or paths.
pub(super) fn query(ctx: &ExecCtx, cwd: &Path, name: &str, terms: &str) -> Result<String, String> {
    fn valid_part(s: &str) -> bool {
        !s.is_empty()
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    }
    let valid = match name.strip_prefix('@') {
        None => valid_part(name),
        Some(s) => s
            .split_once('/')
            .is_some_and(|(a, b)| valid_part(a) && valid_part(b)),
    };
    if !valid || name.len() > 214 {
        return Err("websearch: invalid npm package name".into());
    }
    const MAX: u64 = 16 * 1024 * 1024;
    let path = ctx.resolve_path(cwd, "package-lock.json", PathAccess::Read)?;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX + 1).read_to_end(&mut bytes))
        .map_err(|_| "websearch: cannot read package-lock.json in the working directory")?;
    if bytes.len() as u64 > MAX {
        return Err("websearch: package-lock.json exceeds 16 MiB".into());
    }
    let lock: Value =
        serde_json::from_slice(&bytes).map_err(|_| "websearch: invalid package-lock.json")?;
    let entry = if let Some(packages) = lock.get("packages") {
        packages.get(format!("node_modules/{name}"))
    } else {
        lock.get("dependencies").and_then(|deps| deps.get(name))
    }
    .ok_or("websearch: requested npm dependency is missing from the root lockfile")?;
    if entry
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|n| n != name)
    {
        return Err("websearch: npm aliases are not supported".into());
    }
    let version = entry
        .get("version")
        .and_then(Value::as_str)
        .filter(|v| valid_version(v))
        .ok_or("websearch: an exact npm version is required")?;
    Ok(format!("{name}@{version} documentation {terms}"))
}

fn valid_version(v: &str) -> bool {
    if v.len() > 128 {
        return false;
    }
    let identifiers = |s: &str| {
        s.split('.')
            .all(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
    };
    let (v, build) = v.split_once('+').map_or((v, None), |(a, b)| (a, Some(b)));
    let (core, pre) = v.split_once('-').map_or((v, None), |(a, b)| (a, Some(b)));
    core.split('.').count() == 3
        && core
            .split('.')
            .all(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        && pre.is_none_or(identifiers)
        && build.is_none_or(identifiers)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_cannot_inject_registry_or_arbitrary_query_terms() {
        for valid in ["1.2.3", "2.0.0-beta.1", "1.0.0+build.5"] {
            assert!(valid_version(valid));
        }
        for bad in [
            "file:../local",
            "^3.0.0",
            "3.0",
            "3.2.0 extra",
            "https://registry.invalid",
            "3.1.2-",
        ] {
            assert!(!valid_version(bad));
        }
    }
}
