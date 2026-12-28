use super::{fetch_url_internal, hide_logins, FetchOptions, SearchHit, SearchOptions};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::sync::{Arc, LazyLock};
use tokio::sync::Semaphore;

const MAX_WARMERS: usize = 4;
static CAPACITY: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(MAX_WARMERS)));

fn candidates(hits: &[SearchHit], count: usize) -> impl Iterator<Item = &str> {
    let mut seen = HashSet::new();
    hits.iter()
        .map(|hit| hit.url.as_str())
        .filter(move |url| {
            (url.starts_with("https://") || url.starts_with("http://"))
                && hide_logins(url) == *url
                && seen.insert(*url)
        })
        .take(count.min(MAX_WARMERS))
}

/// Best effort, only useful while the host runtime is alive. Never queue
/// unbounded jobs, never forward provider keys, never use direct-fetch policy.
pub(super) fn start(
    hits: &[SearchHit],
    opts: &SearchOptions,
    env: &HashMap<OsString, OsString>,
) -> usize {
    if opts.prefetch == 0 {
        return 0;
    }
    let routes: HashMap<_, _> = env
        .iter()
        .filter(|(key, _)| {
            matches!(
                key.to_string_lossy().to_ascii_uppercase().as_str(),
                "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY" | "FASTSH_SSRF_ALLOW_CIDRS"
            )
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut count = 0;
    for url in candidates(hits, opts.prefetch) {
        let Ok(permit) = CAPACITY.clone().try_acquire_owned() else {
            break;
        };
        let fetch = FetchOptions {
            url: url.into(),
            raw: false,
            fresh: false,
            keep_links: false,
            max_chars: Some(512),
            lines: None,
            find: None,
            section: None,
            query: None,
            timeout_ms: Some(opts.timeout_ms.unwrap_or(4000).min(4000)),
            out_file: None,
        };
        let env = routes.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = fetch_url_internal(fetch, false, false, None, Some(&env)).await;
        });
        count += 1;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unique_bounded_candidates_without_userinfo() {
        let hits: Vec<_> = [
            "file:///x",
            "https://u:p@a.invalid",
            "https://a.invalid",
            "https://a.invalid",
            "https://b.invalid",
            "https://c.invalid",
            "http://d.invalid",
            "https://e.invalid",
        ]
        .into_iter()
        .map(|url| SearchHit {
            url: url.into(),
            title: String::new(),
            snippet: String::new(),
        })
        .collect();
        assert_eq!(candidates(&hits, 0).count(), 0);
        assert_eq!(
            candidates(&hits, 20).collect::<Vec<_>>(),
            [
                "https://a.invalid",
                "https://b.invalid",
                "https://c.invalid",
                "http://d.invalid"
            ]
        );
    }
}
