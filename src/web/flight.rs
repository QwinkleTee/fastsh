use super::{ProxyConfig, SsrfPolicy};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use tokio::sync::Mutex as AsyncMutex;

// Synchronize the *cache fill*, not the rendered output. Different callers
// may ask for different ranges, sections or output budgets of the same page.
#[derive(PartialEq, Eq, Hash)]
struct Key {
    url: String,
    raw: bool,
    policy: SsrfPolicy,
    proxy: ProxyConfig,
}

type Gate = Arc<AsyncMutex<()>>;
static ACTIVE: LazyLock<Mutex<HashMap<Arc<Key>, Gate>>> = LazyLock::new(Mutex::default);

pub(super) struct Flight {
    key: Arc<Key>,
    gate: Gate,
}

impl Flight {
    pub(super) fn register(url: &str, raw: bool, policy: SsrfPolicy, proxy: &ProxyConfig) -> Self {
        let key = Arc::new(Key {
            url: url.to_owned(),
            raw,
            policy,
            proxy: proxy.clone(),
        });
        let gate = ACTIVE.lock().entry(key.clone()).or_default().clone();
        Self { key, gate }
    }
    pub(super) async fn enter(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.gate.lock().await
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        let mut active = ACTIVE.lock();
        // The registry owns one reference. All waiters own one each, even
        // before they first poll, and cancellation drops their registration.
        if Arc::strong_count(&self.gate) == 2 {
            active.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancellation_releases_registration_and_routes_do_not_share() {
        let url = "https://flight.invalid/cancel";
        let cfg = ProxyConfig::default();
        let same = || Flight::register(url, false, SsrfPolicy::Strict, &cfg);
        let a = same();
        let key = a.key.clone();
        let lock = a.enter().await;
        let b = same();
        assert!(b.gate.try_lock().is_err());
        assert!(Flight::register(url, true, SsrfPolicy::Strict, &cfg)
            .gate
            .try_lock()
            .is_ok());
        assert!(Flight::register(url, false, SsrfPolicy::LoopbackOnly, &cfg)
            .gate
            .try_lock()
            .is_ok());
        let other = ProxyConfig {
            no_proxy: vec!["example.com".into()],
            ..Default::default()
        };
        assert!(Flight::register(url, false, SsrfPolicy::Strict, &other)
            .gate
            .try_lock()
            .is_ok());
        drop(b);
        drop(lock);
        drop(a);
        assert!(!ACTIVE.lock().contains_key(&key));
    }

    #[tokio::test]
    async fn overlapping_fetches_render_different_ranges_from_one_http_request() {
        use super::super::{fetch_url, FetchOptions};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/coalesce-{}.txt",
            listener.local_addr().unwrap(),
            std::process::id()
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = [0; 4096];
            let n = stream.read(&mut data).await.unwrap();
            assert!(n > 0);
            tokio::task::yield_now().await;
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nalpha\nbeta\n").await.unwrap();
        });
        let opts = |line| FetchOptions {
            url: url.clone(),
            raw: false,
            fresh: false,
            keep_links: false,
            max_chars: None,
            lines: Some((line, line)),
            find: None,
            section: None,
            query: None,
            timeout_ms: Some(4000),
            out_file: None,
        };
        let (a, b) = tokio::join!(fetch_url(opts(1)), fetch_url(opts(2)));
        assert_eq!(a.exit_code, 0, "{a:?}");
        assert_eq!(b.exit_code, 0, "{b:?}");
        assert_ne!(a.from_cache, b.from_cache);
        assert!(a.stdout.contains("alpha") && !a.stdout.contains("beta"));
        assert!(b.stdout.contains("beta") && !b.stdout.contains("alpha"));
        server.await.unwrap();
    }
}
