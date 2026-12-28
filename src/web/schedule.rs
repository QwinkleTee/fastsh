use super::FetchResult;
use futures::stream::{FuturesUnordered, StreamExt};
use std::future::Future;

/// Poll pages concurrently; never spawn them. Dropping the remaining futures
/// cancels this search's interest without leaking a detached download.
pub(super) async fn collect_pages<F>(
    pages: impl IntoIterator<Item = F>,
    first: Option<usize>,
) -> Vec<(usize, FetchResult)>
where
    F: Future<Output = FetchResult>,
{
    let mut pending: FuturesUnordered<_> = pages
        .into_iter()
        .enumerate()
        .map(|(i, page)| async move { (i, page.await) })
        .collect();
    let mut results = Vec::with_capacity(pending.len());
    let mut successes = 0;
    while let Some((index, page)) = pending.next().await {
        if page.exit_code == 0 && !page.stdout.trim().is_empty() {
            successes += 1;
        }
        results.push((index, page));
        if first.is_some_and(|n| successes >= n) {
            break;
        }
    }
    results.sort_unstable_by_key(|(index, _)| *index);
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn page(code: i32, text: &str) -> FetchResult {
        let mut p = super::super::fail_fetch(Instant::now(), String::new(), code, "fixture");
        p.stdout = text.into();
        p
    }

    #[tokio::test]
    async fn first_ignores_failures_and_blank_pages_without_waiting_on_pending() {
        let jobs = (0..4).map(|i| async move {
            match i {
                0 => page(1, "blocked"),
                1 => page(0, " "),
                2 => std::future::pending().await,
                _ => page(0, "done"),
            }
        });
        let result = tokio::time::timeout(Duration::from_secs(2), collect_pages(jobs, Some(1)))
            .await
            .expect("waited for the pending page");
        assert_eq!(result.iter().map(|p| p.0).collect::<Vec<_>>(), [0, 1, 3]);
    }

    #[tokio::test]
    async fn default_and_unreachable_threshold_keep_all_pages_in_provider_order() {
        for first in [None, Some(3)] {
            let jobs = (0..3).map(|i| async move {
                if i == 0 {
                    tokio::task::yield_now().await;
                }
                page(i % 2, &i.to_string())
            });
            let result = collect_pages(jobs, first).await;
            assert_eq!(
                result
                    .iter()
                    .map(|p| p.1.stdout.as_str())
                    .collect::<Vec<_>>(),
                ["0", "1", "2"]
            );
        }
    }
}
