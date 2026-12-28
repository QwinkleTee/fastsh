use super::{FetchResult, SearchHit};
use std::cmp::Reverse;
use std::collections::HashMap;

/// Page digests already contain query-ranked chunks. Use term coverage for a
/// stable cross-page order; keep exact ties in the original provider order.
pub(super) fn reorder(hits: &[SearchHit], pages: &mut [(usize, FetchResult)], query: &str) {
    let mut terms = crate::digest::query_terms(query);
    terms.truncate(32);
    pages.sort_by_cached_key(|(i, page)| {
        let title = hits[*i].title.to_lowercase();
        let body = page.stdout.to_lowercase();
        let score = terms
            .iter()
            .map(|term| usize::from(title.contains(term)) * 2 + usize::from(body.contains(term)))
            .sum::<usize>();
        (page.exit_code != 0, Reverse(score))
    });
    let mut seen = HashMap::<String, usize>::new();
    for (i, (_, page)) in pages.iter_mut().enumerate() {
        if page.exit_code != 0 {
            continue;
        }
        // Never cut fenced examples or fold whitespace in source listings.
        if page.stdout.contains("```") || page.stdout.contains("~~~") {
            continue;
        }
        page.stdout = page
            .stdout
            .split("\n\n")
            .map(|paragraph| {
                let key = paragraph.trim_end();
                if key.len() >= 96
                    && !key
                        .lines()
                        .any(|l| l.starts_with("    ") || l.starts_with('\t'))
                {
                    if let Some(&source) = seen.get(key) {
                        if source != i + 1 {
                            return format!("[same paragraph as source {source}]");
                        }
                    } else {
                        seen.insert(key.to_owned(), i + 1);
                    }
                }
                paragraph.to_owned()
            })
            .collect::<Vec<_>>()
            .join("\n\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn coverage_order_keeps_provenance_fences_and_failures() {
        let common = "共享文字 ".repeat(30);
        let hits: Vec<_> = ["a", "timeout retry", "code", "timeout retry"]
            .into_iter()
            .map(|title| SearchHit {
                title: title.into(),
                url: String::new(),
                snippet: String::new(),
            })
            .collect();
        let mut pages: Vec<_> = (0..4)
            .map(|i| {
                let mut page = super::super::fail_fetch(
                    std::time::Instant::now(),
                    String::new(),
                    i32::from(i == 3),
                    "fixture",
                );
                page.stdout = if i == 2 {
                    format!("~~~\n\n{common}\n\n~~~")
                } else {
                    common.clone()
                };
                (i, page)
            })
            .collect();
        reorder(&hits, &mut pages, "timeout retry");
        assert_eq!(pages.iter().map(|p| p.0).collect::<Vec<_>>(), [1, 0, 2, 3]);
        assert_eq!(pages[0].1.stdout, common);
        assert!(pages[1].1.stdout.contains("source 1"));
        assert!(pages[2].1.stdout.contains(&common));
        assert_eq!(pages[3].1.stdout, common);
    }
}
