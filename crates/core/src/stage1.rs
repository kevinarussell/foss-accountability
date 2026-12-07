use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use tracing::{info, warn};

use crate::config::Config;
use crate::domain::{DomainSet, normalize_domain};
use crate::error::Result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsDecision {
    Excluded,
    Blocked { matched_domain: String },
    Watchlist { matched_domain: String },
    KeywordHit { keywords: Vec<String> },
    Clean,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageDecision {
    Excluded,
    Blocked {
        matched_domain: String,
    },
    QueueForStage2 {
        matched_keywords: Vec<String>,
        on_watchlist: bool,
    },
    Clean,
}

/// Fast, deterministic Stage 1 filter.
/// Always checks the privacy exclusion gate first before any inspection.
pub struct Stage1Engine {
    exclusions: DomainSet,
    blocked: DomainSet,
    watchlist: DomainSet,
    keywords: Vec<String>,
    keyword_matcher: Option<AhoCorasick>,
}

impl Stage1Engine {
    pub fn from_config(config: &Config) -> Result<Self> {
        let mut exclusions = DomainSet::new();
        exclusions.extend(&config.privacy.excluded_domains);

        let mut blocked = DomainSet::new();
        blocked.extend(&config.filters.blocked_domains);
        for path in &config.filters.blocklist_files {
            if path.exists() {
                let added = blocked.load_file(path)?;
                info!(path = %path.display(), added, "loaded local blocklist file");
            } else {
                warn!(path = %path.display(), "configured blocklist file not found; skipping");
            }
        }

        let mut missing_sources = 0usize;
        for source in &config.filters.blocklist_sources {
            if !source.enabled {
                continue;
            }
            let cached_path = config.blocklist_cache_path(&source.name);
            if cached_path.exists() {
                let added = blocked.load_file(&cached_path)?;
                info!(
                    source = %source.name,
                    path = %cached_path.display(),
                    added,
                    "loaded cached community blocklist"
                );
            } else {
                missing_sources += 1;
            }
        }
        if missing_sources > 0 {
            info!(
                missing_sources,
                "some enabled community blocklists are not downloaded yet (run `foss-accountability update-lists`)"
            );
        }

        let mut watchlist = DomainSet::new();
        watchlist.extend(&config.filters.watchlist_domains);

        let keywords: Vec<String> = config
            .filters
            .trigger_keywords
            .iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();

        let keyword_matcher = if keywords.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(&keywords)?,
            )
        };

        Ok(Self {
            exclusions,
            blocked,
            watchlist,
            keywords,
            keyword_matcher,
        })
    }

    pub fn blocked_domains_sorted(&self) -> Vec<String> {
        self.blocked.sorted_domains()
    }

    pub fn excluded_domains_sorted(&self) -> Vec<String> {
        self.exclusions.sorted_domains()
    }

    pub fn watchlist_domains_sorted(&self) -> Vec<String> {
        self.watchlist.sorted_domains()
    }

    pub fn trigger_keywords(&self) -> &[String] {
        &self.keywords
    }

    pub fn excluded_count(&self) -> usize {
        self.exclusions.len()
    }

    pub fn blocked_count(&self) -> usize {
        self.blocked.len()
    }

    pub fn evaluate_dns(&self, raw_domain: &str) -> DnsDecision {
        let Some(domain) = normalize_domain(raw_domain) else {
            return DnsDecision::Clean;
        };

        // Privacy gate FIRST: excluded domains bypass all inspection and logging.
        if self.exclusions.contains_or_subdomain(&domain) {
            return DnsDecision::Excluded;
        }

        if let Some(matched_domain) = self.blocked.matched_domain(&domain) {
            return DnsDecision::Blocked { matched_domain };
        }

        let hits = self.find_keywords(&domain);
        if !hits.is_empty() {
            return DnsDecision::KeywordHit { keywords: hits };
        }

        if let Some(matched_domain) = self.watchlist.matched_domain(&domain) {
            return DnsDecision::Watchlist { matched_domain };
        }

        DnsDecision::Clean
    }

    pub fn evaluate_page(
        &self,
        raw_domain: &str,
        url: &str,
        title: &str,
        snippet: &str,
    ) -> PageDecision {
        let Some(domain) = normalize_domain(raw_domain) else {
            return PageDecision::Clean;
        };

        // Privacy gate FIRST: excluded domains are never inspected or queued.
        if self.exclusions.contains_or_subdomain(&domain) {
            return PageDecision::Excluded;
        }

        if let Some(matched_domain) = self.blocked.matched_domain(&domain) {
            return PageDecision::Blocked { matched_domain };
        }

        let on_watchlist = self.watchlist.contains_or_subdomain(&domain);
        let combined = format!("{domain}\n{url}\n{title}\n{snippet}");
        let matched_keywords = self.find_keywords(&combined);

        if !matched_keywords.is_empty() {
            return PageDecision::QueueForStage2 {
                matched_keywords,
                on_watchlist,
            };
        }

        PageDecision::Clean
    }

    fn find_keywords(&self, haystack: &str) -> Vec<String> {
        let Some(ref matcher) = self.keyword_matcher else {
            return Vec::new();
        };

        let mut matched = Vec::new();
        for mat in matcher.find_iter(haystack) {
            let kw = &self.keywords[mat.pattern().as_usize()];
            if !matched.contains(kw) {
                matched.push(kw.clone());
            }
        }
        matched
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusion_gate_overrides_blocklist_and_keywords() {
        let mut cfg = Config::default();
        cfg.filters.blocklist_sources.clear();
        cfg.privacy.excluded_domains = vec!["chase.com".into(), "private-docs.example".into()];
        cfg.filters.blocked_domains = vec!["chase.com".into()];
        cfg.filters.trigger_keywords = vec!["explicit".into()];

        let engine = Stage1Engine::from_config(&cfg).unwrap();

        assert_eq!(engine.evaluate_dns("secure.chase.com"), DnsDecision::Excluded);
        assert_eq!(
            engine.evaluate_page(
                "private-docs.example",
                "https://private-docs.example/notes",
                "explicit term inside private doc",
                "explicit content"
            ),
            PageDecision::Excluded
        );
    }

    #[test]
    fn stage1_queues_keyword_hits_for_stage2() {
        let mut cfg = Config::default();
        cfg.filters.blocklist_sources.clear();
        let engine = Stage1Engine::from_config(&cfg).unwrap();

        let decision = engine.evaluate_page(
            "reddit.com",
            "https://reddit.com/r/example",
            "NSFW discussion thread",
            "some text",
        );

        assert_eq!(
            decision,
            PageDecision::QueueForStage2 {
                matched_keywords: vec!["nsfw".to_string()],
                on_watchlist: true,
            }
        );
    }
}
