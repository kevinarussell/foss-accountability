use std::sync::Arc;

use serde::{Deserialize, Serialize};
#[cfg(feature = "neural")]
use tracing::{info, warn};

use crate::config::{ClassifierBackend, Config};
#[cfg(not(feature = "neural"))]
use crate::error::CoreError;
use crate::error::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Explicit,
    Gambling,
    Blocklist,
    WatchlistTrigger,
    Benign,
    Unknown,
}

impl EventCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Gambling => "gambling",
            Self::Blocklist => "blocklist",
            Self::WatchlistTrigger => "watchlist_trigger",
            Self::Benign => "benign",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "explicit" => Self::Explicit,
            "gambling" => Self::Gambling,
            "blocklist" => Self::Blocklist,
            "watchlist_trigger" => Self::WatchlistTrigger,
            "benign" => Self::Benign,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassificationInput {
    pub domain: String,
    pub title: String,
    pub snippet: String,
    pub matched_keywords: Vec<String>,
    pub on_watchlist: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassificationResult {
    pub category: EventCategory,
    pub confidence: f32,
    pub flagged: bool,
    /// Safe structured summary (never copies raw user text).
    pub summary: String,
}

/// Pluggable local Stage 2 classifier interface.
/// Implement this trait to drop in a neural embedding model, ONNX classifier, or local SLM.
pub trait Classifier: Send + Sync {
    fn name(&self) -> &'static str;
    fn classify(&self, input: &ClassificationInput, threshold: f32) -> ClassificationResult;
}

/// Builds the active Stage 2 classifier according to `[classifier] backend`.
pub fn build_classifier(config: &Config) -> Result<Arc<dyn Classifier>> {
    match config.classifier.backend {
        ClassifierBackend::Heuristic => Ok(Arc::new(ContextAwareScorer)),
        ClassifierBackend::Embedding => {
            #[cfg(feature = "neural")]
            {
                let model_dir = config.resolved_model_dir();
                let neural = crate::neural::SemanticEmbeddingClassifier::load(
                    &model_dir,
                    config.classifier.model_repo.clone(),
                    config.classifier.temperature,
                    &config.classifier.prototypes,
                )?;
                Ok(Arc::new(neural))
            }
            #[cfg(not(feature = "neural"))]
            {
                Err(CoreError::Classifier(
                    "binary compiled without `neural` feature".to_string(),
                ))
            }
        }
        ClassifierBackend::Auto => {
            #[cfg(feature = "neural")]
            {
                let model_dir = config.resolved_model_dir();
                if crate::neural::model_files_present(&model_dir) {
                    match crate::neural::SemanticEmbeddingClassifier::load(
                        &model_dir,
                        config.classifier.model_repo.clone(),
                        config.classifier.temperature,
                        &config.classifier.prototypes,
                    ) {
                        Ok(neural) => return Ok(Arc::new(neural)),
                        Err(e) => {
                            warn!(
                                error = %e,
                                "failed to load local neural model; falling back to heuristic scorer"
                            );
                        }
                    }
                } else {
                    info!(
                        model_dir = %model_dir.display(),
                        "local neural model not downloaded yet; using heuristic scorer (run `foss-accountability download-model` to enable neural classification)"
                    );
                }
            }
            Ok(Arc::new(ContextAwareScorer))
        }
    }
}

/// Built-in zero-dependency lightweight context-aware scorer for the POC.
/// Weighs explicit/gambling signals against benign educational, medical, news, or recovery context
/// so common false positives are filtered out before anything is logged.
#[derive(Debug, Default, Clone)]
pub struct ContextAwareScorer;

const EXPLICIT_HIGH_SIGNALS: &[&str] = &[
    "porn",
    "xxx",
    "onlyfans",
    "adult video",
    "camgirl",
    "erotica",
    "hentai",
    "nude video",
    "watch free porn",
    "live cams",
];

const EXPLICIT_MEDIUM_SIGNALS: &[&str] = &["nsfw", "explicit", "18+", "uncensored", "lewd"];

const GAMBLING_SIGNALS: &[&str] = &[
    "casino",
    "sportsbook",
    "online slots",
    "place your bet",
    "blackjack",
    "roulette",
    "parlay",
    "betting odds",
];

const BENIGN_CONTEXT_SIGNALS: &[&str] = &[
    "recovery",
    "addiction",
    "sobriety",
    "support group",
    "accountability",
    "therapy",
    "counseling",
    "quitting",
    "medical",
    "cancer",
    "research",
    "clinical",
    "wikipedia",
    "encyclopedia",
    "news",
    "journalism",
    "documentary",
    "legislation",
    "study",
    "prevention",
    "blocker",
    "filter",
];

impl Classifier for ContextAwareScorer {
    fn name(&self) -> &'static str {
        "context-aware-scorer-v1"
    }

    fn classify(&self, input: &ClassificationInput, threshold: f32) -> ClassificationResult {
        let domain_lower = input.domain.to_ascii_lowercase();
        let title_lower = input.title.to_ascii_lowercase();
        let combined = format!(
            "{} {} {}",
            domain_lower,
            title_lower,
            input.snippet.to_ascii_lowercase()
        );

        let mut explicit_score = 0.0_f32;
        let mut gambling_score = 0.0_f32;
        let mut benign_hits = 0usize;
        let mut signal_hits = 0usize;

        for term in EXPLICIT_HIGH_SIGNALS {
            if combined.contains(term) {
                explicit_score += 0.55;
                signal_hits += 1;
                if domain_lower.contains(term) || title_lower.contains(term) {
                    explicit_score += 0.20;
                }
            }
        }

        for term in EXPLICIT_MEDIUM_SIGNALS {
            if combined.contains(term) {
                explicit_score += 0.30;
                signal_hits += 1;
                if title_lower.contains(term) {
                    explicit_score += 0.10;
                }
            }
        }

        for term in GAMBLING_SIGNALS {
            if combined.contains(term) {
                gambling_score += 0.45;
                signal_hits += 1;
                if domain_lower.contains(term) || title_lower.contains(term) {
                    gambling_score += 0.15;
                }
            }
        }

        // Custom user Stage 1 keywords that weren't in the built-in lexicons still contribute.
        if signal_hits == 0 && !input.matched_keywords.is_empty() {
            explicit_score += (input.matched_keywords.len() as f32 * 0.35).min(0.75);
            signal_hits += input.matched_keywords.len();
        }

        for term in BENIGN_CONTEXT_SIGNALS {
            if combined.contains(term) {
                benign_hits += 1;
            }
        }

        // Small boost if the trigger occurred on a configured gray-area watchlist domain.
        let watchlist_boost = if input.on_watchlist && signal_hits > 0 {
            0.08
        } else {
            0.0
        };

        let (raw_category, mut raw_score) = if gambling_score > explicit_score {
            (EventCategory::Gambling, gambling_score + watchlist_boost)
        } else if explicit_score > 0.0 {
            (EventCategory::Explicit, explicit_score + watchlist_boost)
        } else {
            (EventCategory::Benign, 0.0)
        };

        // Benign context strongly dampens false positives (e.g., medical, news, recovery forums).
        if benign_hits > 0 {
            let damping = (benign_hits as f32 * 0.28).min(0.75);
            raw_score = (raw_score - damping).max(0.0);
        }

        let confidence = raw_score.clamp(0.0, 0.99);
        let flagged = confidence >= threshold;
        let category = if flagged {
            raw_category
        } else {
            EventCategory::Benign
        };

        let summary = format!(
            "scorer={} signals={} benign_context={} watchlist={}",
            self.name(),
            signal_hits,
            benign_hits,
            input.on_watchlist
        );

        ClassificationResult {
            category,
            confidence,
            flagged,
            summary,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_out_recovery_and_research_false_positives() {
        let scorer = ContextAwareScorer;
        let input = ClassificationInput {
            domain: "reddit.com".into(),
            title: "Porn addiction recovery support group check-in".into(),
            snippet: "Sharing therapy and accountability strategies for sobriety and quitting."
                .into(),
            matched_keywords: vec!["porn".into()],
            on_watchlist: true,
        };

        let result = scorer.classify(&input, 0.65);
        assert!(!result.flagged, "expected benign recovery post not to flag: {result:?}");
        assert_eq!(result.category, EventCategory::Benign);
    }

    #[test]
    fn flags_high_signal_explicit_content() {
        let scorer = ContextAwareScorer;
        let input = ClassificationInput {
            domain: "example.invalid".into(),
            title: "Watch free porn and explicit adult video".into(),
            snippet: "Uncensored NSFW xxx clips streaming now".into(),
            matched_keywords: vec!["porn".into(), "nsfw".into(), "xxx".into()],
            on_watchlist: false,
        };

        let result = scorer.classify(&input, 0.65);
        assert!(result.flagged, "expected explicit page to flag: {result:?}");
        assert_eq!(result.category, EventCategory::Explicit);
        assert!(result.confidence >= 0.80);
    }

    #[test]
    fn flags_gambling_content_as_gambling_category() {
        let scorer = ContextAwareScorer;
        let input = ClassificationInput {
            domain: "sportsbook-demo.test".into(),
            title: "Online casino and live sportsbook betting odds".into(),
            snippet: "Place your bet on tonight's parlay or play blackjack".into(),
            matched_keywords: vec!["casino".into(), "sportsbook".into()],
            on_watchlist: false,
        };

        let result = scorer.classify(&input, 0.65);
        assert!(result.flagged);
        assert_eq!(result.category, EventCategory::Gambling);
    }
}
