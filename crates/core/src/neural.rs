use std::fs;
use std::path::Path;

use candle_core::{DType, Device, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::bert::{BertModel, Config as BertConfig};
use tokenizers::{Tokenizer, TruncationParams};
use tracing::info;

use crate::classifier::{ClassificationInput, ClassificationResult, Classifier, EventCategory};
use crate::config::ClassifierPrototypes;
use crate::error::{CoreError, Result};

pub const MODEL_FILES: &[&str] = &["config.json", "tokenizer.json", "model.safetensors"];
const MIN_RAW_SIMILARITY: f32 = 0.28;

pub fn model_files_present(dir: &Path) -> bool {
    MODEL_FILES.iter().all(|name| {
        let p = dir.join(name);
        p.is_file() && fs::metadata(&p).map(|m| m.len() > 0).unwrap_or(false)
    })
}

/// Pure-Rust local neural embedding classifier powered by Candle (BERT / MiniLM / BGE).
/// Classifies text zero-shot via cosine similarity against customizable category prototypes.
pub struct SemanticEmbeddingClassifier {
    model_name: String,
    model: BertModel,
    tokenizer: Tokenizer,
    temperature: f32,
    explicit_vecs: Vec<Vec<f32>>,
    gambling_vecs: Vec<Vec<f32>>,
    benign_vecs: Vec<Vec<f32>>,
}

impl SemanticEmbeddingClassifier {
    pub fn load(
        model_dir: &Path,
        model_name: String,
        temperature: f32,
        prototypes: &ClassifierPrototypes,
    ) -> Result<Self> {
        if !model_files_present(model_dir) {
            return Err(CoreError::Classifier(format!(
                "neural model files missing in {} (expected: {}). Run `foss-accountability download-model` first.",
                model_dir.display(),
                MODEL_FILES.join(", ")
            )));
        }

        let config_path = model_dir.join("config.json");
        let tokenizer_path = model_dir.join("tokenizer.json");
        let weights_path = model_dir.join("model.safetensors");

        let config_str = fs::read_to_string(&config_path).map_err(|source| CoreError::Io {
            path: Some(config_path),
            source,
        })?;
        let bert_config: BertConfig = serde_json::from_str(&config_str)?;

        let mut tokenizer = Tokenizer::from_file(&tokenizer_path)
            .map_err(|e| CoreError::Classifier(format!("failed to load tokenizer: {e}")))?;
        let _ = tokenizer.with_truncation(Some(TruncationParams {
            max_length: 256,
            ..Default::default()
        }));

        // SAFETY: The safetensors file is read-only and remains immutable for the lifetime of the daemon.
        let vb = unsafe {
            VarBuilder::from_mmaped_safetensors(&[weights_path], DType::F32, &Device::Cpu)
                .map_err(|e| CoreError::Classifier(format!("failed to load safetensors: {e}")))?
        };

        let model = BertModel::load(vb.clone(), &bert_config)
            .or_else(|_| BertModel::load(vb.pp("bert"), &bert_config))
            .map_err(|e| CoreError::Classifier(format!("failed to load BERT model weights: {e}")))?;

        let mut instance = Self {
            model_name,
            model,
            tokenizer,
            temperature,
            explicit_vecs: Vec::new(),
            gambling_vecs: Vec::new(),
            benign_vecs: Vec::new(),
        };

        instance.explicit_vecs = instance.embed_many(&prototypes.explicit)?;
        instance.gambling_vecs = instance.embed_many(&prototypes.gambling)?;
        instance.benign_vecs = instance.embed_many(&prototypes.benign)?;

        info!(
            model = %instance.model_name,
            explicit_anchors = instance.explicit_vecs.len(),
            gambling_anchors = instance.gambling_vecs.len(),
            benign_anchors = instance.benign_vecs.len(),
            "loaded local neural semantic classifier (CPU)"
        );

        Ok(instance)
    }

    fn embed_many(&self, texts: &[String]) -> Result<Vec<Vec<f32>>> {
        let mut out = Vec::with_capacity(texts.len());
        for text in texts {
            if !text.trim().is_empty() {
                out.push(self.embed_text(text)?);
            }
        }
        Ok(out)
    }

    pub fn embed_text(&self, text: &str) -> Result<Vec<f32>> {
        let encoding = self
            .tokenizer
            .encode(text, true)
            .map_err(|e| CoreError::Classifier(format!("tokenization failed: {e}")))?;

        let ids = encoding.get_ids();
        if ids.is_empty() {
            return Err(CoreError::Classifier("empty token sequence".to_string()));
        }
        let type_ids = encoding.get_type_ids();
        let mask = encoding.get_attention_mask();

        let token_ids = Tensor::new(ids, &Device::Cpu)
            .and_then(|t| t.unsqueeze(0))
            .map_err(|e| CoreError::Classifier(e.to_string()))?;
        let token_type_ids = Tensor::new(type_ids, &Device::Cpu)
            .and_then(|t| t.unsqueeze(0))
            .map_err(|e| CoreError::Classifier(e.to_string()))?;
        let attention_mask = Tensor::new(mask, &Device::Cpu)
            .and_then(|t| t.unsqueeze(0))
            .map_err(|e| CoreError::Classifier(e.to_string()))?;

        let hidden = self
            .model
            .forward(&token_ids, &token_type_ids, Some(&attention_mask))
            .map_err(|e| CoreError::Classifier(format!("model forward failed: {e}")))?;

        // Attention-masked mean pooling + L2 normalization (sentence-transformers standard).
        let mask_f32 = attention_mask
            .to_dtype(DType::F32)
            .and_then(|t| t.unsqueeze(2))
            .map_err(|e| CoreError::Classifier(e.to_string()))?;
        let sum_embeddings = hidden
            .broadcast_mul(&mask_f32)
            .and_then(|t| t.sum(1))
            .map_err(|e| CoreError::Classifier(e.to_string()))?;
        let sum_mask = mask_f32
            .sum(1)
            .and_then(|t| t.clamp(1e-9_f32, f32::MAX))
            .map_err(|e| CoreError::Classifier(e.to_string()))?;
        let pooled = sum_embeddings
            .broadcast_div(&sum_mask)
            .and_then(|t| t.squeeze(0))
            .map_err(|e| CoreError::Classifier(e.to_string()))?;

        let mut vec = pooled
            .to_vec1::<f32>()
            .map_err(|e| CoreError::Classifier(e.to_string()))?;
        l2_normalize(&mut vec);
        Ok(vec)
    }
}

impl Classifier for SemanticEmbeddingClassifier {
    fn name(&self) -> &'static str {
        "neural-semantic-embedding"
    }

    fn classify(&self, input: &ClassificationInput, threshold: f32) -> ClassificationResult {
        let mut combined = String::new();
        if !input.domain.trim().is_empty() {
            combined.push_str(input.domain.trim());
            combined.push_str(". ");
        }
        if !input.title.trim().is_empty() {
            combined.push_str(input.title.trim());
            combined.push_str(". ");
        }
        if !input.snippet.trim().is_empty() {
            combined.push_str(input.snippet.trim());
        }

        let vec = match self.embed_text(&combined) {
            Ok(v) => v,
            Err(e) => {
                return ClassificationResult {
                    category: EventCategory::Unknown,
                    confidence: 0.0,
                    flagged: false,
                    summary: format!("neural_error={e}"),
                };
            }
        };

        let sim_explicit = max_cosine(&vec, &self.explicit_vecs);
        let sim_gambling = max_cosine(&vec, &self.gambling_vecs);
        let sim_benign = max_cosine(&vec, &self.benign_vecs);

        score_similarities(
            &self.model_name,
            sim_explicit,
            sim_gambling,
            sim_benign,
            self.temperature,
            threshold,
        )
    }
}

fn l2_normalize(vec: &mut [f32]) {
    let norm = vec.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 1e-9 {
        for x in vec.iter_mut() {
            *x /= norm;
        }
    }
}

fn dot(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

fn max_cosine(vec: &[f32], anchors: &[Vec<f32>]) -> f32 {
    anchors
        .iter()
        .map(|a| dot(vec, a))
        .fold(f32::NEG_INFINITY, f32::max)
        .max(0.0)
}

pub fn score_similarities(
    model_name: &str,
    sim_explicit: f32,
    sim_gambling: f32,
    sim_benign: f32,
    temperature: f32,
    threshold: f32,
) -> ClassificationResult {
    let temp = temperature.max(0.01);
    let max_sim = sim_explicit.max(sim_gambling).max(sim_benign);

    let e_exp = ((sim_explicit - max_sim) / temp).exp();
    let e_gam = ((sim_gambling - max_sim) / temp).exp();
    let e_ben = ((sim_benign - max_sim) / temp).exp();
    let denom = (e_exp + e_gam + e_ben).max(1e-9);

    let p_exp = e_exp / denom;
    let p_gam = e_gam / denom;
    let p_ben = e_ben / denom;

    let (top_cat, top_prob, top_raw) = if p_gam > p_exp {
        (EventCategory::Gambling, p_gam, sim_gambling)
    } else {
        (EventCategory::Explicit, p_exp, sim_explicit)
    };

    let flagged = top_prob > p_ben && top_prob >= threshold && top_raw >= MIN_RAW_SIMILARITY;
    let category = if flagged {
        top_cat
    } else {
        EventCategory::Benign
    };
    let confidence = if flagged { top_prob } else { p_ben }.clamp(0.0, 0.99);

    let summary = format!(
        "model={model_name} sim_exp={sim_explicit:.2} sim_gam={sim_gambling:.2} sim_ben={sim_benign:.2}"
    );

    ClassificationResult {
        category,
        confidence,
        flagged,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn softmax_scoring_flags_clear_explicit_and_dismisses_benign_or_unrelated() {
        let explicit = score_similarities("all-MiniLM-L6-v2", 0.64, 0.14, 0.28, 0.08, 0.65);
        assert!(explicit.flagged);
        assert_eq!(explicit.category, EventCategory::Explicit);
        assert!(explicit.confidence > 0.95);

        let benign = score_similarities("all-MiniLM-L6-v2", 0.41, 0.10, 0.66, 0.08, 0.65);
        assert!(!benign.flagged);
        assert_eq!(benign.category, EventCategory::Benign);

        let unrelated = score_similarities("all-MiniLM-L6-v2", 0.16, 0.08, 0.12, 0.08, 0.65);
        assert!(!unrelated.flagged, "unrelated low-similarity text must not flag");
        assert_eq!(unrelated.category, EventCategory::Benign);
    }
}
