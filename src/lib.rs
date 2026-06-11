#![forbid(unsafe_code)]
//! # kobold-attest
//!
//! Portable evidence attestations. It wraps KOBOLD evidence (a court / casefile) in the supply-chain
//! standards so it can travel and be consumed by existing tooling:
//!
//! - **in-toto statement** — a subject (the casefile, by sha256) + a predicate (the court's claims).
//! - **DSSE envelope** — the in-toto statement as a base64 payload, `signatures: []` (unsigned by default;
//!   signing is a separate, explicit step).
//! - **SARIF 2.1.0** — the court rendered as a rule, for code-scanning consumers.
//!
//! Composes [`kobold_courts`] for the casefile model. Part of the KOBOLD ecosystem (Apache-2.0).
//! Dependency rule: kobold-* MAY depend on gnucobol-rs; never the reverse.

use base64::Engine;
use kobold_courts::Casefile;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn sha256_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(64);
    for byte in Sha256::digest(b) {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

/// The canonical JSON bytes of a casefile (stable: serde_json default, sorted by struct order).
pub fn casefile_bytes(cf: &Casefile) -> Vec<u8> {
    serde_json::to_vec(cf).unwrap_or_default()
}

/// An in-toto Statement (v1) whose subject is the casefile and whose predicate carries the claims.
pub fn intoto_statement(cf: &Casefile) -> Value {
    let bytes = casefile_bytes(cf);
    json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": format!("casefile/{}", cf.case_id),
            "digest": { "sha256": sha256_hex(&bytes) }
        }],
        "predicateType": "https://kobold.dev/Casefile/v1",
        "predicate": {
            "case_id": cf.case_id,
            "kind": cf.kind,
            "positive_claims": cf.positive_claims,
            "negative_claims": cf.negative_claims,
            "negatives_ge_positives": cf.negatives_ge_positives,
            "readiness": cf.readiness
        }
    })
}

/// A DSSE envelope wrapping the in-toto statement. Unsigned by default (`signatures: []`).
pub fn dsse_envelope(statement: &Value) -> Value {
    let payload = serde_json::to_vec(statement).unwrap_or_default();
    json!({
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64::engine::general_purpose::STANDARD.encode(&payload),
        "signatures": []
    })
}

/// A SARIF 2.1.0 log rendering the court as a rule (one result per casefile, level note).
pub fn sarif(cf: &Casefile) -> Value {
    json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": { "driver": {
                "name": "kobold-attest",
                "rules": [{ "id": cf.case_id, "name": cf.kind,
                    "shortDescription": { "text": cf.positive_claims.join("; ") } }]
            }},
            "results": [{
                "ruleId": cf.case_id,
                "level": "note",
                "message": { "text": format!(
                    "{} positive / {} negative claims; negatives>=positives={}",
                    cf.positive_claims.len(), cf.negative_claims.len(), cf.negatives_ge_positives) }
            }]
        }]
    })
}

/// The full attestation bundle for one casefile.
#[derive(Debug, Clone)]
pub struct Attestation {
    pub intoto: Value,
    pub dsse: Value,
    pub sarif: Value,
}

impl Attestation {
    pub fn for_casefile(cf: &Casefile) -> Self {
        let intoto = intoto_statement(cf);
        let dsse = dsse_envelope(&intoto);
        let sarif = sarif(cf);
        Attestation { intoto, dsse, sarif }
    }
    /// Whether the DSSE envelope is signed (always false until an explicit signing step runs).
    pub fn is_signed(&self) -> bool {
        self.dsse
            .get("signatures")
            .and_then(|s| s.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kobold_courts::Court;

    fn sample() -> Casefile {
        Casefile::from_court(&Court {
            id: "GNURUST.2".into(),
            proven: "decodes the field bytes".into(),
            not_proven: "arithmetic; edited pictures; other dialects".into(),
            lie_prevented: "a decode is not execution".into(),
            readiness: 4,
            ..Default::default()
        })
    }

    #[test]
    fn intoto_subject_digest_is_the_casefile_sha() {
        let cf = sample();
        let st = intoto_statement(&cf);
        let want = sha256_hex(&casefile_bytes(&cf));
        assert_eq!(st["subject"][0]["digest"]["sha256"], want);
        assert_eq!(st["_type"], "https://in-toto.io/Statement/v1");
    }

    #[test]
    fn dsse_payload_round_trips_and_is_unsigned() {
        let cf = sample();
        let att = Attestation::for_casefile(&cf);
        assert!(!att.is_signed());
        let p = att.dsse["payload"].as_str().unwrap();
        let decoded = base64::engine::general_purpose::STANDARD.decode(p).unwrap();
        let back: Value = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(back["predicate"]["case_id"], "GNURUST.2");
    }

    #[test]
    fn sarif_has_the_court_rule() {
        let att = Attestation::for_casefile(&sample());
        assert_eq!(att.sarif["runs"][0]["tool"]["driver"]["rules"][0]["id"], "GNURUST.2");
        assert_eq!(att.sarif["version"], "2.1.0");
    }
}
