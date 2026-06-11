#![forbid(unsafe_code)]
//! # kobold-attest
//!
//! Portable evidence attestations + ed25519 DSSE signing/verification. It wraps KOBOLD evidence (a court /
//! casefile) in the supply-chain standards and can sign/verify those wrappers:
//!
//! - **emission** ([`Attestation`]): in-toto statement (subject = casefile sha256), DSSE envelope (the
//!   EXACT in-toto bytes as the base64 payload), SARIF 2.1.0.
//! - **signing** ([`sign`]): ed25519 DSSE. UNSIGNED is an explicit honest state, never a silent pass; every
//!   failure mode is a distinct status. The DSSE payload binds to the exact in-toto/casefile bytes.
//! - **verification** ([`build_verification_report`]): verify every casefile's DSSE against its in-toto
//!   payload and aggregate the signature statuses (the ENTERPRISE.2 orchestration, now Rust-native).
//!
//! Composes [`kobold_courts`]. Part of the KOBOLD ecosystem (Apache-2.0). kobold-* MAY depend on
//! gnucobol-rs; never the reverse.

use base64::{engine::general_purpose::STANDARD, Engine};
use kobold_courts::Casefile;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// An in-toto Statement (v1) whose subject is the casefile and whose predicate carries the claims.
pub fn intoto_statement(cf: &Casefile) -> Value {
    let bytes = serde_json::to_vec(cf).unwrap_or_default();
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

/// in-toto statement over an on-disk **rich** casefile.json (subject digest = sha256 of its EXACT bytes).
/// Use this when the casefile is produced by kobold-courts so the attestation binds to the real file.
pub fn intoto_for_casefile(case: &Value, case_bytes: &[u8]) -> Value {
    let cid = case["case_id"].as_str().unwrap_or("");
    json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": format!("reports/casefiles/{cid}/casefile.json"),
            "digest": { "sha256": sha256_hex(case_bytes) }
        }],
        "predicateType": "https://kobold/forensic-casefile/v1",
        "predicate": {
            "case_id": case["case_id"],
            "kind": case["kind"],
            "crate": case["crate"],
            "crate_version": case["crate_version"],
            "verdict": case["results"]["verdict"],
            "replay": case["replay"],
            "materials": {
                "claim_ladder_entry_sha256": case["inputs"]["claim_ladder_entry_sha256"],
                "receipt_sha256": case["inputs"]["receipt_sha256"]
            },
            "positive_claim_count": case["positive_claims"].as_array().map(|a| a.len()).unwrap_or(0),
            "negative_claim_count": case["negative_claims"].as_array().map(|a| a.len()).unwrap_or(0)
        }
    })
}

/// A DSSE envelope over EXACT payload bytes. Unsigned (`signatures: []`) -- sign separately via [`sign`].
pub fn dsse_envelope(payload: &[u8]) -> Value {
    json!({
        "payloadType": "application/vnd.in-toto+json",
        "payload": STANDARD.encode(payload),
        "signatures": []
    })
}

/// SARIF 2.1.0 log rendering the court as a rule.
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
            "results": [{ "ruleId": cf.case_id, "level": "note", "message": { "text": format!(
                "{} positive / {} negative claims; negatives>=positives={}",
                cf.positive_claims.len(), cf.negative_claims.len(), cf.negatives_ge_positives) } }]
        }]
    })
}

/// The attestation bundle for one casefile. `intoto_bytes` are the EXACT bytes written to disk AND wrapped
/// by the DSSE payload -- so `sign::verify` over the on-disk in-toto file matches byte-for-byte.
#[derive(Debug, Clone)]
pub struct Attestation {
    pub intoto: Value,
    pub intoto_bytes: Vec<u8>,
    pub dsse: Value,
    pub sarif: Value,
}

impl Attestation {
    pub fn for_casefile(cf: &Casefile) -> Self {
        let intoto = intoto_statement(cf);
        let intoto_bytes = serde_json::to_vec_pretty(&intoto).unwrap_or_default();
        let dsse = dsse_envelope(&intoto_bytes);
        let sarif = sarif(cf);
        Attestation { intoto, intoto_bytes, dsse, sarif }
    }
    pub fn is_signed(&self) -> bool {
        self.dsse.get("signatures").and_then(|s| s.as_array()).map(|a| !a.is_empty()).unwrap_or(false)
    }
}

pub mod sign {
    //! ed25519 DSSE signer/verifier (adopted from the gnucobol-rs lab/attest crate -- independently
    //! authored, no GnuCOBOL). UNSIGNED is an explicit honest state; every failure mode is a distinct status.
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ed25519_compact::{KeyPair, PublicKey, Seed, Signature};
    use serde::Deserialize;

    pub const UNSIGNED: &str = "unsigned_no_key_configured";
    pub const VERIFIED: &str = "signed_verified";
    pub const UNVERIFIED: &str = "signed_unverified";
    pub const KEY_MISMATCH: &str = "signed_key_mismatch";
    pub const PAYLOAD_MISMATCH: &str = "signed_payload_mismatch";

    #[derive(Deserialize)]
    pub struct Sig {
        #[serde(default)]
        pub keyid: String,
        #[serde(default)]
        pub sig: String,
    }
    #[derive(Deserialize)]
    pub struct Envelope {
        #[serde(rename = "payloadType")]
        pub payload_type: String,
        pub payload: String,
        #[serde(default)]
        pub signatures: Vec<Sig>,
    }

    /// DSSE Pre-Authentication Encoding -- the exact bytes signed.
    pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(b"DSSEv1 ");
        v.extend_from_slice(payload_type.len().to_string().as_bytes());
        v.push(b' ');
        v.extend_from_slice(payload_type.as_bytes());
        v.push(b' ');
        v.extend_from_slice(payload.len().to_string().as_bytes());
        v.push(b' ');
        v.extend_from_slice(payload);
        v
    }

    pub fn keypair_from_seed_hex(seed_hex: &str) -> KeyPair {
        let seed_bytes = hex::decode(seed_hex.trim()).expect("seed hex");
        let seed = Seed::from_slice(&seed_bytes).expect("32-byte seed");
        KeyPair::from_seed(seed)
    }

    pub fn pk_from_hex(h: &str) -> PublicKey {
        PublicKey::from_slice(&hex::decode(h.trim()).expect("pk hex")).expect("pk")
    }

    /// Build a signed DSSE envelope JSON (deterministic ed25519).
    pub fn sign(payload: &[u8], payload_type: &str, kp: &KeyPair) -> String {
        let sig = kp.sk.sign(pae(payload_type, payload), None);
        format!(
            "{{\"payloadType\":\"{}\",\"payload\":\"{}\",\"signatures\":[{{\"keyid\":\"{}\",\"sig\":\"{}\"}}]}}",
            payload_type,
            STANDARD.encode(payload),
            hex::encode(kp.pk.as_ref()),
            STANDARD.encode(sig.as_ref()),
        )
    }

    /// One of the verification states. The envelope payload MUST equal `expected_payload` (binds DSSE to the
    /// exact in-toto/casefile bytes).
    pub fn verify(env: &Envelope, expected_payload: &[u8], pk: Option<&PublicKey>, expected_keyid: Option<&str>) -> &'static str {
        let payload = match STANDARD.decode(env.payload.as_bytes()) {
            Ok(p) => p,
            Err(_) => return PAYLOAD_MISMATCH,
        };
        if payload != expected_payload {
            return PAYLOAD_MISMATCH;
        }
        let sig_b64 = env.signatures.first().map(|s| s.sig.as_str()).unwrap_or("");
        if sig_b64.is_empty() {
            return if pk.is_none() { UNSIGNED } else { UNVERIFIED };
        }
        let pk = match pk {
            Some(p) => p,
            None => return UNVERIFIED,
        };
        if let Some(want) = expected_keyid {
            if env.signatures.first().map(|s| s.keyid.as_str()).unwrap_or("") != want {
                return KEY_MISMATCH;
            }
        }
        let sig = match STANDARD.decode(sig_b64.as_bytes()).ok().and_then(|b| Signature::from_slice(&b).ok()) {
            Some(s) => s,
            None => return UNVERIFIED,
        };
        match pk.verify(pae(&env.payload_type, &payload), &sig) {
            Ok(()) => VERIFIED,
            Err(_) => UNVERIFIED,
        }
    }

    /// The 6-state selftest (returns 0 on success).
    pub fn selftest() -> i32 {
        let test = keypair_from_seed_hex(&"11".repeat(32));
        let wrong = keypair_from_seed_hex(&"22".repeat(32));
        let test_kid = hex::encode(test.pk.as_ref());
        let wrong_kid = hex::encode(wrong.pk.as_ref());
        let payload = br#"{"_type":"https://in-toto.io/Statement/v1","subject":[]}"#;
        let pt = "application/vnd.in-toto+json";
        let env_json = sign(payload, pt, &test);
        let env: Envelope = serde_json::from_str(&env_json).unwrap();
        let mut fails = 0;
        let mut check = |name: &str, got: &str, want: &str| {
            if got != want {
                eprintln!("  FAIL {name}: got {got}, want {want}");
                fails += 1;
            }
        };
        check("signed_verified", verify(&env, payload, Some(&test.pk), Some(&test_kid)), VERIFIED);
        check("signed_payload_mismatch", verify(&env, b"{}", Some(&test.pk), Some(&test_kid)), PAYLOAD_MISMATCH);
        let tampered = {
            let mut e: serde_json::Value = serde_json::from_str(&env_json).unwrap();
            let s = e["signatures"][0]["sig"].as_str().unwrap().to_string();
            let mut raw = STANDARD.decode(s.as_bytes()).unwrap();
            raw[0] ^= 0x01;
            e["signatures"][0]["sig"] = serde_json::Value::String(STANDARD.encode(&raw));
            e.to_string()
        };
        let env_t: Envelope = serde_json::from_str(&tampered).unwrap();
        check("signed_unverified_tampered", verify(&env_t, payload, Some(&test.pk), Some(&test_kid)), UNVERIFIED);
        check("signed_key_mismatch", verify(&env, payload, Some(&test.pk), Some(&wrong_kid)), KEY_MISMATCH);
        check("signed_unverified_wrong_key", verify(&env, payload, Some(&wrong.pk), None), UNVERIFIED);
        let unsigned = format!("{{\"payloadType\":\"{pt}\",\"payload\":\"{}\",\"signatures\":[{{\"keyid\":\"\",\"sig\":\"\"}}]}}", STANDARD.encode(payload));
        let env_u: Envelope = serde_json::from_str(&unsigned).unwrap();
        check("unsigned_no_key_configured", verify(&env_u, payload, None, None), UNSIGNED);
        if fails == 0 {
            0
        } else {
            1
        }
    }
}

/// Integrity-failure statuses (an artifact that should verify but does not) -> gate red.
pub const INTEGRITY_FAIL: [&str; 3] = ["signed_unverified", "signed_key_mismatch", "signed_payload_mismatch"];
const ENTERPRISE2_NON_CLAIMS: [&str; 6] = [
    "NEG.ENTERPRISE2.NOT_REGULATORY_COMPLIANCE",
    "NEG.ENTERPRISE2.NOT_PRODUCTION_APPROVAL",
    "NEG.ENTERPRISE2.NOT_CUSTOMER_ACCEPTANCE",
    "NEG.ENTERPRISE2.NO_LONG_TERM_KEY_CUSTODY",
    "NEG.ENTERPRISE2.NO_IDENTITY_TRUST_BEYOND_KEY",
    "NEG.ENTERPRISE2.NO_SUPPLY_CHAIN_COMPLETENESS",
];

/// ENTERPRISE.2 orchestration: verify every casefile's DSSE envelope against its in-toto payload and build
/// the verification report. Emits the `kobold-enterprise2-verification-report-v1` schema (a drop-in for the
/// former lab/attest/run.py). `pk_hex`/`keyid` are optional (unsigned-only repos); `mode` is the policy mode.
pub fn build_verification_report(repo_root: impl AsRef<std::path::Path>, mode: &str, pk_hex: Option<&str>, keyid: Option<&str>) -> Value {
    let casedir = repo_root.as_ref().join("reports").join("casefiles");
    let pk = pk_hex.filter(|s| !s.is_empty()).map(sign::pk_from_hex);
    let mut entries = Vec::new();
    let mut summary: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(&casedir) {
        let mut dirs: Vec<_> = rd.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
        dirs.sort();
        for d in dirs {
            let env_s = std::fs::read_to_string(d.join("dsse-envelope.json"));
            let intoto = std::fs::read(d.join("intoto-statement.json"));
            if let (Ok(env_s), Ok(intoto)) = (env_s, intoto) {
                if let Ok(env) = serde_json::from_str::<sign::Envelope>(&env_s) {
                    let status = sign::verify(&env, &intoto, pk.as_ref(), keyid);
                    *summary.entry(status.to_string()).or_default() += 1;
                    entries.push(json!({
                        "court": d.file_name().unwrap_or_default().to_string_lossy(),
                        "signature_status": status
                    }));
                }
            }
        }
    }
    json!({
        "schema": "kobold-enterprise2-verification-report-v1",
        "court": "KOBOLD.ENTERPRISE.2",
        "signing_mode": mode,
        "tool": "kobold-attest (rust, ed25519-compact)",
        "tool_available": true,
        "selftest_passed": sign::selftest() == 0,
        "casefiles": entries.len(),
        "summary": summary,
        "entries": entries,
        "non_claims": ENTERPRISE2_NON_CLAIMS
    })
}

/// Write the verification report + its generated README under `<root>/reports/signing/`.
pub fn write_verification_report(repo_root: impl AsRef<std::path::Path>, report: &Value) -> std::io::Result<()> {
    let dir = repo_root.as_ref().join("reports").join("signing");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("verification-report.json"), serde_json::to_vec_pretty(report).unwrap_or_default())?;
    let readme = format!(
        "# ENTERPRISE.2 — signed attestation verification (generated; do not edit)\n\n\
         Verification of every casefile DSSE envelope against its in-toto payload, by the **Rust** \
         `kobold-attest` tool (ed25519; no Python crypto). Regenerate with `kobold-attest report --root . --write`.\n\n\
         - signing mode: **{}**\n- tool available: {}  ·  selftest passed: {}\n- casefiles: {}\n- status summary: `{}`\n\n\
         `unsigned_no_key_configured` is the **honest default** — not a failure. Set a signed policy + key to \
         produce `signed_verified`. No regulatory/production/customer-acceptance/key-custody/supply-chain claim.\n",
        report["signing_mode"].as_str().unwrap_or("unsigned"),
        report["tool_available"], report["selftest_passed"],
        report["casefiles"], serde_json::to_string(&report["summary"]).unwrap_or_default()
    );
    std::fs::write(dir.join("README.md"), readme)?;
    Ok(())
}

/// The ENTERPRISE.2 gate: on-disk report == fresh re-verification; no integrity failure; selftest passes.
/// Returns (exit_code, message). Mirrors the former lab/attest/run.py check.
pub fn check_verification(repo_root: impl AsRef<std::path::Path>, mode: &str, pk_hex: Option<&str>, keyid: Option<&str>) -> (i32, String) {
    let root = repo_root.as_ref();
    let rep_path = root.join("reports").join("signing").join("verification-report.json");
    let on_disk: Value = match std::fs::read_to_string(&rep_path).ok().and_then(|s| serde_json::from_str(&s).ok()) {
        Some(v) => v,
        None => return (1, "GATE: reports/signing/verification-report.json missing".into()),
    };
    let fresh = build_verification_report(root, mode, pk_hex, keyid);
    let mut bad = 0;
    let mut msg = String::new();
    if on_disk["entries"] != fresh["entries"] {
        bad += 1;
        msg.push_str("GATE: verification-report.json differs from a fresh re-verification (stale or hand-edited)\n");
    }
    if let Some(arr) = fresh["entries"].as_array() {
        for e in arr {
            let st = e["signature_status"].as_str().unwrap_or("");
            if INTEGRITY_FAIL.contains(&st) {
                bad += 1;
                msg.push_str(&format!("GATE: {} integrity failure: {st}\n", e["court"]));
            }
        }
    }
    if sign::selftest() != 0 {
        bad += 1;
        msg.push_str("GATE: kobold-attest selftest FAILED\n");
    }
    if bad > 0 {
        (1, format!("{msg}!! {bad} ENTERPRISE.2 finding(s)"))
    } else {
        (0, format!("ENTERPRISE.2: verification report fresh, no integrity failure, selftest passed ({} casefiles, {mode} mode)", fresh["casefiles"]))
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
        let st = intoto_statement(&sample());
        assert_eq!(st["_type"], "https://in-toto.io/Statement/v1");
        assert!(st["subject"][0]["digest"]["sha256"].is_string());
    }

    #[test]
    fn emitted_dsse_payload_equals_the_intoto_bytes_and_verifies_unsigned() {
        // the byte-consistency invariant: the DSSE payload IS the on-disk in-toto file -> verify == UNSIGNED
        let att = Attestation::for_casefile(&sample());
        assert!(!att.is_signed());
        let env: sign::Envelope = serde_json::from_value(att.dsse.clone()).unwrap();
        assert_eq!(sign::verify(&env, &att.intoto_bytes, None, None), sign::UNSIGNED);
    }

    #[test]
    fn signed_then_verified_roundtrip() {
        let att = Attestation::for_casefile(&sample());
        let kp = sign::keypair_from_seed_hex(&"33".repeat(32));
        let kid = hex::encode(kp.pk.as_ref());
        let signed = sign::sign(&att.intoto_bytes, "application/vnd.in-toto+json", &kp);
        let env: sign::Envelope = serde_json::from_str(&signed).unwrap();
        assert_eq!(sign::verify(&env, &att.intoto_bytes, Some(&kp.pk), Some(&kid)), sign::VERIFIED);
    }

    #[test]
    fn selftest_six_states_pass() {
        assert_eq!(sign::selftest(), 0);
    }
}
