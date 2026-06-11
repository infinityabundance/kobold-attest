//! kobold-attest CLI.
//!   kobold-attest emit --root <repo> --out <dir>   emit in-toto/DSSE/SARIF per court under <dir>
//!   kobold-attest verify --root <dir>              report attestation count + signed/unsigned status
use kobold_attest::Attestation;
use kobold_courts::CourtSet;
use std::path::Path;
use std::process::exit;

fn arg_after(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: kobold-attest <emit --root <repo> --out <dir> | verify --root <dir>>";
    if args.len() < 2 {
        eprintln!("{usage}");
        exit(2);
    }
    match args[1].as_str() {
        "emit" => {
            let root = arg_after(&args, "--root").unwrap_or_else(|| ".".into());
            let out = arg_after(&args, "--out").unwrap_or_else(|| "reports/attest".into());
            let cs = match CourtSet::load_root(&root) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("load error: {e}");
                    exit(2);
                }
            };
            let mut n = 0;
            for cf in cs.casefiles() {
                let att = Attestation::for_casefile(&cf);
                let dir = Path::new(&out).join(&cf.case_id);
                let _ = std::fs::create_dir_all(&dir);
                for (file, val) in [
                    ("intoto-statement.json", &att.intoto),
                    ("dsse-envelope.json", &att.dsse),
                    ("sarif.json", &att.sarif),
                ] {
                    let _ = std::fs::write(dir.join(file), serde_json::to_vec_pretty(val).unwrap_or_default());
                }
                n += 1;
            }
            println!("emitted attestations for {n} court(s) under {out} (unsigned)");
        }
        "verify" => {
            let root = arg_after(&args, "--root").unwrap_or_else(|| ".".into());
            let rd = match std::fs::read_dir(&root) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("read {root}: {e}");
                    exit(2);
                }
            };
            let (mut total, mut signed) = (0, 0);
            for e in rd.flatten() {
                let env = e.path().join("dsse-envelope.json");
                if let Ok(s) = std::fs::read_to_string(&env) {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
                        total += 1;
                        if v.get("signatures").and_then(|x| x.as_array()).map(|a| !a.is_empty()).unwrap_or(false) {
                            signed += 1;
                        }
                    }
                }
            }
            println!("kobold-attest: {total} attestation(s), {signed} signed, {} unsigned", total - signed);
        }
        _ => {
            eprintln!("{usage}");
            exit(2);
        }
    }
}
