//! kobold-attest CLI (drop-in for the gnucobol-rs lab/attest crate + casefile emission).
//!   kobold-attest selftest                                   ed25519 6-state selftest (exit 0/1)
//!   kobold-attest keygen <seed-hex>                          print the public key hex
//!   kobold-attest sign   <payload-file> <type> <seed-hex>    print a signed DSSE envelope
//!   kobold-attest verify <env-file> <expected-file> [pk] [keyid]   print the verification state
//!   kobold-attest emit   --root <repo> --out <dir>           in-toto + DSSE + SARIF per court
//!   kobold-attest report --root <repo> [--out <f>] [--pk <hex>] [--keyid <id>]   verification report
use kobold_attest::sign;
use kobold_courts::CourtSet;
use std::path::Path;
use std::process::exit;

fn arg_after(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("");
    match cmd {
        "selftest" => exit(sign::selftest()),
        "keygen" => {
            let kp = sign::keypair_from_seed_hex(args.get(2).expect("seed hex"));
            println!("{}", hex::encode(kp.pk.as_ref()));
        }
        "sign" => {
            let payload = std::fs::read(args.get(2).expect("payload file")).expect("read payload");
            let pt = args.get(3).expect("payloadType");
            let kp = sign::keypair_from_seed_hex(args.get(4).expect("seed hex"));
            print!("{}", sign::sign(&payload, pt, &kp));
        }
        "verify" => {
            let env: sign::Envelope =
                serde_json::from_slice(&std::fs::read(args.get(2).expect("envelope")).unwrap()).expect("envelope json");
            let expected = std::fs::read(args.get(3).expect("expected payload")).expect("expected");
            let pk = args.get(4).filter(|s| !s.is_empty()).map(|h| sign::pk_from_hex(h));
            let kid = args.get(5).map(String::as_str);
            println!("{}", sign::verify(&env, &expected, pk.as_ref(), kid));
        }
        "emit" => {
            // emit intoto + dsse over the RICH casefile.json that kobold-courts wrote (subject = its sha).
            let root = arg_after(&args, "--root").unwrap_or_else(|| ".".into());
            let out = arg_after(&args, "--out").unwrap_or_else(|| format!("{root}/reports/casefiles"));
            let cs = match CourtSet::load_root(&root) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("load error: {e}");
                    exit(2);
                }
            };
            let mut n = 0;
            let mut skipped = 0;
            for court in &cs.ladder.courts {
                let dir = Path::new(&out).join(&court.id);
                let case_bytes = match std::fs::read(dir.join("casefile.json")) {
                    Ok(b) => b,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                };
                let case: serde_json::Value = match serde_json::from_slice(&case_bytes) {
                    Ok(v) => v,
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                };
                let intoto = kobold_attest::intoto_for_casefile(&case, &case_bytes);
                let intoto_bytes = serde_json::to_vec_pretty(&intoto).unwrap_or_default();
                let _ = std::fs::write(dir.join("intoto-statement.json"), &intoto_bytes);
                let _ = std::fs::write(
                    dir.join("dsse-envelope.json"),
                    serde_json::to_vec_pretty(&kobold_attest::dsse_envelope(&intoto_bytes)).unwrap_or_default(),
                );
                n += 1;
            }
            println!("emitted attestations over casefile.json for {n} court(s) under {out} (unsigned; {skipped} skipped: no casefile.json -- run `kobold-courts casefile generate` first)");
        }
        "report" => {
            let root = arg_after(&args, "--root").unwrap_or_else(|| ".".into());
            let mode = arg_after(&args, "--mode").unwrap_or_else(|| "unsigned".into());
            let pk = arg_after(&args, "--pk");
            let kid = arg_after(&args, "--keyid");
            let report = kobold_attest::build_verification_report(&root, &mode, pk.as_deref(), kid.as_deref());
            if args.iter().any(|a| a == "--write") {
                if let Err(e) = kobold_attest::write_verification_report(&root, &report) {
                    eprintln!("write report: {e}");
                    exit(2);
                }
                println!(
                    "ENTERPRISE.2 verify: {} casefiles, summary {}, tool_available={}",
                    report["casefiles"], report["summary"], report["tool_available"]
                );
            } else if let Some(o) = arg_after(&args, "--out") {
                if let Some(p) = Path::new(&o).parent() {
                    let _ = std::fs::create_dir_all(p);
                }
                let _ = std::fs::write(&o, serde_json::to_vec_pretty(&report).unwrap_or_default());
                println!("wrote {o}");
            } else {
                println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
            }
        }
        "check" => {
            let root = arg_after(&args, "--root").unwrap_or_else(|| ".".into());
            let mode = arg_after(&args, "--mode").unwrap_or_else(|| "unsigned".into());
            let pk = arg_after(&args, "--pk");
            let kid = arg_after(&args, "--keyid");
            let (code, msg) = kobold_attest::check_verification(&root, &mode, pk.as_deref(), kid.as_deref());
            println!("{msg}");
            exit(code);
        }
        _ => {
            eprintln!("usage: kobold-attest <selftest|keygen|sign|verify|emit|report> ...");
            exit(2);
        }
    }
}
