//! kobold-attest CLI (drop-in for the gnucobol-rs lab/attest crate + casefile emission).
//!   kobold-attest selftest                                   ed25519 6-state selftest (exit 0/1)
//!   kobold-attest keygen <seed-hex>                          print the public key hex
//!   kobold-attest sign   <payload-file> <type> <seed-hex>    print a signed DSSE envelope
//!   kobold-attest verify <env-file> <expected-file> [pk] [keyid]   print the verification state
//!   kobold-attest emit   --root <repo> --out <dir>           in-toto + DSSE + SARIF per court
//!   kobold-attest report --root <repo> [--out <f>] [--pk <hex>] [--keyid <id>]   verification report
use kobold_attest::{sign, build_verification_report, Attestation};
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
            let root = arg_after(&args, "--root").unwrap_or_else(|| ".".into());
            let out = arg_after(&args, "--out").unwrap_or_else(|| "reports/casefiles".into());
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
                let _ = std::fs::write(dir.join("intoto-statement.json"), &att.intoto_bytes);
                let _ = std::fs::write(dir.join("dsse-envelope.json"), serde_json::to_vec_pretty(&att.dsse).unwrap_or_default());
                let _ = std::fs::write(dir.join("sarif.json"), serde_json::to_vec_pretty(&att.sarif).unwrap_or_default());
                n += 1;
            }
            println!("emitted attestations for {n} court(s) under {out} (unsigned)");
        }
        "report" => {
            let root = arg_after(&args, "--root").unwrap_or_else(|| ".".into());
            let pk = arg_after(&args, "--pk");
            let kid = arg_after(&args, "--keyid");
            let report = build_verification_report(&root, pk.as_deref(), kid.as_deref());
            let json = serde_json::to_string_pretty(&report).unwrap_or_default();
            match arg_after(&args, "--out") {
                Some(o) => {
                    if let Some(p) = Path::new(&o).parent() {
                        let _ = std::fs::create_dir_all(p);
                    }
                    let _ = std::fs::write(&o, &json);
                    println!("wrote {o}");
                }
                None => println!("{json}"),
            }
        }
        _ => {
            eprintln!("usage: kobold-attest <selftest|keygen|sign|verify|emit|report> ...");
            exit(2);
        }
    }
}
