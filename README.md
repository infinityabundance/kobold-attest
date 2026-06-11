# kobold-attest

Portable evidence **attestations** — it wraps KOBOLD evidence (a court / casefile) in the supply-chain
standards so it travels and is consumable by existing tooling.

## What it emits
- **in-toto statement** — subject = the casefile (by sha256) + predicate = the court's claims.
- **DSSE envelope** — the in-toto statement as a base64 payload, `signatures: []` (**unsigned by default**;
  signing is a separate, explicit step).
- **SARIF 2.1.0** — the court as a rule, for code-scanning consumers.
- **ed25519 DSSE signing/verification** — `sign`/`verify`/`selftest` (6 distinct states; UNSIGNED is an
  explicit honest state, never a silent pass; the DSSE payload binds to the exact in-toto bytes).
- **verification report** — `report` verifies every casefile's DSSE against its in-toto payload and
  aggregates the signature statuses (the ENTERPRISE.2 orchestration, Rust-native).

## CLI
```
kobold-attest selftest                                    # ed25519 6-state selftest (exit 0/1)
kobold-attest emit   --root <repo> --out reports/casefiles # in-toto + DSSE + SARIF per court
kobold-attest report --root <repo> [--pk <hex> --keyid <id>]  # verification report
kobold-attest sign|verify|keygen ...                      # ed25519 DSSE primitives
```

Loads `<repo>/reports/claim-ladder.json` via `kobold-courts`.

## Composition
Built on `kobold-courts` (casefile model). Part of the KOBOLD ecosystem; `kobold-* MAY depend on gnucobol-rs,
never the reverse`. This is the home of the SARIF/in-toto/DSSE emission + ed25519 signing that gnucobol-rs/lab/attest carried (adopted here, independently-authored Rust);
gnucobol-rs becomes a consumer.

Roadmap: support-packet bundling, attestation chaining (receipt → casefile → release), signing-policy config.

## License
Apache-2.0 (see LICENSE).
