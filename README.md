# kobold-attest

Portable evidence **attestations** — it wraps KOBOLD evidence (a court / casefile) in the supply-chain
standards so it travels and is consumable by existing tooling.

## What it emits
- **in-toto statement** — subject = the casefile (by sha256) + predicate = the court's claims.
- **DSSE envelope** — the in-toto statement as a base64 payload, `signatures: []` (**unsigned by default**;
  signing is a separate, explicit step).
- **SARIF 2.1.0** — the court as a rule, for code-scanning consumers.

## CLI
```
kobold-attest emit   --root <repo> --out reports/attest   # in-toto + DSSE + SARIF per court
kobold-attest verify --root reports/attest                # count + signed/unsigned status
```

Loads `<repo>/reports/claim-ladder.json` via `kobold-courts`.

## Composition
Built on `kobold-courts` (casefile model). Part of the KOBOLD ecosystem; `kobold-* MAY depend on gnucobol-rs,
never the reverse`. This is the home of the SARIF/in-toto/DSSE emission that gnucobol-rs's lab once carried;
gnucobol-rs becomes a consumer.

Roadmap: ed25519 signing + verification, support-packet bundling, attestation chaining (receipt → casefile →
release).

## License
Apache-2.0 (see LICENSE).
