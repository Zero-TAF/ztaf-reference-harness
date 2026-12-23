# ztaf-reference-harness

The reference decision-point for the Zero-Trust Agent Framework: the runtime loop as a runnable reference, with a demo CLI and adapters for the **Agentic Operations** programme's three concepts.

| Field | Value |
|---|---|
| Authority | Reference implementation — normative behaviour: [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec) (trust clauses), [ztaf-architecture](https://github.com/Zero-TAF/ztaf-architecture) (runtime loop, boundaries) |
| Tier | T4 (realization) |
| Wave | W4 |
| Version | 0.4.1 |
| Status | Active |
| Licence | MIT |

## What this repository owns

- `ztaf_harness/policy.py` — the policy engine and grade register: decision classes (AUT-1), escalation thresholds (AUT-5), grade sufficiency (ASM-2/SEC-13), shadow marking (ENF-8); refuses agent-mutable configuration (ENF-6).
- `ztaf_harness/loop.py` — the decision-point loop: resolve → verify → grade → AVA assurance → AVA provenance → evaluate → escalate (with evidence bundle, OVR-1) → broker (single-use post-authorisation credentials, SEC-3) → execute → record (EVD-6 ordering: the evidence is written before execution) → emit. Fail-closed at every marked point.
- `ztaf_harness/assurance.py` — operator-policy-driven AVA resolution: exact AVA identifier and content-hash verification, exact action component/version binding, active lifecycle, accepted assessment state and currency, optional mitigation-verification gate, and immutable decision-record reference construction. It never interprets source scores or derives Tough Grades.
- `ztaf_harness/provenance.py` — CR-ZTAF-018/020 runtime admission of signed assessor provenance, including the complete normative verification-outcome set carried into immutable decision records. Requires an exact Ed25519 attestation for each admitted AVA, verifies it against the injected `IssuerTrustStore`, applies optional issuer/scope constraints, and, when required by policy, verifies the historical trust ledger and binds the exact trust snapshot ID, fingerprint and ledger-entry hash into decision records.
- `ztaf_harness/ao.py` — **Agentic Operations adapters**: discovery card → declared-capability policy fragment (CON-1); profile → mandate subject binding; bootstrap → chain issuance + registry entry + grade-register entry. See the mapping table in the module docstring; the reference card/profile JSON shapes are our proposal for the machine-readable layer the [Agentic-Operation](https://github.com/Agentic-Operation) definitions call for (lodging upstream is owner-gated).
- `ztaf_harness/cli.py` — `ztaf-harness demo | bootstrap | audit-store`.
- `examples/` — a discovery card, a profile, and three actions (permit / escalation / deny).
- `tests/` — runtime-loop, AVA admissibility, signed provenance, policy validation, and Agentic Operations adapter tests, including fail-closed controls.

## What this repository does not own

- Normative clauses — [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec). Reference conformance policy — `ztaf-conformance` (Wave 5).
- AVA artifacts and their append-only registry — substrate: [ztaf-evidence](https://github.com/Zero-TAF/ztaf-evidence). The harness resolves exact AVA snapshots through the registry; it does not own or mutate them.
- The mandate chain and the evidence store — substrates: [ztaf-mandate](https://github.com/Zero-TAF/ztaf-mandate), [ztaf-evidence](https://github.com/Zero-TAF/ztaf-evidence).
- Registries and revocation services — [ztaf-registry](https://github.com/Zero-TAF/ztaf-registry) (the demo writes registry-shaped files; the registry reference owns the semantics).
- Real side effects — the executor is a pure simulator; wiring a real brokered call is a deployment concern behind boundary B3.

## Runtime historical trust binding (CR-ZTAF-020)

The `provenance_assurance.require_historical_trust_binding` policy flag is optional and defaults to false for compatibility. When enabled, `DecisionPoint` must receive the evidence-plane `TrustConfigurationLedger` through `provenance_trust_ledger`, in addition to the active `IssuerTrustStore`. The harness verifies the complete exported ledger, resolves the exact trust configuration fingerprint used for the Ed25519 attestation, and persists the snapshot ID, ledger entry hash and `verified_under_recorded_trust` status with the AVA provenance reference. Missing, malformed, tampered or unresolved history fails closed with `POL-AVA-TRUST-HISTORY-FAIL`. Later revocation does not retroactively alter an earlier decision record. The ledger's observation time remains a caller assertion, not a trusted timestamp. See [the runtime historical trust binding profile](docs/ava-historical-trust-runtime-binding.md).

## Running

```bash
pip install -r requirements.txt     # cryptography + the two substrate references
# or, from a flat checkout of the estate: the tests add sibling paths themselves
python -m unittest discover -s tests -v
python -m ztaf_harness.cli demo                # the end-to-end demo
```

The demo bootstraps `refund-agent-42` from the example card and profile, runs three decisions (permit at €150; escalation at €350 ruled on the bundle; deny for an undeclared tool), and writes `registry.json`, `status-list.json`, `evidence-export.json`, and `agent-mandate.json` — the exact artifacts the Wave-5 tools consume:

```
python -m ztaf_conformance.cli audit --bundle <your bundle>   # ztaf-conformance
python -m ztaf_evaluation.cli check --store evidence-export.json --baseline baseline.json
```

**Reference only** — no real side effects, no network, no persistence beyond the demo's JSON files. AVA enforcement is opt-in per decision class through operator-owned `vulnerability_assurance` policy. CR-ZTAF-018 adds a separate, optional `provenance_assurance` policy dimension; CR-ZTAF-020 extends it with optional historical trust binding. When provenance is required, every AVA admitted by the class must carry a signed attestation and pass issuer-trust, key-validity, signature, snapshot-binding and assessment-scope checks. Configure `DecisionPoint` with the `AssessmentRegistry` and an `IssuerTrustStore`. When `provenance_assurance.require_historical_trust_binding` is true, also inject a `TrustConfigurationLedger` as `provenance_trust_ledger`; the harness verifies the complete ledger export and resolves the exact trust fingerprint used for attestation verification. Missing, tampered or unresolved history fails closed with `POL-AVA-TRUST-HISTORY-FAIL`, before policy evaluation, credential issuance or execution. Historical verification is recorded as `verified_under_recorded_trust`; later key revocation does not mutate an earlier decision record. Action proposals supply `vulnerability_assessment_attestations`, keyed by exact `ava_id`. Provenance failure denies before policy evaluation, credential issuance or execution. Neither AVA nor provenance evidence determines Tough Grade, authority, or vulnerability score.
