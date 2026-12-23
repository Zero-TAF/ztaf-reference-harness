# Runtime historical issuer trust binding

**Change request:** CR-ZTAF-020  
**Implementation:** `ztaf-reference-harness`  
**Evidence substrate:** `ztaf-evidence` CR-ZTAF-019

## Purpose

CR-ZTAF-019 introduced an append-only ledger of issuer trust-configuration snapshots. CR-ZTAF-020 connects that history to runtime AVA assessor-provenance admission so a decision record identifies not merely that an attestation verified, but the exact recorded trust configuration under which it verified.

## Operator configuration

The optional decision-class setting is:

```yaml
provenance_assurance:
  required: true
  require_historical_trust_binding: true
```

When enabled, the runtime must be constructed with:
- the AVA `AssessmentRegistry`;
- the active `IssuerTrustStore` used to verify the attestation;
- the `TrustConfigurationLedger` supplied as `provenance_trust_ledger`.

The setting is opt-in and defaults to false. Policy validation rejects a historical-binding requirement unless signed provenance is itself required.

## Runtime resolution

For each admitted AVA, the harness:

1. Verifies the signed attestation using the supplied active trust store.
2. Obtains the canonical trust-configuration fingerprint from the verification result.
3. Exports and verifies the complete trust-ledger hash chain and each embedded trust snapshot.
4. Resolves the fingerprint to exactly one ledger entry by its snapshot hash.
5. Adds the following immutable reference fields to the AVA provenance object in the decision record:
   - `historical_verification_status`: `verified_under_recorded_trust`;
   - `trust_configuration_hash`;
   - `trust_snapshot_id`;
   - `trust_ledger_entry_hash`;
   - `trust_snapshot_observed_at`.

The runtime denies with `POL-AVA-TRUST-HISTORY-FAIL` if the ledger is absent, cannot be exported, fails integrity verification, or does not contain exactly one matching trust snapshot. This gate occurs before action evaluation, credential issuance and execution, including shadow-mode decision classes.

## Historical trust is not current trust

The recorded status is a statement about the trust configuration used for the historical verification. It is not a claim that the issuer key remains trusted now, nor that the original trust decision was factually or organisationally correct.

A later key-revocation snapshot does not rewrite the earlier decision record. A subsequent runtime admission uses the currently supplied trust store and therefore rejects a revoked key. Historical verification and current admissibility remain separate questions.

## Assurance boundaries

The ledger verifier establishes internal snapshot and hash-chain integrity. It does not establish:
- trusted time for the caller-supplied `observed_at`;
- authenticity of the party that exported or supplied the ledger;
- protection against wholesale ledger replacement without an independently anchored checkpoint;
- durable storage, secure key custody, issuer identity proofing or revocation distribution.

Those remain deployment responsibilities and are not inferred from a successful runtime binding.

CR-ZTAF-020 does not modify AVA artifacts, source-native AIVSS/CVSS values, vulnerability scoring, Tough Grades, mandates, authority or the underlying decision semantics beyond the explicit operator-configured fail-closed requirement.
