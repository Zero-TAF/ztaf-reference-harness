# Runtime Admission of AVA Assessor Provenance

**CR-ZTAF-018 reference implementation.** This change composes the signed assessor-provenance capability from [ztaf-evidence](https://github.com/Zero-TAF/ztaf-evidence) with the runtime AVA assurance gate. It does not merge provenance with AVA admissibility: the two are independent operator-policy dimensions.

## Decision-point ordering

For a decision class requiring both controls, the runtime sequence is:

1. Resolve the decision class.
2. Verify the mandate chain.
3. Verify the required Tough Grade sufficiency.
4. Resolve exact AVA snapshots under `vulnerability_assurance`.
5. Verify signed assessor provenance under `provenance_assurance`.
6. Evaluate hard bounds and escalation thresholds.
7. Issue a scoped credential only after authorisation.
8. Persist the decision record before execution.

A provenance failure produces `POL-AVA-PROVENANCE-FAIL`, records the failure reason, and denies before policy evaluation, credential issuance or execution. This is fail-closed even in shadow mode: provenance is an evidence-integrity admission requirement, not a simulated business decision.

## Operator policy

Example decision-class fragment:

```json
{
  "vulnerability_assurance": {
    "required": true,
    "required_components": [
      {
        "component_ref": "urn:zt:agent:refund-agent-42",
        "version": "1.0.0"
      }
    ],
    "accepted_assessment_states": ["complete"],
    "accepted_currency_statuses": ["current"]
  },
  "provenance_assurance": {
    "required": true,
    "accepted_issuer_ids": ["assurance-provider-01"],
    "required_assessment_scope": "production-assessment"
  }
}
```

The issuer allow-list and exact assessment scope are optional additional restrictions. The underlying trust store independently constrains issuer identity, key status, key validity and authorised scopes.

A policy requiring provenance without also requiring AVA evidence is rejected. This prevents provenance from becoming a detached signature check with no admitted AVA subject.

## Runtime wiring and action input

The `DecisionPoint` receives two separately governed dependencies:

- `assessment_registry`: the append-only AVA snapshot registry;
- `provenance_trust_store`: the issuer trust configuration used by the evidence-plane verifier.

The action proposal carries a list of signed envelopes, each associated with the exact AVA identifier:

```json
{
  "vulnerability_assessment_attestations": [
    {
      "ava_id": "ava-refund-agent-42",
      "attestation": {
        "attestation_version": "0.1.0",
        "ava_id": "ava-refund-agent-42",
        "ava_hash": "zt-sha256:<exact registered AVA hash>",
        "issuer_id": "assurance-provider-01",
        "key_id": "assurance-provider-01-key-2026",
        "assessor_id": "assessor-123",
        "organisation": "Assurance Provider",
        "assessment_scope": "production-assessment",
        "signed_at": "2026-11-20T00:00:00Z",
        "algorithm": "Ed25519",
        "signature": "<base64 Ed25519 signature>"
      }
    }
  ]
}
```

The signature must be generated over the canonical payload specified by `ztaf-evidence`; the illustrative placeholders above are not valid credentials. The action's AVA reference and the attestation must bind to the same exact `ava_id` and `artifact_hash`.

## Evidence record

For each successfully admitted AVA, the decision record adds an `ava_provenance` reference containing:

- exact `ava_id` and `ava_hash`;
- hash of the complete signed attestation envelope;
- explicit verified signature, issuer-trust and scope-authorisation outcomes;
- issuer and key identifiers;
- assessment scope and declared trust basis.

The record retains the AVA reference separately in `vulnerability_assessments`. This preserves the distinction between the assessed subject and the evidence that authenticates its assessor/issuer claim.

A failed provenance check records `POL-AVA-PROVENANCE-FAIL` and a failure reason. It does not record an unverified envelope as a successful provenance reference.

## Semantics and limits

A verified attestation establishes only that the supplied envelope is cryptographically valid and satisfies the configured trust and scope rules for the exact AVA snapshot. It does not prove that findings are true, that the issuer's governance is sound, or that the assessment is current or admissible.

In particular, provenance verification does not:
- calculate or reinterpret AIVSS/CVSS;
- alter AVA assessment state, currency or lifecycle;
- derive a Tough Grade or Agentic Effect Class;
- grant authority or mandate scope;
- create a permit/deny result by itself.

The trust store remains an explicit deployment trust anchor. Its secure provisioning, governance, key custody, rotation, durable revocation distribution and trusted timestamping are outside this reference harness. Deployments must not treat the local in-memory reference trust store as a production PKI or HSM integration.

## Validation coverage

The harness tests cover successful attestation binding, missing trust-store failure, signed-payload tampering, issuer allow-list rejection, scope-policy rejection, and invalid policy composition. They complement the existing AVA state, currency, component-version, hash-integrity and mitigation-verification tests.


## Decision-record field completeness

The runtime decision record carries all normative provenance verification outcomes, including `snapshot_binding`, alongside the AVA ID/hash and attestation-envelope hash. When historical trust binding is required, the trust snapshot fingerprint, snapshot identifier, ledger-entry hash, observation assertion and `verified_under_recorded_trust` status are added. These fields are retained as decision evidence; the evidence store validates their structure and exact AVA linkage, while independent conformance resolves the historical trust reference against the trust-ledger export.
