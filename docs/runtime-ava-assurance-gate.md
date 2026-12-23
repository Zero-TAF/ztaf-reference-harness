# Runtime AVA Assurance Gate

This reference-harness extension implements the AVA consumption boundary defined by ZT-NM-ENF-9 and ZT-NM-EVD-8. The normative AVA artifact and immutable decision-record reference remain owned by [ztaf-spec](https://github.com/Zero-TAF/ztaf-spec); the append-only registry remains owned by [ztaf-evidence](https://github.com/Zero-TAF/ztaf-evidence).

## Operator policy

AVA enforcement is opt-in per decision class. The policy is operator-owned and is not writable by the agent.

```json
{
  "id": "payments.refund",
  "tool": "payments-api",
  "operation": "refund",
  "min_grade": "TG-2",
  "vulnerability_assurance": {
    "required": true,
    "required_components": [
      {
        "component_ref": "urn:zt:agent:refund-agent-42",
        "version": "1.0.0"
      }
    ],
    "accepted_assessment_states": ["complete"],
    "accepted_currency_statuses": ["current"],
    "require_verified_mitigations": false
  }
}
```

The action proposal supplies its exact component bindings in `components` and the AVA identifiers it proposes to rely on in `vulnerability_assessments`. The harness does not resolve a mutable `latest` alias.

## Gate semantics

For a decision class requiring AVA evidence, the harness MUST deny before ordinary action evaluation and before credential issuance when any of these conditions holds:

- no assessment registry is configured;
- no AVA identifier is supplied, or an identifier cannot be resolved;
- the stored AVA content hash does not match its canonical content;
- the submitted hash reference differs from the stored artifact hash;
- the AVA lifecycle is not `active`;
- assessment state or currency is outside the operator's accepted sets;
- the action's exact component reference/version does not match the required binding;
- the AVA does not cover each required component/version; or
- policy requires verified mitigation claims and a claimed/implemented mitigation is not verified.

A successful resolution returns a decision-record reference containing `ava_id`, `ava_hash`, `component_refs`, `assessment_state`, and `currency_status`. The same immutable references are attached to the escalation, approval, permit, and post-evaluation deny records where the AVA gate was successfully passed.

## Separation of concerns

The gate consumes AVA evidence; it does not:

- recalculate CVSS or AIVSS;
- interpret source-native score values as Zero-TAF authority;
- coerce unknown (`X`) values to low or benign values;
- derive or change a Tough Grade;
- decide that an action is permitted merely because an AVA is complete or current; or
- replace mandate verification, policy bounds, grade sufficiency, oversight, or broker authorisation.

The gate is an additional evidence prerequisite. Existing mandate and decision-policy controls remain independently applicable.

## Operational limits

The harness accepts an injected registry object implementing `get(ava_id)`. The current evidence registry is in-memory. Production deployments must provide durable storage, authenticated intake, assessor/provenance verification, access isolation, and operational reassessment processes. This reference gate verifies artifact integrity and policy bindings; it does not prove the truth of the underlying vulnerability assessment.
