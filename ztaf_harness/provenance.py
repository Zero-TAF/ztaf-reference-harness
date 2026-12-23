"""Runtime admission of signed AVA assessor provenance.

This layer is independent of AVA admissibility. It verifies attestations for
already-resolved AVA snapshots under an injected issuer trust configuration.
"""
from __future__ import annotations

import hashlib
import json

from ztaf_evidence.provenance import ProvenanceError, verify_attestation


def _attestation_hash(attestation: dict) -> str:
    payload = json.dumps(attestation, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    return "zt-sha256:" + hashlib.sha256(payload).hexdigest()


def resolve_provenance(assessment_registry, trust_store, action: dict,
                       decision_class: dict, ava_references: list[dict]) -> list[dict]:
    """Verify one exact signed attestation for every AVA admitted by policy.

    Action input shape:
      vulnerability_assessment_attestations: [
        {"ava_id": "...", "attestation": { ... signed envelope ... }}
      ]

    Decision-class policy:
      provenance_assurance:
        required: true
        accepted_issuer_ids: ["..."]       # optional additional issuer allow-list
        required_assessment_scope: "..."  # optional exact scope requirement
    """
    config = decision_class.get("provenance_assurance", {})
    if not config.get("required", False):
        return []
    if assessment_registry is None:
        raise ProvenanceError("no AVA assessment registry is configured")
    if trust_store is None:
        raise ProvenanceError("no issuer trust store is configured")

    supplied = action.get("vulnerability_assessment_attestations", [])
    if not isinstance(supplied, list):
        raise ProvenanceError("vulnerability_assessment_attestations must be an array")
    by_ava = {}
    for item in supplied:
        if not isinstance(item, dict) or not isinstance(item.get("ava_id"), str):
            raise ProvenanceError("each provenance reference must contain ava_id")
        ava_id = item["ava_id"]
        if ava_id in by_ava:
            raise ProvenanceError(f"duplicate provenance attestation for AVA: {ava_id}")
        if not isinstance(item.get("attestation"), dict):
            raise ProvenanceError(f"missing signed attestation for AVA: {ava_id}")
        by_ava[ava_id] = item["attestation"]

    accepted_issuers = config.get("accepted_issuer_ids")
    required_scope = config.get("required_assessment_scope")
    results = []
    for ava_ref in ava_references:
        ava_id = ava_ref["ava_id"]
        attestation = by_ava.get(ava_id)
        if attestation is None:
            raise ProvenanceError(f"required provenance attestation not supplied: {ava_id}")
        if attestation.get("ava_id") != ava_id:
            raise ProvenanceError(f"attestation AVA identity mismatch: {ava_id}")
        if attestation.get("ava_hash") != ava_ref["ava_hash"]:
            raise ProvenanceError(f"attestation AVA hash mismatch: {ava_id}")
        result = verify_attestation(assessment_registry, trust_store, attestation)
        if result["ava_hash"] != ava_ref["ava_hash"]:
            raise ProvenanceError(f"verified attestation is not bound to admitted AVA: {ava_id}")
        if accepted_issuers is not None and result["issuer_id"] not in accepted_issuers:
            raise ProvenanceError(f"attestation issuer is not accepted by decision-class policy: {ava_id}")
        if required_scope is not None and result["assessment_scope"] != required_scope:
            raise ProvenanceError(f"attestation scope does not match decision-class policy: {ava_id}")
        results.append({
            "ava_id": ava_id,
            "ava_hash": ava_ref["ava_hash"],
            "attestation_hash": _attestation_hash(attestation),
            "provenance_status": result["provenance_status"],
            "signature_verification": result["signature_verification"],
            "issuer_trust": result["issuer_trust"],
            "scope_authorisation": result["scope_authorisation"],
            "issuer_id": result["issuer_id"],
            "key_id": result["key_id"],
            "assessment_scope": result["assessment_scope"],
            "trust_basis": result["trust_basis"],
        })
    return results
