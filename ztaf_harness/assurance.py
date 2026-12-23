"""Runtime resolution and policy validation for immutable AVA evidence.

AVA is evidence input only. This module never derives authority, Tough Grade,
or a local vulnerability score from CVSS/AIVSS source-native values.
"""
from __future__ import annotations

import copy
from typing import Optional

from ztaf_evidence.assessments import ava_content_hash


class AssessmentGateError(Exception):
    """A required vulnerability-assessment condition was not satisfied."""


def resolve_assessments(registry, action: dict, decision_class: dict) -> list[dict]:
    """Resolve the exact AVA snapshots required by an operator policy.

    Decision-class configuration:
      vulnerability_assurance:
        required: true
        required_components: [{component_ref: "...", version: "..."}]
        accepted_assessment_states: ["complete"]
        accepted_currency_statuses: ["current"]
        require_verified_mitigations: false

    Each required component must be covered by an active AVA matching both
    component_ref and exact version. No "latest" or fuzzy resolution occurs.
    """
    config = decision_class.get("vulnerability_assurance", {})
    if not config.get("required", False):
        return []

    if registry is None:
        raise AssessmentGateError("no AVA assessment registry is configured")
    requirements = config.get("required_components", [])
    if not isinstance(requirements, list) or not requirements:
        raise AssessmentGateError("policy requires AVA evidence but declares no required_components")

    accepted_states = set(config.get("accepted_assessment_states", ["complete"]))
    accepted_currency = set(config.get("accepted_currency_statuses", ["current"]))
    require_verified = bool(config.get("require_verified_mitigations", False))
    action_components = action.get("components", [])
    if not isinstance(action_components, list):
        raise AssessmentGateError("action components must be an array")
    action_bindings = {
        (item.get("component_ref"), item.get("version"))
        for item in action_components if isinstance(item, dict)
    }
    for requirement in requirements:
        key = (requirement.get("component_ref"), requirement.get("version"))
        if key not in action_bindings:
            raise AssessmentGateError(
                f"action component binding does not match required ref/version: {key[0]}@{key[1]}"
            )

    supplied = action.get("vulnerability_assessments", [])
    if not isinstance(supplied, list) or not supplied:
        raise AssessmentGateError("required AVA references were not supplied with the action")

    resolved = []
    covered = set()
    for reference in supplied:
        if not isinstance(reference, dict) or not isinstance(reference.get("ava_id"), str):
            raise AssessmentGateError("each supplied AVA reference must contain ava_id")
        artifact = registry.get(reference["ava_id"])
        if artifact is None:
            raise AssessmentGateError(f"AVA not found: {reference['ava_id']}")
        if artifact.get("artifact_hash") != ava_content_hash(artifact):
            raise AssessmentGateError(f"AVA integrity verification failed: {reference['ava_id']}")
        if reference.get("artifact_hash", artifact["artifact_hash"]) != artifact["artifact_hash"]:
            raise AssessmentGateError(f"AVA hash reference mismatch: {reference['ava_id']}")
        if artifact.get("lifecycle_status") != "active":
            raise AssessmentGateError(f"AVA is not active: {reference['ava_id']}")
        if artifact.get("assessment_state") not in accepted_states:
            raise AssessmentGateError(
                f"AVA assessment state is not accepted: {reference['ava_id']} "
                f"({artifact.get('assessment_state')})"
            )
        currency = artifact.get("currency", {}).get("status")
        if currency not in accepted_currency:
            raise AssessmentGateError(
                f"AVA currency status is not accepted: {reference['ava_id']} ({currency})"
            )
        if require_verified:
            mitigations = artifact.get("mitigations", [])
            if not mitigations or any(
                m.get("claim_status") in {"claimed", "implemented"}
                and m.get("verification_status") != "verified"
                for m in mitigations
            ):
                raise AssessmentGateError(
                    f"AVA has claimed or implemented mitigations without verification: {reference['ava_id']}"
                )

        component_map = {
            (item.get("component_ref"), item.get("version"))
            for item in artifact.get("affected_components", [])
        }
        matched = []
        for requirement in requirements:
            key = (requirement.get("component_ref"), requirement.get("version"))
            if key in component_map:
                matched.append(key)
        if not matched:
            raise AssessmentGateError(
                f"AVA does not bind any required component/version: {reference['ava_id']}"
            )
        covered.update(matched)
        resolved.append({
            "ava_id": artifact["ava_id"],
            "ava_hash": artifact["artifact_hash"],
            "component_refs": sorted({ref for ref, _ in matched}),
            "assessment_state": artifact["assessment_state"],
            "currency_status": currency,
        })

    missing = [
        item for item in requirements
        if (item.get("component_ref"), item.get("version")) not in covered
    ]
    if missing:
        labels = [f"{item.get('component_ref')}@{item.get('version')}" for item in missing]
        raise AssessmentGateError(f"required component/version assessments missing: {labels}")

    # Deduplicate by immutable artifact identity while preserving supplied order.
    unique = {}
    for item in resolved:
        unique[item["ava_id"]] = item
    return list(unique.values())
