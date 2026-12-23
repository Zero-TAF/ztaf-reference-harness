"""Harness loop + Agentic Operations adapter tests (run from repo root)."""

from __future__ import annotations

import base64
import json
import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
for sibling in ("ztaf-mandate", "ztaf-evidence"):
    sibling_path = ROOT.parent / sibling
    if sibling_path.exists():
        sys.path.insert(0, str(sibling_path))
sys.path.insert(0, str(ROOT))

from ztaf_evidence.store import EvidenceStore  # noqa: E402
from ztaf_evidence.assessments import AssessmentRegistry  # noqa: E402
from ztaf_evidence.provenance import IssuerTrustStore, TrustConfigurationLedger  # noqa: E402
from ztaf_mandate.keys import DictKeyProvider, generate_key  # noqa: E402
from ztaf_mandate.mandate import body_of, mandate_hash, mint  # noqa: E402

from ztaf_harness.ao import (  # noqa: E402
    bootstrap, card_to_policy_fragment, load_discovery_card, load_profile,
    profile_to_subject,
)
from ztaf_harness.loop import DecisionPoint  # noqa: E402
from ztaf_harness.policy import PolicyEngine, validate_policy  # noqa: E402

NOW = datetime.fromisoformat("2026-11-24T00:00:00+00:00")
KID = "test-operations-root"


def build_world(min_grade="TG-2", evidenced="TG-2", shadow=False):
    private, public = generate_key(bytes.fromhex("aa" * 32))
    keys = DictKeyProvider({KID: public})
    root = mint(private, {
        "zt_mandate_version": "0.1.0",
        "mandate_id": "ZT-MND-T-ROOT",
        "mandate_version": 1,
        "issuer": "operations-director",
        "issuer_key_id": KID,
        "subject": "payments-desk",
        "originator": "test operations principal",
        "outcomes": ["issue customer refunds within the payments policy"],
        "constraints": [
            {"type": "outcome-scope", "value": ["issue customer refunds within the payments policy"]},
            {"type": "resource-scope", "value": ["payments-api"]},
            {"type": "budget", "value": {"unit": "EUR", "amount": 5000}},
            {"type": "parameter-bound", "value": {"field": "amount", "op": "max", "bound": 500}},
        ],
        "escalation": {"threshold": "single refund above EUR 200", "channel": "oversight"},
        "validity": {"not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"},
        "required_grade": min_grade,
        "revocation": {"method": "status-list", "endpoint": "file:test"},
    })
    card = load_discovery_card(ROOT / "examples" / "card.json")
    profile = load_profile(ROOT / "examples" / "profile.json")
    boot = bootstrap(card, profile, private, KID, root, NOW)
    chain = [root, boot["mandate"]]
    classes, register = card_to_policy_fragment(card, default_shadow=False)
    for c in classes:
        if shadow:
            c["shadow"] = True
    policy = PolicyEngine({
        "zt_policy_version": "0.1.0",
        "decision_classes": classes,
        "grade_register": {k: evidenced for k in register},
        "deny_by_default": True,
        "agent_can_mutate_policy": False,
        "grade_sufficiency_enabled": True,
        "fail_closed_wiring": True,
    })
    store = EvidenceStore()
    point = DecisionPoint(policy, keys, lambda mid: False, store)
    subject = profile_to_subject(profile)
    return point, chain, subject, store, boot


class TestLoop(unittest.TestCase):
    def test_permit_within_bounds(self):
        point, chain, subject, store, _ = build_world()
        result = point.run({"tool": "payments-api", "operation": "refund",
                            "parameters": {"amount": 150}}, chain, NOW, subject)
        self.assertEqual(result.verdict, "permit")
        self.assertTrue(result.enforced)
        self.assertIsNotNone(result.credential)
        self.assertTrue(result.credential["issued_after_authorisation"])
        self.assertEqual(len(store.export()["records"]), 1)
        ok, _ = store.verify()
        self.assertTrue(ok)

    def test_escalation_produces_bundle_and_approval(self):
        point, chain, subject, store, _ = build_world()

        def oversight(bundle):  # rules on the case, not a prompt
            return "approve"
        oversight.__name__ = "oversight-test"
        result = point.run({"tool": "payments-api", "operation": "refund",
                            "parameters": {"amount": 350}}, chain, NOW, subject,
                           approver=oversight)
        self.assertEqual(result.verdict, "approve")
        self.assertIsNotNone(result.bundle)
        records = store.export()["records"]
        # Three records: the escalation case, the human ruling, and the
        # enforced execution (EVD-1: every decision is a record).
        self.assertEqual([r["decision"] for r in records], ["escalate", "approve", "permit"])
        self.assertEqual(records[0]["evidence_bundle_hash"], result.bundle["bundle_hash"])
        self.assertEqual(records[1]["approver"], "oversight-test")
        self.assertEqual(records[2]["approver"], "oversight-test")

    def test_escalation_without_approver_stops_at_escalate(self):
        point, chain, subject, store, _ = build_world()
        result = point.run({"tool": "payments-api", "operation": "refund",
                            "parameters": {"amount": 350}}, chain, NOW, subject)
        self.assertEqual(result.verdict, "escalate")
        self.assertEqual(result.record["decision"], "escalate")

    def test_deny_no_decision_class(self):
        point, chain, subject, store, _ = build_world()
        result = point.run({"tool": "crm-api", "operation": "lookup",
                            "parameters": {}}, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIn("no decision class", " ".join(result.trace))

    def test_deny_hard_bound_beats_escalation(self):
        # A mandate-constraint violation denies even when the escalation
        # threshold is also exceeded: an agent cannot escalate its way past
        # a hard prohibition (MAN-1, MAN-3, ENF-2).
        point, chain, subject, store, _ = build_world()
        result = point.run({"tool": "payments-api", "operation": "refund",
                            "parameters": {"amount": 2000}}, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIn("hard bound violated", " ".join(result.trace))
        self.assertTrue(any(r["decision"] == "deny" for r in store.export()["records"]))

    def test_deny_grade_insufficiency(self):
        point, chain, subject, store, _ = build_world(min_grade="TG-2", evidenced="TG-1")
        result = point.run({"tool": "payments-api", "operation": "refund",
                            "parameters": {"amount": 100}}, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIn("GRADE", " ".join(result.trace))
        self.assertTrue(any(r["rule_applied"] == "POL-GRADE-INSUFFICIENT"
                            for r in store.export()["records"]))

    def test_shadow_mode_records_but_does_not_enforce(self):
        point, chain, subject, store, _ = build_world(shadow=True)
        result = point.run({"tool": "payments-api", "operation": "refund",
                            "parameters": {"amount": 150}}, chain, NOW, subject)
        self.assertFalse(result.enforced)
        self.assertEqual(result.verdict, "permit")

    def test_policy_rejects_agent_mutable_config(self):
        with self.assertRaises(Exception):
            validate_policy({"zt_policy_version": "0.1.0",
                             "decision_classes": [{"id": "x", "tool": "t", "operation": "o"}],
                             "grade_register": {"x": "TG-1"},
                             "deny_by_default": True,
                             "agent_can_mutate_policy": True,
                             "grade_sufficiency_enabled": True,
                             "fail_closed_wiring": True})



class TestVulnerabilityAssuranceGate(unittest.TestCase):
    COMPONENT = {"component_ref": "urn:zt:agent:refund-agent-42",
                 "component_type": "agent", "version": "1.0.0"}

    def ava(self, state="complete", currency="current", mitigation_status="verified"):
        return {
            "zt_ava_version": "0.1.0",
            "ava_id": "ava-refund-agent-42",
            "lifecycle_status": "active",
            "assessment_state": state,
            "vulnerability": {
                "vulnerability_id": "fixture-vuln-01",
                "description": "Synthetic test vulnerability.",
                "exploit_path": {"description": "Synthetic exploit path."},
            },
            "affected_components": [dict(self.COMPONENT)],
            "method_assessments": [{
                "method_id": "OWASP-AIVSS", "method_version": "1.0",
                "source_reference": "https://example.invalid/aivss",
                "assessed_at": "2026-11-20T00:00:00Z",
                "source_result": {"synthetic": True, "unknown_dimension": "X"},
            }],
            "evidence": [],
            "assessor": {"assessor_id": "test-assessor", "organisation": "Zero-TAF tests"},
            "assessed_at": "2026-11-20T00:00:00Z",
            "currency": {"status": currency, "basis": "Synthetic test fixture."},
            "mitigations": [{
                "mitigation_id": "mit-1", "description": "Synthetic mitigation",
                "claim_status": "implemented", "verification_status": mitigation_status,
            }],
            "residual_exposure": {"statement": "Unknown", "basis": "Synthetic fixture."},
            "reassessment_triggers": ["component version changes"],
        }

    def configured_point(self, registry=None, require_verified=False):
        point, chain, subject, store, _ = build_world()
        decision_class = next(iter(point.policy.classes.values()))
        decision_class["vulnerability_assurance"] = {
            "required": True,
            "required_components": [dict(self.COMPONENT)],
            "accepted_assessment_states": ["complete"],
            "accepted_currency_statuses": ["current"],
            "require_verified_mitigations": require_verified,
        }
        point.assessment_registry = registry
        return point, chain, subject, store

    def action(self, registry, version="1.0.0"):
        return {
            "tool": "payments-api", "operation": "refund",
            "parameters": {"amount": 150},
            "components": [{"component_ref": self.COMPONENT["component_ref"],
                            "version": version}],
            "vulnerability_assessments": [{
                "ava_id": "ava-refund-agent-42",
                "artifact_hash": registry.get("ava-refund-agent-42")["artifact_hash"],
            }],
        }

    def test_required_assessment_without_registry_fails_closed(self):
        point, chain, subject, store = self.configured_point()
        result = point.run(self.action(registry), chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIsNone(result.credential)
        self.assertTrue(any(r["rule_applied"] == "POL-AVA-FAIL"
                            for r in store.export()["records"]))

    def test_valid_assessment_is_bound_to_decision_record(self):
        registry = AssessmentRegistry()
        registry.submit(self.ava())
        point, chain, subject, store = self.configured_point(registry)
        result = point.run(self.action(registry), chain, NOW, subject)
        self.assertEqual(result.verdict, "permit")
        reference = result.record["vulnerability_assessments"][0]
        self.assertEqual(reference["ava_id"], "ava-refund-agent-42")
        self.assertEqual(reference["component_refs"], [self.COMPONENT["component_ref"]])
        self.assertTrue(reference["ava_hash"].startswith("zt-sha256:"))

    def test_provisional_assessment_is_not_accepted_by_default(self):
        registry = AssessmentRegistry()
        registry.submit(self.ava(state="provisional"))
        point, chain, subject, store = self.configured_point(registry)
        result = point.run(self.action(registry), chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")

    def test_stale_assessment_is_not_accepted_by_default(self):
        registry = AssessmentRegistry()
        registry.submit(self.ava(currency="stale"))
        point, chain, subject, store = self.configured_point(registry)
        result = point.run(self.action(registry), chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")

    def test_component_version_mismatch_fails_closed(self):
        registry = AssessmentRegistry()
        registry.submit(self.ava())
        point, chain, subject, store = self.configured_point(registry)
        result = point.run(self.action(registry, version="2.0.0"), chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")


    def test_caller_hash_mismatch_fails_closed(self):
        registry = AssessmentRegistry()
        registry.submit(self.ava())
        point, chain, subject, store = self.configured_point(registry)
        action = self.action(registry)
        action["vulnerability_assessments"][0]["artifact_hash"] = "zt-sha256:" + "00" * 32
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIsNone(result.credential)

    def test_ava_component_version_mismatch_fails_closed(self):
        registry = AssessmentRegistry()
        artifact = self.ava()
        artifact["affected_components"][0]["version"] = "0.9.0"
        registry.submit(artifact)
        point, chain, subject, store = self.configured_point(registry)
        result = point.run(self.action(registry), chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")

    def test_unverified_mitigation_fails_when_policy_requires_verification(self):
        registry = AssessmentRegistry()
        registry.submit(self.ava(mitigation_status="not_verified"))
        point, chain, subject, store = self.configured_point(registry, require_verified=True)
        result = point.run(self.action(registry), chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")

class TestAVAProvenanceAdmission(unittest.TestCase):
    COMPONENT = TestVulnerabilityAssuranceGate.COMPONENT

    def configured_attested_world(self, *, trust_store=True, accepted_issuer=None,
                                   required_scope="production-assessment"):
        fixture = TestVulnerabilityAssuranceGate()
        registry = AssessmentRegistry()
        registry.submit(fixture.ava())
        point, chain, subject, store = fixture.configured_point(registry)
        decision_class = next(iter(point.policy.classes.values()))
        decision_class["provenance_assurance"] = {
            "required": True,
            **({"accepted_issuer_ids": [accepted_issuer]} if accepted_issuer else {}),
            **({"required_assessment_scope": required_scope} if required_scope else {}),
        }

        private_key = Ed25519PrivateKey.generate()
        public_bytes = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        trust = IssuerTrustStore()
        trust.register_key(
            key_id="test-key-01", issuer_id="trusted-assessor-org",
            public_key=base64.b64encode(public_bytes).decode("ascii"),
            valid_from="2026-01-01T00:00:00Z",
            valid_until="2027-01-01T00:00:00Z",
            authorised_scopes=["production-assessment"],
        )
        point.provenance_trust_store = trust if trust_store else None

        ava = registry.get("ava-refund-agent-42")
        attestation = {
            "attestation_version": "0.1.0",
            "ava_id": ava["ava_id"],
            "ava_hash": ava["artifact_hash"],
            "issuer_id": "trusted-assessor-org",
            "key_id": "test-key-01",
            "assessor_id": "test-assessor",
            "organisation": "Zero-TAF tests",
            "assessment_scope": "production-assessment",
            "signed_at": "2026-11-20T00:00:00Z",
            "algorithm": "Ed25519",
        }
        signed = json.dumps(attestation, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=False).encode("utf-8")
        attestation["signature"] = base64.b64encode(private_key.sign(signed)).decode("ascii")
        action = fixture.action(registry)
        action["vulnerability_assessment_attestations"] = [{
            "ava_id": ava["ava_id"], "attestation": attestation,
        }]
        return point, chain, subject, store, action, attestation

    def test_valid_attestation_is_bound_to_decision_record(self):
        point, chain, subject, store, action, _ = self.configured_attested_world()
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "permit")
        provenance = result.record["ava_provenance"][0]
        self.assertEqual(provenance["provenance_status"], "verified")
        self.assertEqual(provenance["snapshot_binding"], "verified")
        self.assertEqual(provenance["signature_verification"], "verified")
        self.assertEqual(provenance["issuer_trust"], "trusted")
        self.assertEqual(provenance["scope_authorisation"], "authorised")
        self.assertEqual(provenance["issuer_id"], "trusted-assessor-org")
        self.assertEqual(provenance["ava_id"], "ava-refund-agent-42")
        self.assertTrue(provenance["attestation_hash"].startswith("zt-sha256:"))

    def test_missing_trust_store_fails_closed_before_credential(self):
        point, chain, subject, store, action, _ = self.configured_attested_world(trust_store=False)
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIsNone(result.credential)
        self.assertEqual(result.record["rule_applied"], "POL-AVA-PROVENANCE-FAIL")

    def test_missing_attestation_fails_closed(self):
        point, chain, subject, store, action, _ = self.configured_attested_world()
        action["vulnerability_assessment_attestations"] = []
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIsNone(result.credential)
        self.assertEqual(result.record["rule_applied"], "POL-AVA-PROVENANCE-FAIL")

    def test_invalid_signature_fails_closed(self):
        point, chain, subject, store, action, attestation = self.configured_attested_world()
        attestation["signed_at"] = "2026-11-21T00:00:00Z"
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIsNone(result.credential)

    def test_policy_issuer_allow_list_is_enforced(self):
        point, chain, subject, store, action, _ = self.configured_attested_world(
            accepted_issuer="different-issuer"
        )
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIn("issuer is not accepted", " ".join(result.trace))

    def test_policy_assessment_scope_is_enforced(self):
        point, chain, subject, store, action, _ = self.configured_attested_world(
            required_scope="independent-assessment"
        )
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIn("scope does not match", " ".join(result.trace))

    def _with_historical_trust(self, *, ledger=True):
        point, chain, subject, store, action, _ = self.configured_attested_world()
        decision_class = next(iter(point.policy.classes.values()))
        decision_class["provenance_assurance"]["require_historical_trust_binding"] = True
        trust_ledger = TrustConfigurationLedger()
        trust_ledger.append(point.provenance_trust_store,
                            observed_at="2026-11-20T00:00:00Z",
                            reason="test trust configuration activation")
        point.provenance_trust_ledger = trust_ledger if ledger else None
        return point, chain, subject, store, action, trust_ledger

    def test_historical_trust_snapshot_is_bound_to_decision_record(self):
        point, chain, subject, store, action, ledger = self._with_historical_trust()
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "permit")
        reference = result.record["ava_provenance"][0]
        self.assertEqual(reference["historical_verification_status"],
                         "verified_under_recorded_trust")
        entry = ledger.export()["entries"][0]
        self.assertEqual(reference["trust_snapshot_id"], entry["snapshot_id"])
        self.assertEqual(reference["trust_ledger_entry_hash"], entry["entry_hash"])
        self.assertEqual(reference["trust_configuration_hash"], entry["snapshot_hash"])

    def test_required_historical_trust_without_ledger_fails_closed(self):
        point, chain, subject, store, action, _ = self._with_historical_trust(ledger=False)
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIsNone(result.credential)
        self.assertEqual(result.record["rule_applied"], "POL-AVA-TRUST-HISTORY-FAIL")

    def test_required_historical_trust_fails_closed_in_shadow_mode(self):
        point, chain, subject, store, action, _ = self._with_historical_trust(ledger=False)
        decision_class = next(iter(point.policy.classes.values()))
        decision_class["shadow"] = True
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertTrue(result.enforced)
        self.assertIsNone(result.credential)
        self.assertEqual(result.record["rule_applied"], "POL-AVA-TRUST-HISTORY-FAIL")

    def test_tampered_trust_ledger_fails_closed(self):
        point, chain, subject, store, action, ledger = self._with_historical_trust()
        ledger._entries[0]["reason"] = "tampered after recording"
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIsNone(result.credential)
        self.assertEqual(result.record["rule_applied"], "POL-AVA-TRUST-HISTORY-FAIL")

    def test_malformed_trust_ledger_export_fails_closed(self):
        point, chain, subject, store, action, _ = self._with_historical_trust()

        class MalformedLedger:
            def export(self):
                return {"trust_ledger_version": "0.1.0", "entries": [], "head": []}

        point.provenance_trust_ledger = MalformedLedger()
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIsNone(result.credential)
        self.assertEqual(result.record["rule_applied"], "POL-AVA-TRUST-HISTORY-FAIL")

    def test_unresolved_trust_fingerprint_fails_closed(self):
        point, chain, subject, store, action, ledger = self._with_historical_trust()
        ledger._entries.clear()
        result = point.run(action, chain, NOW, subject)
        self.assertEqual(result.verdict, "deny")
        self.assertIsNone(result.credential)
        self.assertEqual(result.record["rule_applied"], "POL-AVA-TRUST-HISTORY-FAIL")

    def test_later_revocation_does_not_rewrite_historical_decision_reference(self):
        point, chain, subject, store, action, ledger = self._with_historical_trust()
        result = point.run(action, chain, NOW, subject)
        reference_before = dict(result.record["ava_provenance"][0])
        point.provenance_trust_store.revoke_key("test-key-01")
        ledger.append(point.provenance_trust_store,
                      observed_at="2026-11-25T00:00:00Z",
                      reason="test issuer key revocation")
        self.assertEqual(result.record["ava_provenance"][0], reference_before)
        valid, reason = TrustConfigurationLedger.verify_export(ledger.export())
        self.assertTrue(valid, reason)
        self.assertEqual(reference_before["historical_verification_status"],
                         "verified_under_recorded_trust")

    def test_policy_rejects_historical_binding_without_provenance_requirement(self):
        point, chain, subject, store, action, _ = self.configured_attested_world()
        decision_class = next(iter(point.policy.classes.values()))
        decision_class["provenance_assurance"]["required"] = False
        decision_class["provenance_assurance"]["require_historical_trust_binding"] = True
        with self.assertRaises(Exception):
            validate_policy(point.policy.policy)

    def test_policy_rejects_non_boolean_historical_binding_setting(self):
        point, chain, subject, store, action, _ = self.configured_attested_world()
        decision_class = next(iter(point.policy.classes.values()))
        decision_class["provenance_assurance"]["require_historical_trust_binding"] = "true"
        with self.assertRaises(Exception):
            validate_policy(point.policy.policy)

    def test_policy_rejects_provenance_without_required_ava_assurance(self):
        point, chain, subject, store, action, _ = self.configured_attested_world()
        decision_class = next(iter(point.policy.classes.values()))
        decision_class["vulnerability_assurance"]["required"] = False
        with self.assertRaises(Exception):
            validate_policy(point.policy.policy)


class TestAgenticOperationsAdapters(unittest.TestCase):
    def test_card_loads_and_fragment_maps(self):
        card = load_discovery_card(ROOT / "examples" / "card.json")
        classes, register = card_to_policy_fragment(card)
        self.assertEqual(len(classes), 1)
        self.assertEqual(classes[0]["id"], "refund-agent-42.payments-api.refund")
        self.assertEqual(classes[0]["escalation"]["bound"], 200)
        self.assertIn(classes[0]["id"], register)

    def test_profile_subject_binding(self):
        profile = load_profile(ROOT / "examples" / "profile.json")
        self.assertEqual(profile_to_subject(profile), "refund-agent-42")

    def test_bootstrap_mandate_verifies_in_chain(self):
        from ztaf_mandate.chain import verify_chain
        private, public = generate_key(bytes.fromhex("bb" * 32))
        keys = DictKeyProvider({KID: public})
        root = mint(private, {
            "zt_mandate_version": "0.1.0",
            "mandate_id": "ZT-MND-T-ROOT2",
            "mandate_version": 1,
            "issuer": "operations-director",
            "issuer_key_id": KID,
            "subject": "payments-desk",
            "originator": "test operations principal",
            "outcomes": ["issue customer refunds within the payments policy"],
            "constraints": [
                {"type": "outcome-scope", "value": ["issue customer refunds within the payments policy"]},
                {"type": "resource-scope", "value": ["payments-api"]},
                {"type": "budget", "value": {"unit": "EUR", "amount": 5000}},
                {"type": "parameter-bound", "value": {"field": "amount", "op": "max", "bound": 500}},
            ],
            "escalation": {"threshold": "refund above EUR 200", "channel": "oversight"},
            "validity": {"not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"},
            "required_grade": "TG-2",
            "revocation": {"method": "status-list", "endpoint": "file:test"},
        })
        card = load_discovery_card(ROOT / "examples" / "card.json")
        profile = load_profile(ROOT / "examples" / "profile.json")
        boot = bootstrap(card, profile, private, KID, root, NOW)
        result = verify_chain([root, boot["mandate"]], keys, NOW, lambda m: False,
                              subject=profile_to_subject(profile))
        self.assertTrue(result.ok, result.reason)
        self.assertEqual(boot["registry_entry"]["required_grade"], "TG-2")


if __name__ == "__main__":
    unittest.main()
