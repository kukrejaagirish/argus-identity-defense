"""Unit tests for ARGUS Enterprise Active Directory & Identity Threat Graph Engine.
Tests all core modules: KerberosHunter, AttackGraphEngine, ShadowAdminSentinel,
GPOHardeningEngine, and IdentityScorecardEngine.
Author: Mr. Girish Ramesh Kukreja, Cybersecurity Researcher
"""

import unittest
from argus.core.kerberos_hunter import KerberosHunter
from argus.core.attack_graph import AttackGraphEngine
from argus.core.shadow_admin import ShadowAdminSentinel
from argus.core.gpo_hardening import GPOHardeningEngine
from argus.core.scorecard import IdentityScorecardEngine

class TestArgusIdentityDefense(unittest.TestCase):
    def setUp(self):
        self.mock_scenario = {
            "domain": "CORP.CONTOSO.LOCAL",
            "domain_sid": "S-1-5-21-123456789-987654321-11223344",
            "users": [
                {
                    "sam_account_name": "krbtgt",
                    "sid": "S-1-5-21-123456789-987654321-11223344-502",
                    "is_tier0": True,
                    "service_principal_names": [],
                    "dont_req_preauth": False,
                    "trusted_for_delegation": False
                },
                {
                    "sam_account_name": "svc_sql",
                    "sid": "S-1-5-21-123456789-987654321-11223344-1101",
                    "is_tier0": False,
                    "service_principal_names": ["MSSQLSvc/sql01.corp.contoso.local:1433"],
                    "encryption_types": ["RC4_HMAC_MD5"],
                    "dont_req_preauth": False,
                    "trusted_for_delegation": False
                },
                {
                    "sam_account_name": "legacy_scanner",
                    "sid": "S-1-5-21-123456789-987654321-11223344-1102",
                    "is_tier0": False,
                    "service_principal_names": [],
                    "dont_req_preauth": True,
                    "trusted_for_delegation": False
                },
                {
                    "sam_account_name": "john.intern",
                    "sid": "S-1-5-21-123456789-987654321-11223344-1103",
                    "is_tier0": False,
                    "service_principal_names": [],
                    "dont_req_preauth": False,
                    "trusted_for_delegation": False
                }
            ],
            "computers": [
                {
                    "sam_account_name": "DC01$",
                    "is_tier0": True,
                    "trusted_for_delegation": False
                },
                {
                    "sam_account_name": "WEB-FRONT01$",
                    "is_tier0": False,
                    "trusted_for_delegation": True
                }
            ],
            "groups": [
                {"name": "Domain Admins", "sid": "S-1-5-21-123456789-987654321-11223344-512", "is_tier0": True, "members": ["admin_svc"]},
                {"name": "HelpDesk", "sid": "S-1-5-21-123456789-987654321-11223344-1050", "is_tier0": False, "members": ["john.intern"]},
                {"name": "Server Operators", "sid": "S-1-5-21-123456789-987654321-11223344-549", "is_tier0": True, "members": []}
            ],
            "acls": [
                {"principal": "john.intern", "target": "HelpDesk", "right": "MemberOf"},
                {"principal": "HelpDesk", "target": "svc_sql", "right": "GenericAll"},
                {"principal": "svc_sql", "target": "Domain Admins", "right": "WriteDacl"},
                {"principal": "Domain Admins", "target": "DC01$", "right": "GenericAll"},
                {"principal": "legacy_scanner", "target": "CORP.CONTOSO.LOCAL", "right": "DS-Replication-Get-Changes-All"}
            ]
        }

    def test_kerberoasting_detection(self):
        hunter = KerberosHunter(self.mock_scenario)
        findings = hunter.audit_kerberoasting()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["account"], "svc_sql")
        self.assertEqual(findings[0]["encryption_type"], "RC4_HMAC_MD5")

    def test_asrep_roasting_detection(self):
        hunter = KerberosHunter(self.mock_scenario)
        findings = hunter.audit_asrep_roasting()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["account"], "legacy_scanner")
        self.assertTrue(findings[0]["preauth_required"] is False)

    def test_unconstrained_delegation_detection(self):
        hunter = KerberosHunter(self.mock_scenario)
        findings = hunter.audit_unconstrained_delegation()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["host"], "WEB-FRONT01$")

    def test_full_kerberos_audit_summary(self):
        hunter = KerberosHunter(self.mock_scenario)
        full = hunter.run_full_audit()
        self.assertEqual(full["summary"]["kerberoastable_accounts"], 1)
        self.assertEqual(full["summary"]["asrep_roastable_accounts"], 1)
        self.assertEqual(full["summary"]["unconstrained_delegation_servers"], 1)

    def test_transitive_shortest_path(self):
        engine = AttackGraphEngine(self.mock_scenario)
        path = engine.find_shortest_path("john.intern", "Domain Admins")
        self.assertIsNotNone(path)
        self.assertEqual(len(path), 3)
        self.assertEqual(path[0]["from"], "john.intern")
        self.assertEqual(path[2]["to"], "Domain Admins")

    def test_find_all_paths_to_tier0(self):
        engine = AttackGraphEngine(self.mock_scenario)
        paths = engine.find_paths_to_tier0()
        self.assertTrue(len(paths) >= 1)
        target_found = any(p["target_tier0"] == "Domain Admins" for p in paths)
        self.assertTrue(target_found)

    def test_choke_point_identification(self):
        engine = AttackGraphEngine(self.mock_scenario)
        choke_points = engine.identify_choke_points()
        self.assertTrue(len(choke_points) > 0)
        choke_nodes = [cp["node"] for cp in choke_points]
        self.assertIn("HelpDesk", choke_nodes)

    def test_dcsync_privilege_detection(self):
        sentinel = ShadowAdminSentinel(self.mock_scenario)
        dcsync = sentinel.audit_dcsync_rights()
        self.assertEqual(len(dcsync), 1)
        self.assertEqual(dcsync[0]["principal"], "legacy_scanner")
        self.assertEqual(dcsync[0]["mitre_technique"], "T1003.006")

    def test_stealth_shadow_admin_detection(self):
        sentinel = ShadowAdminSentinel(self.mock_scenario)
        stealth = sentinel.audit_stealth_acls()
        self.assertTrue(len(stealth) >= 1)
        self.assertTrue(any(s["principal"] == "svc_sql" and s["right"] == "WriteDacl" for s in stealth))

    def test_shadow_admin_full_audit(self):
        sentinel = ShadowAdminSentinel(self.mock_scenario)
        audit = sentinel.run_full_audit()
        self.assertTrue(audit["total_anomalies"] >= 2)

    def test_powershell_remediation_generation(self):
        hardening = GPOHardeningEngine(self.mock_scenario)
        scripts = hardening.generate_powershell_hardening()
        self.assertIn("Disable_RC4_Kerberos.ps1", scripts)
        self.assertIn("Revoke_DCSync_Permissions.ps1", scripts)
        self.assertIn("Enforce_Kerberos_PreAuth.ps1", scripts)
        self.assertIn("Set-ADAccountControl", scripts["Enforce_Kerberos_PreAuth.ps1"])

    def test_tiered_admin_model_spec(self):
        hardening = GPOHardeningEngine(self.mock_scenario)
        model = hardening.generate_tiered_admin_model()
        self.assertIn("Tier 0", model)
        self.assertIn("Tier 1", model)
        self.assertIn("Tier 2", model)

    def test_resilience_scorecard_calculation(self):
        hunter = KerberosHunter(self.mock_scenario)
        kerb_res = hunter.run_full_audit()
        graph = AttackGraphEngine(self.mock_scenario)
        paths = graph.find_paths_to_tier0()
        shadow = ShadowAdminSentinel(self.mock_scenario).run_full_audit()

        score_engine = IdentityScorecardEngine(kerb_res, paths, shadow)
        card = score_engine.calculate_scorecard()

        self.assertLess(card["identity_resilience_index"], 100)
        self.assertTrue(card["posture_grade"] in ["B", "C", "D", "F"])
        self.assertEqual(card["compliance_alignment"]["nist_sp_800_207_zero_trust"], "FAIL")
        self.assertTrue(len(card["key_recommendations"]) > 0)

if __name__ == "__main__":
    unittest.main()
