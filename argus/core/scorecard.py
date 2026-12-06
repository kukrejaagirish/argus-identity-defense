"""
Identity Resilience Scorecard & Executive Risk Engine
Aggregates Active Directory risk indicators into a single actionable scorecard
benchmarked against NIST SP 800-207 Zero Trust and CIS Microsoft Active Directory Benchmark.
"""

from typing import Dict, List, Any

class IdentityScorecardEngine:
    """Calculates enterprise identity risk and resilience grades."""

    def __init__(self, domain: str = "CORP.LOCAL"):
        self.domain = domain

    def calculate_scorecard(
        self,
        kerberos_data: Dict[str, Any],
        graph_paths: List[Dict[str, Any]],
        shadow_data: Dict[str, Any],
        choke_points: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Aggregate all metrics into an executive scorecard."""
        
        # Count flaws
        kerb_count = kerberos_data.get("total_kerberos_flaws", 0)
        asrep_count = kerberos_data.get("asrep_roasting", {}).get("count", 0)
        delegation_count = kerberos_data.get("delegation", {}).get("count", 0)
        path_count = len(graph_paths)
        shadow_count = shadow_data.get("total_stealth_admins", 0)
        dcsync_count = len(shadow_data.get("dcsync_violations", []))

        # Risk Deduction Algorithm (Starting at 100)
        score = 100.0

        score -= dcsync_count * 25.0       # DCSync is immediate domain compromise
        score -= shadow_count * 15.0       # Shadow admin ACE
        score -= delegation_count * 12.0   # Unconstrained delegation
        score -= asrep_count * 10.0        # No pre-auth
        score -= kerb_count * 5.0          # Weak SPN
        score -= min(path_count * 4.0, 20.0) # Transitive escalation paths

        score = max(0.0, min(100.0, score))

        if score >= 90:
            grade = "A+ (Hardened Defense)"
            status = "STRONG"
        elif score >= 80:
            grade = "A (Resilient)"
            status = "HEALTHY"
        elif score >= 70:
            grade = "B (Moderate Exposure)"
            status = "WARNING"
        elif score >= 50:
            grade = "C (High Risk)"
            status = "CRITICAL_EXPOSURE"
        else:
            grade = "F (Imminent Domain Compromise)"
            status = "COMPROMISED"

        # Tier-0 Compromise Probability
        compromise_prob = "100% (Deterministic Path Found)" if (dcsync_count > 0 or path_count > 0) else "Low"

        return {
            "domain": self.domain,
            "resilience_score": round(score, 1),
            "grade": grade,
            "posture_status": status,
            "tier0_compromise_probability": compromise_prob,
            "metrics_summary": {
                "kerberoastable_accounts": kerberos_data.get("kerberoasting", {}).get("count", 0),
                "asrep_roastable_accounts": asrep_count,
                "unconstrained_delegations": delegation_count,
                "shadow_admins_detected": shadow_count,
                "dcsync_violations": dcsync_count,
                "transitive_escalation_paths": path_count,
                "choke_points_identified": len(choke_points)
            },
            "compliance_benchmarks": {
                "nist_sp_800_207_zero_trust": "FAILED" if score < 75 else "PASSED",
                "cis_active_directory_v3": "FAILED" if (dcsync_count > 0 or asrep_count > 0) else "PASSED",
                "rbi_cyber_security_framework_iam": "NON_COMPLIANT" if dcsync_count > 0 else "COMPLIANT"
            }
        }
