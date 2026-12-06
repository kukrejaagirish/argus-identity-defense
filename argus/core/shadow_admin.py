"""
Shadow Admin & Stealth ACL Privilege Sentinel
Detects accounts with stealthy administrative control (DCSync, WriteDacl, GenericAll)
that do not appear in standard Domain Admins or Enterprise Admins groups.
"""

from typing import Dict, List, Any

# Dangerous Active Directory Extended Rights and Object ACEs
DANGEROUS_RIGHTS = {
    "DCSync": "DS-Replication-Get-Changes-All / DS-Replication-Get-Changes (Replicates entire domain NTLM hashes)",
    "GenericAll": "Full control over targeted AD object or group",
    "GenericWrite": "Ability to write arbitrary attributes (e.g. scriptPath, msDS-AllowedToDelegateTo)",
    "WriteDacl": "Modify Discretionary Access Control List (Grant oneself Domain Admin)",
    "WriteOwner": "Take ownership of object and subsequently grant full control",
    "AllExtendedRights": "All extended rights including password reset and credential replication",
    "ForceChangePassword": "Reset password of targeted privileged account without knowing current password"
}

class ShadowAdminSentinel:
    """Identifies hidden administrative privileges outside standard security groups."""

    def __init__(self, domain_data: Dict[str, Any]):
        self.domain = domain_data.get("domain", "CORP.LOCAL")
        self.users = {u.get("samAccountName", "").upper(): u for u in domain_data.get("users", [])}
        self.groups = {g.get("name", "").upper(): g for g in domain_data.get("groups", [])}
        self.acls = domain_data.get("acls", [])
        self.domain_admins = {"DOMAIN ADMINS", "ENTERPRISE ADMINS", "ADMINISTRATORS", "KEY ADMINS"}

    def detect_dcsync_accounts(self) -> List[Dict[str, Any]]:
        """Identify accounts holding DCSync replication rights on the Domain Head."""
        dcsync_findings = []
        for acl in self.acls:
            target = acl.get("target", "").upper()
            right = acl.get("right", "")
            principal = acl.get("principal", "").upper()

            is_domain_head = target in ["DOMAIN", "DOMAIN HEAD", self.domain.upper(), f"DC={self.domain.upper()}"]
            is_dcsync_right = right in ["DCSync", "DS-Replication-Get-Changes-All", "AllExtendedRights"]

            if is_domain_head and is_dcsync_right:
                user_obj = self.users.get(principal)
                is_legit_dc = False
                if user_obj:
                    member_of = [m.upper() for m in user_obj.get("memberOf", [])]
                    is_legit_dc = "DOMAIN CONTROLLERS" in member_of or principal.endswith("$")

                if not is_legit_dc:
                    dcsync_findings.append({
                        "principal": principal,
                        "target": target,
                        "right": right,
                        "mitre_technique": "T1003.006 (OS Credential Dumping: DCSync)",
                        "severity": "CRITICAL",
                        "description": "Account possesses directory replication rights capable of dumping entire domain krbtgt and user hashes.",
                        "remediation": f"Revoke DS-Replication-Get-Changes-All ACE for {principal} on the Domain object."
                    })
        return dcsync_findings

    def audit_shadow_admins(self) -> List[Dict[str, Any]]:
        """Identify users with stealthy takeover permissions over privileged groups or users."""
        shadow_admins = []
        for acl in self.acls:
            principal = acl.get("principal", "").upper()
            target = acl.get("target", "").upper()
            right = acl.get("right", "")

            # Target is a privileged group or high-value account
            if target in self.domain_admins or target.endswith("_ADMIN"):
                user_obj = self.users.get(principal)
                is_explicit_admin = False
                if user_obj:
                    member_of = [m.upper() for m in user_obj.get("memberOf", [])]
                    is_explicit_admin = any(da in member_of for da in self.domain_admins)

                if not is_explicit_admin and right in DANGEROUS_RIGHTS:
                    shadow_admins.append({
                        "principal": principal,
                        "target_object": target,
                        "granted_right": right,
                        "right_description": DANGEROUS_RIGHTS.get(right, right),
                        "mitre_technique": "T1078.002 (Valid Accounts: Domain Accounts / Shadow Admin)",
                        "severity": "CRITICAL" if right in ["GenericAll", "WriteDacl", "WriteOwner", "DCSync"] else "HIGH",
                        "attack_scenario": f"{principal} can abuse '{right}' on '{target}' to escalate to Tier-0 without group membership.",
                        "remediation": f"Remove ACE granting {right} to {principal} on {target}; audit AdminSDHolder permissions."
                    })

        return shadow_admins

    def run_full_shadow_admin_audit(self) -> Dict[str, Any]:
        """Run complete shadow admin & DCSync inspection."""
        dcsync = self.detect_dcsync_accounts()
        shadow_users = self.audit_shadow_admins()

        return {
            "domain": self.domain,
            "dcsync_violations": dcsync,
            "shadow_admins": shadow_users,
            "total_stealth_admins": len(dcsync) + len(shadow_users),
            "threat_verdict": "COMPROMISED_STEALTH_PERMISSIONS" if (dcsync or shadow_users) else "CLEAN_ACL_POSTURE"
        }
