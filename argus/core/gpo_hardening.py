"""
Active Directory Defensive Hardening & Policy Generator Engine
Generates PowerShell remediation commands, GPO hardening templates,
Tiered Administration models, and NIST SP 800-207 Zero Trust compliance benchmarks.
"""

from typing import Dict, List, Any

class GPOHardeningEngine:
    """Produces enterprise hardening templates and PowerShell scripts for AD mitigation."""

    def __init__(self, domain: str = "CORP.LOCAL"):
        self.domain = domain

    def generate_powershell_remediation(self, findings: Dict[str, Any]) -> List[str]:
        """Generate copy-paste ready PowerShell commands for Active Directory admins."""
        commands = []
        commands.append("# ================================================================")
        commands.append(f"# ARGUS DEFENSIVE REMEDIATION SCRIPT - DOMAIN: {self.domain}")
        commands.append("# Authored by Mr. Girish Ramesh Kukreja, Cybersecurity Researcher")
        commands.append("# ================================================================\n")

        # 1. Kerberoasting Fixes (Force AES256, remove weak RC4)
        kerb_findings = findings.get("kerberos", {}).get("kerberoasting", {}).get("findings", [])
        if kerb_findings:
            commands.append("# [1] Mitigate Kerberoasting: Force AES-256 on Service Accounts")
            for item in kerb_findings:
                sam = item.get("samAccountName")
                commands.append(
                    f"Set-ADUser -Identity '{sam}' -Replace @{{'msDS-SupportedEncryptionTypes'=0x18}} # Enforce AES128 + AES256"
                )
            commands.append("")

        # 2. AS-REP Roasting Fixes
        asrep_findings = findings.get("kerberos", {}).get("asrep_roasting", {}).get("findings", [])
        if asrep_findings:
            commands.append("# [2] Mitigate AS-REP Roasting: Re-enable Kerberos Pre-Authentication")
            for item in asrep_findings:
                sam = item.get("samAccountName")
                commands.append(
                    f"Set-ADAccountControl -Identity '{sam}' -DoesNotRequirePreAuth $false"
                )
            commands.append("")

        # 3. Delegation Fixes
        delegation_findings = findings.get("kerberos", {}).get("delegation", {}).get("findings", [])
        if delegation_findings:
            commands.append("# [3] Mitigate Unconstrained Delegation")
            for item in delegation_findings:
                sam = item.get("samAccountName")
                commands.append(
                    f"Set-ADAccountControl -Identity '{sam}' -TrustedForDelegation $false"
                )
            commands.append("")

        # 4. Shadow Admin ACL Remediations
        shadow_findings = findings.get("shadow_admins", {}).get("shadow_admins", [])
        if shadow_findings:
            commands.append("# [4] Revoke Dangerous ACLs / Shadow Admin ACEs")
            for item in shadow_findings:
                principal = item.get("principal")
                target = item.get("target_object")
                commands.append(
                    f"# Revoke ACE: Remove-ADObjectAccess -Identity '{target}' -Principal '{principal}'"
                )
            commands.append("")

        # 5. Protected Users Group Enrolment
        commands.append("# [5] Protect Tier-0 Accounts via 'Protected Users' Security Group")
        commands.append("Add-ADGroupMember -Identity 'Protected Users' -Members 'DA_ADMIN_01', 'DA_BACKUP'")
        
        return commands

    def generate_tiered_admin_model(self) -> Dict[str, Any]:
        """Defines Microsoft Enterprise Access Model (Tier 0, Tier 1, Tier 2)."""
        return {
            "model": "Microsoft Enterprise Access Model / Active Directory Tiering",
            "tier_0": {
                "name": "Control Plane / Identity Core",
                "assets": ["Domain Controllers", "AD FS", "PKI/CA", "Tier-0 Admins"],
                "rules": [
                    "Zero logon from Tier-1 or Tier-2 machines.",
                    "Enforce Dedicated Privileged Access Workstations (PAWs).",
                    "Add all Tier-0 accounts to 'Protected Users' group.",
                    "Disable NTLM and Kerberos RC4 authentication."
                ]
            },
            "tier_1": {
                "name": "Management Plane / Enterprise Servers & Apps",
                "assets": ["Database Servers", "Application Servers", "Cloud Connectors"],
                "rules": [
                    "Server admins cannot log into Tier-0 or Tier-2.",
                    "LAPS (Local Administrator Password Solution) strictly enforced on all servers."
                ]
            },
            "tier_2": {
                "name": "User Plane / Workstations & Devices",
                "assets": ["Employee Laptops", "Desktops", "Printers", "BYOD"],
                "rules": [
                    "No privileged domain credentials ever allowed to cache in LSASS.",
                    "Credential Guard enabled via GPO (Virtualization-based Security)."
                ]
            }
        }
