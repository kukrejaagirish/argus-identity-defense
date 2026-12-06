"""
Kerberos Threat Hunting Engine
Detects Kerberoasting (T1558.003), AS-REP Roasting (T1558.004),
and Unconstrained / Constrained Kerberos Delegation (T1558.001).
"""

from typing import Dict, List, Any

# UAC Bitmask flags
UAC_DONT_REQ_PREAUTH = 0x400000      # 4194304 (AS-REP Roastable)
UAC_TRUSTED_FOR_DELEGATION = 0x80000 # 524288 (Unconstrained Delegation)
UAC_ACCOUNTDISABLE = 0x0002          # 2
UAC_DONT_EXPIRE_PASSWORD = 0x10000   # 65536
UAC_NOT_DELEGATED = 0x100000         # 1048576 (Protected from delegation)

class KerberosHunter:
    """Audits Active Directory accounts for Kerberos protocol exploitation vectors."""

    def __init__(self, domain_data: Dict[str, Any]):
        self.domain = domain_data.get("domain", "CORP.LOCAL")
        self.users = domain_data.get("users", [])
        self.computers = domain_data.get("computers", [])

    def audit_kerberoasting(self) -> List[Dict[str, Any]]:
        """Identify user accounts with Service Principal Names (SPNs) vulnerable to offline cracking."""
        vulnerable = []
        for user in self.users:
            uac = user.get("userAccountControl", 0)
            if uac & UAC_ACCOUNTDISABLE:
                continue  # Skip disabled accounts

            spns = user.get("servicePrincipalNames", [])
            if spns:
                enc_types = user.get("supportedEncryptionTypes", ["RC4_HMAC_MD5"])
                is_weak_enc = any(e in ["RC4", "RC4_HMAC", "RC4_HMAC_MD5", "DES"] for e in enc_types)
                admin_count = user.get("adminCount", 0)
                
                severity = "CRITICAL" if admin_count == 1 else ("HIGH" if is_weak_enc else "MEDIUM")
                
                vulnerable.append({
                    "samAccountName": user.get("samAccountName"),
                    "distinguishedName": user.get("distinguishedName"),
                    "servicePrincipalNames": spns,
                    "supportedEncryptionTypes": enc_types,
                    "isWeakEncryption": is_weak_enc,
                    "adminCount": admin_count,
                    "mitre_technique": "T1558.003 (Steal or Forge Kerberos Tickets: Kerberoasting)",
                    "severity": severity,
                    "recommendation": "Migrate SPN to Group Managed Service Account (gMSA) with AES-256 and 128-bit key rotation."
                })
        return vulnerable

    def audit_asrep_roasting(self) -> List[Dict[str, Any]]:
        """Identify accounts with Kerberos pre-authentication disabled (DONT_REQ_PREAUTH)."""
        vulnerable = []
        for user in self.users:
            uac = user.get("userAccountControl", 0)
            if uac & UAC_ACCOUNTDISABLE:
                continue

            if uac & UAC_DONT_REQ_PREAUTH:
                admin_count = user.get("adminCount", 0)
                pwd_last_set_days = user.get("passwordAgeDays", 180)
                severity = "CRITICAL" if admin_count == 1 else "HIGH"
                
                vulnerable.append({
                    "samAccountName": user.get("samAccountName"),
                    "distinguishedName": user.get("distinguishedName"),
                    "userAccountControl": uac,
                    "adminCount": admin_count,
                    "passwordAgeDays": pwd_last_set_days,
                    "mitre_technique": "T1558.004 (Steal or Forge Kerberos Tickets: AS-REP Roasting)",
                    "severity": severity,
                    "recommendation": "Enable Kerberos pre-authentication immediately by removing DONT_REQ_PREAUTH UAC flag."
                })
        return vulnerable

    def audit_delegation(self) -> List[Dict[str, Any]]:
        """Identify Unconstrained and Constrained Delegation risks on Computers and Users."""
        vulnerable = []
        all_objects = self.users + self.computers
        for obj in all_objects:
            uac = obj.get("userAccountControl", 0)
            if uac & UAC_ACCOUNTDISABLE:
                continue

            sam = obj.get("samAccountName")
            obj_type = "Computer" if sam.endswith("$") else "User"
            is_dc = "Domain Controllers" in obj.get("memberOf", [])

            # Check Unconstrained Delegation
            if (uac & UAC_TRUSTED_FOR_DELEGATION) and not is_dc:
                vulnerable.append({
                    "samAccountName": sam,
                    "type": obj_type,
                    "delegation_type": "Unconstrained Delegation",
                    "userAccountControl": uac,
                    "mitre_technique": "T1558.001 (Steal or Forge Kerberos Tickets: Unconstrained Delegation)",
                    "severity": "CRITICAL",
                    "impact": "TGTs of any user connecting to this host are cached in LSASS and extractable by an attacker.",
                    "recommendation": "Remove TRUSTED_FOR_DELEGATION flag; transition to Resource-Based Constrained Delegation (RBCD)."
                })

            # Check Constrained Delegation with Protocol Transition (S4U2Self)
            allowed_to_delegate = obj.get("msDS-AllowedToDelegateTo", [])
            trusted_to_auth = obj.get("trustedToAuthForDelegation", False)
            if allowed_to_delegate and trusted_to_auth:
                vulnerable.append({
                    "samAccountName": sam,
                    "type": obj_type,
                    "delegation_type": "Constrained Delegation with Protocol Transition (S4U2Self)",
                    "allowed_services": allowed_to_delegate,
                    "mitre_technique": "T1558.001 (Kerberos Delegation Protocol Abuse)",
                    "severity": "HIGH",
                    "impact": "Host can impersonate arbitrary users to targeted services without user authentication.",
                    "recommendation": "Enforce strict Kerberos-only delegation or configure target accounts with 'Account is sensitive and cannot be delegated'."
                })

        return vulnerable

    def run_full_kerberos_audit(self) -> Dict[str, Any]:
        """Execute full Kerberos attack vector assessment."""
        kerberoastable = self.audit_kerberoasting()
        asrep = self.audit_asrep_roasting()
        delegation = self.audit_delegation()
        
        total_flaws = len(kerberoastable) + len(asrep) + len(delegation)
        critical_count = sum(1 for f in kerberoastable + asrep + delegation if f.get("severity") == "CRITICAL")

        return {
            "domain": self.domain,
            "total_kerberos_flaws": total_flaws,
            "critical_flaws": critical_count,
            "kerberoasting": {
                "count": len(kerberoastable),
                "findings": kerberoastable
            },
            "asrep_roasting": {
                "count": len(asrep),
                "findings": asrep
            },
            "delegation": {
                "count": len(delegation),
                "findings": delegation
            }
        }
