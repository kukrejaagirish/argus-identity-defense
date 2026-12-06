# ARGUS v1.0.0 — Enterprise Active Directory & Identity Threat Graph Engine

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT)
[![Tests: 13/13 Passing](https://img.shields.io/badge/tests-13%2F13%20passed-brightgreen.svg)](tests/test_argus.py)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v14.1%20Compliant-orange.svg)](https://attack.mitre.org/)
[![NIST Zero Trust](https://img.shields.io/badge/NIST-SP%20800--207%20Aligned-purple.svg)](https://csrc.nist.gov/pubs/sp/800/207/final)
[![Architecture: Zero Dependency](https://img.shields.io/badge/core%20deps-zero-success.svg)](#-local-installation--quickstart)

> **Authored by:** **Mr. Girish Ramesh Kukreja**  
> *Cybersecurity Researcher* | [`kukrejaagirish@gmail.com`](mailto:kukrejaagirish@gmail.com) | [GitHub Profile](https://github.com/kukrejaagirish) | [LinkedIn](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)

---

## 🏛️ Executive Architecture Overview

**ARGUS** is an enterprise-grade Active Directory and Identity Threat Graph analysis engine engineered to autonomously map, detect, and remediate stealthy identity-based attack vectors across enterprise Windows Server and hybrid Azure AD / Entra ID environments.

Modern APT actors and ransomware syndicates rarely exploit unpatched software; they abuse legitimate Active Directory relationships, misconfigured Kerberos tickets, and forgotten Discretionary Access Control Lists (DACLs) to achieve transitive domain dominance. ARGUS operates without external dependencies to deliver instant threat visibility across:

1. **Kerberos Protocol Abuse (T1558)**: Detection of Kerberoasting (RC4 vs AES), AS-REP Roasting (`DONT_REQ_PREAUTH`), and Unconstrained Delegation (`TRUSTED_FOR_DELEGATION`).
2. **Identity Attack Graph Traversal**: Directed graph algorithms (BFS / Dijkstra) mapping transitive escalation paths from low-privilege service accounts to Tier-0 (Domain Admins / Enterprise Admins / DC01).
3. **Shadow Admin & DCSync Sentinel**: Identification of stealth administrative power outside standard security groups (`GenericAll`, `WriteDacl`, `ResetPassword`, and `DS-Replication-Get-Changes-All`).
4. **Automated GPO & PowerShell Remediation**: Instant generation of PowerShell hardening directives and Microsoft Enterprise Access Model (Tier 0 / Tier 1 / Tier 2) policies.

```
                          ┌──────────────────────────────────────┐
                          │     Enterprise Active Directory      │
                          │   (LDAP / Kerberos / ACL / Objects)  │
                          └──────────────────┬───────────────────┘
                                             │
                      ┌──────────────────────┼──────────────────────┐
                      ▼                      ▼                      ▼
           ┌──────────────────────┐┌──────────────────────┐┌──────────────────────┐
           │   Kerberos Hunter    ││  Attack Graph Engine ││Shadow Admin Sentinel │
           │  • T1558.003 (RC4)   ││  • Shortest Path     ││  • T1003.006 (DCSync)│
           │  • T1558.004 (PreAuth││  • Transitive Hops   ││  • Stealth DACL ACEs │
           │  • T1558.001 (Deleg) ││  • Choke Points      ││  • GenericAll Abuse  │
           └──────────┬───────────┘└──────────┬───────────┘└──────────┬───────────┘
                      │                      │                      │
                      └──────────────────────┼──────────────────────┘
                                             ▼
                          ┌──────────────────────────────────────┐
                          │   Identity Scorecard & GPO Engine    │
                          │  • Resilience Index (0 - 100)        │
                          │  • NIST SP 800-207 Zero Trust Grade  │
                          │  • Automated PowerShell Remediation  │
                          └──────────────────────────────────────┘
```

---

## 📸 Operational Telemetry & Identity Threat Scorecards

*Clicking any operational telemetry screenshot below retains full native repository navigation within GitHub:*

### 1. Kerberos Hunter — Protocol Threat Audit (T1558.003, T1558.004, T1558.001)
Audits active service accounts for offline password cracking vectors, weak RC4 encryption, pre-authentication bypass, and unconstrained delegation.

[<img src="https://airtap.ai/files/blob_NRvPrzzWDhyS2cNcaQXcHNhSpImI/argus_kerberos_audit.png" width="100%" alt="ARGUS Kerberos Protocol Threat Audit Screenshot" />](https://github.com/kukrejaagirish/argus-identity-defense#-operational-telemetry--identity-threat-scorecards)

### 2. Attack Graph Engine — Transitive Escalation Paths & Choke Point Discovery
Performs directed graph traversal to uncover multi-hop escalation routes to Tier-0 and pinpoints critical choke points whose remediation severs multiple attack paths.

[<img src="https://airtap.ai/files/blob_Mf7050Sr4Y3yGhW10GL14FlO4fkN/argus_attack_graph.png" width="100%" alt="ARGUS Attack Graph Traversal Screenshot" />](https://github.com/kukrejaagirish/argus-identity-defense#-operational-telemetry--identity-threat-scorecards)

### 3. Shadow Admin Sentinel — DCSync Abuse & Stealth ACL Permissions
Detects hidden administrative control granted via object DACLs (`DS-Replication-Get-Changes-All`, `GenericAll`, `WriteDacl`) bypassing standard group memberships.

[<img src="https://airtap.ai/files/blob_AesXEKx51tUMoTVfsutUp9HEiSS7/argus_shadow_admins.png" width="100%" alt="ARGUS Shadow Admin and DCSync Audit Screenshot" />](https://github.com/kukrejaagirish/argus-identity-defense#-operational-telemetry--identity-threat-scorecards)

### 4. Identity Resilience Scorecard & Zero Trust GPO Hardening
Executive risk scorecard benchmarked against NIST SP 800-207, CIS Active Directory v3.0, and RBI Cyber Security IAM guidelines with automated PowerShell hardening scripts.

[<img src="https://airtap.ai/files/blob_WeAdtKtDL9NANnSzkDOz7bwWokrM/argus_resilience_scorecard.png" width="100%" alt="ARGUS Executive Resilience Scorecard Screenshot" />](https://github.com/kukrejaagirish/argus-identity-defense#-operational-telemetry--identity-threat-scorecards)

---

## 🛡️ Core Threat Vectors Audited

| MITRE ATT&CK ID | Threat Vector | Technical Mechanism | Severity | Remediation Strategy |
|:---|:---|:---|:---:|:---|
| **T1558.003** | Kerberoasting | SPN registered to user accounts with weak `RC4_HMAC` cipher | **HIGH** | Transition to gMSA with AES-256 and 128-bit key rotation |
| **T1558.004** | AS-REP Roasting | `DONT_REQ_PREAUTH` flag enabled in `userAccountControl` | **CRITICAL** | Enforce Kerberos pre-authentication via PowerShell |
| **T1558.001** | Unconstrained Delegation | `TRUSTED_FOR_DELEGATION` enabled on non-DC machines | **CRITICAL** | Transition to Resource-Based Constrained Delegation (RBCD) |
| **T1003.006** | DCSync Rights Abuse | `DS-Replication-Get-Changes-All` ACE on Domain Head | **CRITICAL** | Immediately revoke directory replication ACEs for non-DC entities |
| **T1078.002** | Shadow Admin Escalation | `GenericAll` / `WriteDacl` on `Domain Admins` or Tier-0 objects | **CRITICAL** | Strip unauthorized ACEs and audit `AdminSDHolder` permissions |
| **T1068** | Transitive Group Abuse | Multi-hop nesting from contractor/dev groups to Tier-0 | **HIGH** | Enforce Microsoft Enterprise Access Model (Tier 0/1/2 separation) |

---

## 🚀 Local Installation & Quickstart

ARGUS is engineered with **zero external third-party dependencies** and runs seamlessly across Windows PowerShell, Linux, and macOS.

### 1. Clone Repository
```bash
git clone https://github.com/kukrejaagirish/argus-identity-defense.git
cd argus-identity-defense
```

### 2. Run Full Comprehensive Identity Audit
```bash
python -m argus.cli full-audit
```

### 3. Run Individual Audit Modules
```bash
# 1. Audit Kerberoasting, AS-REP, and Delegation vectors
python -m argus.cli kerberos-audit

# 2. Map multi-hop attack paths and discover choke points
python -m argus.cli attack-graph

# 3. Detect DCSync privileges and stealth Shadow Administrators
python -m argus.cli shadow-admins

# 4. Export machine-readable JSON threat report
python -m argus.cli full-audit --export-json domain_threat_report.json
```

---

## 🧪 Comprehensive Unit Test Suite

ARGUS maintains a 100% pass rate across its test suite verifying all graph traversals, Kerberos bitmask evaluations, and ACL parsing:

```bash
python -m unittest tests/test_argus.py -v
```

```
test_asrep_roasting_detection (tests.test_argus.TestArgusIdentityDefense.test_asrep_roasting_detection) ... ok
test_choke_point_identification (tests.test_argus.TestArgusIdentityDefense.test_choke_point_identification) ... ok
test_dcsync_privilege_detection (tests.test_argus.TestArgusIdentityDefense.test_dcsync_privilege_detection) ... ok
test_find_all_paths_to_tier0 (tests.test_argus.TestArgusIdentityDefense.test_find_all_paths_to_tier0) ... ok
test_full_kerberos_audit_summary (tests.test_argus.TestArgusIdentityDefense.test_full_kerberos_audit_summary) ... ok
test_kerberoasting_detection (tests.test_argus.TestArgusIdentityDefense.test_kerberoasting_detection) ... ok
test_powershell_remediation_generation (tests.test_argus.TestArgusIdentityDefense.test_powershell_remediation_generation) ... ok
test_resilience_scorecard_calculation (tests.test_argus.TestArgusIdentityDefense.test_resilience_scorecard_calculation) ... ok
test_shadow_admin_full_audit (tests.test_argus.TestArgusIdentityDefense.test_shadow_admin_full_audit) ... ok
test_stealth_shadow_admin_detection (tests.test_argus.TestArgusIdentityDefense.test_stealth_shadow_admin_detection) ... ok
test_tiered_admin_model_spec (tests.test_argus.TestArgusIdentityDefense.test_tiered_admin_model_spec) ... ok
test_transitive_shortest_path (tests.test_argus.TestArgusIdentityDefense.test_transitive_shortest_path) ... ok
test_unconstrained_delegation_detection (tests.test_argus.TestArgusIdentityDefense.test_unconstrained_delegation_detection) ... ok

----------------------------------------------------------------------
Ran 13 tests in 0.001s

OK
```

---

## 📜 Compliance & Regulatory Mapping

ARGUS automates compliance validation across leading cybersecurity frameworks:

- **NIST SP 800-207 Zero Trust Architecture**: Enforces continuous verification, least privilege, and explicit session boundary separation.
- **CIS Microsoft Active Directory Benchmark v3.0**: Verifies encryption types, pre-authentication flags, and privileged object ACL inheritance.
- **RBI Cyber Security Framework for Banks (IAM Controls)**: Identifies unauthorized privilege escalation paths and orphaned high-privilege service accounts.

---

## 👤 Author & Research Attribution

**Mr. Girish Ramesh Kukreja**  
*Cybersecurity Researcher*  
- **Email:** [`kukrejaagirish@gmail.com`](mailto:kukrejaagirish@gmail.com)  
- **GitHub:** [`@kukrejaagirish`](https://github.com/kukrejaagirish)  
- **LinkedIn:** [Girish Ramesh Kukreja](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)  

---
*Developed for enterprise threat hunting, red teaming, and Active Directory security hardening.*
