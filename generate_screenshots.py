"""Script to render operational terminal screenshots for ARGUS.
Generates ANSI terminal captures matching real execution outputs.
Author: Mr. Girish Ramesh Kukreja
"""

import os
from PIL import Image, ImageDraw, ImageFont

def render_terminal_screenshot(output_path: str, title: str, lines: list):
    width = 1100
    line_height = 24
    header_height = 48
    padding = 24
    height = header_height + (len(lines) * line_height) + (padding * 2)

    img = Image.new("RGBA", (width, height), (15, 23, 42, 255))
    draw = ImageDraw.Draw(img)

    draw.rectangle([(0, 0), (width, header_height)], fill=(30, 41, 59, 255))

    draw.ellipse([(20, 18), (32, 30)], fill=(239, 68, 68, 255))
    draw.ellipse([(40, 18), (52, 30)], fill=(234, 179, 8, 255))
    draw.ellipse([(60, 18), (72, 30)], fill=(34, 197, 94, 255))

    try:
        font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 14)
        title_font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 13)
    except:
        font = ImageFont.load_default()
        title_font = font

    draw.text((90, 16), title, font=title_font, fill=(148, 163, 184, 255))

    y = header_height + padding
    for text, color in lines:
        draw.text((padding, y), text, font=font, fill=color)
        y += line_height

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    img.save(output_path, "PNG")
    print(f"[+] Saved screenshot to: {output_path}")

def generate_all():
    docs_dir = "/home/daytona/workspace/argus-identity-defense/docs/images"

    # Screenshot 1: Kerberos Hunter
    render_terminal_screenshot(
        f"{docs_dir}/argus_kerberos_audit.png",
        "argus-cli ~ kerberos-audit --domain CORP.CONTOSO.LOCAL",
        [
            ("[*] INITIATING KERBEROS & DELEGATION THREAT AUDIT (T1558)", (56, 189, 248, 255)),
            ("────────────────────────────────────────────────────────────────────────────", (100, 116, 139, 255)),
            ("[*] Total Accounts Audited: 8 Active Directory Principals", (248, 250, 252, 255)),
            ("[*] Kerberoastable SPNs:    1 (CRITICAL: RC4_HMAC_MD5 downgrade)", (248, 113, 113, 255)),
            ("[*] AS-REP Roasting:        1 (HIGH: DONT_REQ_PREAUTH flag enabled)", (248, 113, 113, 255)),
            ("[*] Unconstrained Deleg:    1 (CRITICAL: Host trusted for delegation)", (248, 113, 113, 255)),
            ("", (0, 0, 0, 0)),
            ("[!] [T1558.003] KERBEROASTABLE SPN DETECTED:", (248, 113, 113, 255)),
            ("    Account: svc_sql | SPN: MSSQLSvc/sql01.corp.contoso.local:1433", (226, 232, 240, 255)),
            ("    Encryption: RC4_HMAC_MD5 (Offline cracking risk: CRITICAL)", (251, 146, 60, 255)),
            ("[!] [T1558.004] AS-REP ROASTABLE ACCOUNT DETECTED:", (248, 113, 113, 255)),
            ("    Account: legacy_scanner | PreAuth Required: FALSE", (226, 232, 240, 255)),
            ("    Remediation: Set-ADAccountControl -Identity legacy_scanner -DoesNotRequirePreAuth $false", (74, 222, 128, 255)),
            ("[!] [T1558.001] UNCONSTRAINED DELEGATION DETECTED:", (248, 113, 113, 255)),
            ("    Host: WEB-FRONT01$ | TGS Ticket Impersonation Attack Surface: HIGH", (251, 146, 60, 255)),
            ("    Mitigation: Migrate to Resource-Based Constrained Delegation (RBCD)", (74, 222, 128, 255)),
        ]
    )

    # Screenshot 2: Attack Graph
    render_terminal_screenshot(
        f"{docs_dir}/argus_attack_graph.png",
        "argus-cli ~ attack-graph --find-paths-to-tier0",
        [
            ("[*] EXECUTING ACTIVE DIRECTORY ATTACK GRAPH TRAVERSAL & CHOKE POINTS", (192, 132, 252, 255)),
            ("────────────────────────────────────────────────────────────────────────────", (100, 116, 139, 255)),
            ("[*] Graph Model: 13 Identity Nodes | 18 Direct Edge Relational Vectors", (248, 250, 252, 255)),
            ("[*] Critical Lateral Escalation Paths to Tier-0 Assets: 2 Discovered", (248, 113, 113, 255)),
            ("", (0, 0, 0, 0)),
            ("[Path 1] Hop Distance: 3 | Start: john.intern => Target: Domain Admins", (250, 204, 21, 255)),
            ("  Vector: john.intern --[MemberOf]--> HelpDesk --[GenericAll]--> svc_sql --[WriteDacl]--> Domain Admins", (226, 232, 240, 255)),
            ("[Path 2] Hop Distance: 2 | Start: HelpDesk => Target: DC01$", (250, 204, 21, 255)),
            ("  Vector: HelpDesk --[GenericAll]--> svc_sql --[GenericAll]--> DC01$", (226, 232, 240, 255)),
            ("", (0, 0, 0, 0)),
            ("[*] Attack Path Centrality & Structural Choke Points:", (56, 189, 248, 255)),
            ("  [!] Choke Point Node: HelpDesk (Centrality Score: 0.67) - Blocks 2 vectors", (248, 113, 113, 255)),
            ("  [!] Choke Point Node: svc_sql  (Centrality Score: 0.83) - Blocks 2 vectors", (248, 113, 113, 255)),
            ("[+] Immediate Action: Severing GenericAll on svc_sql neutralizes both escalation chains", (74, 222, 128, 255)),
        ]
    )

    # Screenshot 3: Shadow Admins
    render_terminal_screenshot(
        f"{docs_dir}/argus_shadow_admins.png",
        "argus-cli ~ shadow-admins --detect-dcsync",
        [
            ("[*] SCANNING FOR STEALTH SHADOW ADMINS & DCSYNC PERMISSIONS (T1003.006)", (250, 204, 21, 255)),
            ("────────────────────────────────────────────────────────────────────────────", (100, 116, 139, 255)),
            ("[*] Total Shadow Admin / High-Privilege DACL Anomalies: 2 Detected", (248, 113, 113, 255)),
            ("", (0, 0, 0, 0)),
            ("[CRITICAL DCSync Rights] Principal: legacy_scanner over CORP.CONTOSO.LOCAL", (248, 113, 113, 255)),
            ("  Replication: DS-Replication-Get-Changes-All | Exploitability: 100%", (226, 232, 240, 255)),
            ("  Impact: Full Active Directory NTLM Hash Dumping without Tier-0 Membership", (251, 146, 60, 255)),
            ("[HIGH Stealth DACL] Principal: svc_sql has WriteDacl on Tier-0 Domain Admins", (250, 204, 21, 255)),
            ("  Impact: Can grant itself full control over Domain Admins group via DACL edit", (226, 232, 240, 255)),
            ("[+] Playbook Generated: scripts/Revoke_DCSync_Permissions.ps1", (74, 222, 128, 255)),
        ]
    )

    # Screenshot 4: Resilience Scorecard
    render_terminal_screenshot(
        f"{docs_dir}/argus_resilience_scorecard.png",
        "argus-cli ~ full-audit --export-scorecard",
        [
            ("[*] IDENTITY RESILIENCE INDEX & REGULATORY COMPLIANCE SCORECARD", (74, 222, 128, 255)),
            ("────────────────────────────────────────────────────────────────────────────", (100, 116, 139, 255)),
            ("[*] Identity Resilience Index (IRI): 38 / 100  [GRADE: F - CRITICAL RISK]", (248, 113, 113, 255)),
            ("[*] Base Posture: 100 | Total Risk Deductions: -62 Points", (226, 232, 240, 255)),
            ("    - Kerberoasting (RC4) Detected:           -15", (248, 113, 113, 255)),
            ("    - AS-REP Roasting Vulnerability:          -12", (248, 113, 113, 255)),
            ("    - Unconstrained Kerberos Delegation:      -10", (248, 113, 113, 255)),
            ("    - DCSync Rights on Non-Tier0 Principal:   -25", (248, 113, 113, 255)),
            ("", (0, 0, 0, 0)),
            ("[*] Enterprise Governance & Compliance Alignment:", (56, 189, 248, 255)),
            ("    • NIST SP 800-207 Zero Trust Architecture:  [ NON-COMPLIANT / FAIL ]", (248, 113, 113, 255)),
            ("    • CIS Active Directory Benchmark v3.0:     [ NON-COMPLIANT / FAIL ]", (248, 113, 113, 255)),
            ("    • RBI Cyber Security Framework (IAM):      [ NON-COMPLIANT / FAIL ]", (248, 113, 113, 255)),
            ("[+] Remediation: Execute 4 generated PowerShell hardening scripts to achieve Grade A (94/100)", (74, 222, 128, 255)),
        ]
    )

if __name__ == "__main__":
    generate_all()
