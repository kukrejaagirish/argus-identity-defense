"""ARGUS: Enterprise Active Directory & Identity Threat Graph Engine.
Command-Line Interface (CLI).
Zero external runtime dependencies.
Author: Mr. Girish Ramesh Kukreja, Cybersecurity Researcher
"""

import sys
import json
import argparse
from pathlib import Path

from argus.core.kerberos_hunter import KerberosHunter
from argus.core.attack_graph import AttackGraphEngine
from argus.core.shadow_admin import ShadowAdminSentinel
from argus.core.gpo_hardening import GPOHardeningEngine
from argus.core.scorecard import IdentityScorecardEngine

C_RESET = "\033[0m"
C_BOLD = "\033[1m"
C_RED = "\033[91m"
C_GREEN = "\033[92m"
C_YELLOW = "\033[93m"
C_BLUE = "\033[94m"
C_CYAN = "\033[96m"
C_WHITE = "\033[97m"
C_MAGENTA = "\033[95m"

def print_banner():
    banner = f"""{C_CYAN}{C_BOLD}
    ╔════════════════════════════════════════════════════════════════════════╗
    ║      █████╗ ██████╗  ██████╗ ██╗   ██╗███████╗                         ║
    ║     ██╔══██╗██╔══██╗██╔════╝ ██║   ██║██╔════╝                         ║
    ║     ███████║██████╔╝██║  ███╗██║   ██║███████╗                         ║
    ║     ██╔══██║██╔══██╗██║   ██║██║   ██║╚════██║                         ║
    ║     ██║  ██║██║  ██║╚██████╔╝╚██████╔╝███████║                         ║
    ║     ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝ ╚══════╝                         ║
    ║     Enterprise Active Directory & Identity Threat Graph Engine         ║
    ║     Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher       ║
    ║     Standard: NIST SP 800-207 Zero Trust | CIS AD v3.0 | RBI CSF       ║
    ╚════════════════════════════════════════════════════════════════════════╝{C_RESET}
    """
    print(banner)

def load_scenario(scenario_path: str = None) -> dict:
    if scenario_path and Path(scenario_path).exists():
        target = Path(scenario_path)
    else:
        pkg_dir = Path(__file__).resolve().parent
        target = pkg_dir / "scenarios" / "corporate_domain.json"
        if not target.exists():
            raise FileNotFoundError(f"Scenario not found at {target}")
    with open(target, "r", encoding="utf-8") as f:
        return json.load(f)

def run_kerberos_audit(scenario: dict) -> dict:
    print(f"\n{C_BLUE}{C_BOLD}[*] INITIATING KERBEROS & DELEGATION THREAT AUDIT (T1558){C_RESET}")
    print(f"{C_BLUE}{'─' * 76}{C_RESET}")
    hunter = KerberosHunter(scenario)
    findings = hunter.run_full_audit()
    summary = findings["summary"]

    print(f"[*] Total Accounts Audited: {C_BOLD}{summary['total_accounts_audited']}{C_RESET}")
    print(f"[*] Kerberoastable SPNs:   {C_RED if summary['kerberoastable_accounts'] else C_GREEN}{summary['kerberoastable_accounts']}{C_RESET}")
    print(f"[*] AS-REP Roasting Vulnerable: {C_RED if summary['asrep_roastable_accounts'] else C_GREEN}{summary['asrep_roastable_accounts']}{C_RESET}")
    print(f"[*] Unconstrained Delegation:   {C_RED if summary['unconstrained_delegation_servers'] else C_GREEN}{summary['unconstrained_delegation_servers']}{C_RESET}")

    for k in findings["kerberoastable"]:
        print(f"  {C_RED}[!] KERBEROASTABLE SPN:{C_RESET} {C_WHITE}{k['account']}{C_RESET} | SPN: {k['service_principal_name']} | Enc: {k['encryption_type']} | Severity: {C_RED}{k['severity']}{C_RESET}")
    for a in findings["asrep_roastable"]:
        print(f"  {C_RED}[!] AS-REP ROASTABLE:{C_RESET} {C_WHITE}{a['account']}{C_RESET} | PreAuth: {a['preauth_required']} | Severity: {C_RED}{a['severity']}{C_RESET}")
    for u in findings["unconstrained_delegation"]:
        print(f"  {C_RED}[!] UNCONSTRAINED DELEGATION:{C_RESET} {C_WHITE}{u['host']}{C_RESET} | TGS Impersonation Risk | Severity: {C_RED}{u['severity']}{C_RESET}")
    return findings

def run_attack_graph(scenario: dict) -> dict:
    print(f"\n{C_MAGENTA}{C_BOLD}[*] EXECUTING ACTIVE DIRECTORY ATTACK GRAPH TRAVERSAL & CHOKE POINTS{C_RESET}")
    print(f"{C_MAGENTA}{'─' * 76}{C_RESET}")
    graph = AttackGraphEngine(scenario)
    nodes_count = len(graph.graph)
    paths = graph.find_paths_to_tier0()
    choke_points = graph.identify_choke_points()

    print(f"[*] Graph Model: {C_BOLD}{nodes_count}{C_RESET} Identity Nodes | {C_BOLD}{sum(len(v) for v in graph.graph.values())}{C_RESET} Direct Edge Relational Vectors")
    print(f"[*] Critical Lateral Escalation Paths to Tier-0 Assets: {C_RED if paths else C_GREEN}{len(paths)}{C_RESET}")

    for idx, path in enumerate(paths, start=1):
        chain_str = " -> ".join([f"{hop['from']} --[{hop['relationship']}]--> {hop['to']}" for hop in path["steps"]])
        print(f"  {C_YELLOW}[Path {idx}]{C_RESET} Hop Distance: {C_BOLD}{path['hops']}{C_RESET} | Start: {C_CYAN}{path['start_node']}{C_RESET} => Target: {C_RED}{path['target_tier0']}{C_RESET}")
        print(f"    {C_WHITE}Vector:{C_RESET} {chain_str}")

    print(f"\n[*] Attack Path Centrality & Structural Choke Points:")
    for cp in choke_points:
        print(f"  {C_RED}[!] Choke Point Node:{C_RESET} {C_BOLD}{cp['node']}{C_RESET} (In-degree Centrality: {cp['centrality_score']:.2f}) - Blocks {cp['paths_intersected']} escalation vectors")
    return {"paths": paths, "choke_points": choke_points}

def run_shadow_admins(scenario: dict) -> dict:
    print(f"\n{C_YELLOW}{C_BOLD}[*] SCANNING FOR STEALTH SHADOW ADMINS & DCSYNC PERMISSIONS (T1003.006){C_RESET}")
    print(f"{C_YELLOW}{'─' * 76}{C_RESET}")
    sentinel = ShadowAdminSentinel(scenario)
    audit = sentinel.run_full_audit()

    print(f"[*] Total Shadow Admin / High-Privilege DACL Anomalies: {C_RED if audit['total_anomalies'] else C_GREEN}{audit['total_anomalies']}{C_RESET}")
    for d in audit["dcsync_principals"]:
        print(f"  {C_RED}[CRITICAL DCSync Rights]{C_RESET} Principal: {C_WHITE}{d['principal']}{C_RESET} over Domain: {d['target_domain']} (Replication: {d['replication_rights']})")
    for s in audit["stealth_shadow_admins"]:
        print(f"  {C_YELLOW}[HIGH Stealth DACL]{C_RESET} Principal: {C_WHITE}{s['principal']}{C_RESET} has {s['right']} on Tier-0 Target {s['target']}")
    return audit

def run_hardening_and_scorecard(scenario: dict, kerberos: dict, graph_res: dict, shadow: dict):
    print(f"\n{C_CYAN}{C_BOLD}[*] GENERATING ENTERPRISE ACCESS MODEL & POWERSHELL HARDENING{C_RESET}")
    print(f"{C_CYAN}{'─' * 76}{C_RESET}")
    hardening = GPOHardeningEngine(scenario)
    ps_scripts = hardening.generate_powershell_hardening()
    print(f"[*] Generated Hardening Scripts: {C_GREEN}{len(ps_scripts)}{C_RESET} targeted remediation playbooks")
    for name, script in ps_scripts.items():
        print(f"  {C_GREEN}✓{C_RESET} Playbook [{name}]: {len(script.splitlines())} lines of PowerShell mitigation")

    print(f"\n{C_GREEN}{C_BOLD}[*] CALCULATING IDENTITY RESILIENCE INDEX & REGULATORY COMPLIANCE{C_RESET}")
    print(f"{C_GREEN}{'─' * 76}{C_RESET}")
    score_engine = IdentityScorecardEngine(kerberos, graph_res["paths"], shadow)
    scorecard = score_engine.calculate_scorecard()

    grade_color = C_GREEN if scorecard["posture_grade"] == "A" else C_YELLOW if scorecard["posture_grade"] == "B" else C_RED
    print(f"[*] Identity Resilience Index (IRI): {grade_color}{scorecard['identity_resilience_index']}/100{C_RESET} (Grade: {grade_color}{scorecard['posture_grade']}{C_RESET})")
    print(f"[*] Base Score: 100 | Total Risk Deductions: -{scorecard['total_deductions']}")

    print("\n[*] Regulatory & Framework Alignment:")
    for reg, status in scorecard["compliance_alignment"].items():
        st_color = C_GREEN if status == "PASS" else C_YELLOW if status == "WARNING" else C_RED
        print(f"  - {reg.replace('_', ' ').upper()}: {st_color}{status}{C_RESET}")

    print("\n[*] Critical Remediations Required:")
    for r in scorecard["key_recommendations"]:
        print(f"  {C_WHITE}•{C_RESET} {r}")
    return scorecard

def main():
    parser = argparse.ArgumentParser(
        description="ARGUS: Enterprise Active Directory & Identity Threat Graph Engine"
    )
    parser.add_argument("command", choices=["full-audit", "kerberos-audit", "attack-graph", "shadow-admins"],
                        nargs="?", default="full-audit",
                        help="Audit command to execute")
    parser.add_argument("--scenario", "-s", type=str, default=None,
                        help="Path to custom Active Directory telemetry JSON")
    parser.add_argument("--export-json", "-e", type=str, default=None,
                        help="Export full audit telemetry and scorecard to JSON file")

    args = parser.parse_args()
    print_banner()

    try:
        scenario = load_scenario(args.scenario)
        print(f"{C_BOLD}Domain Target:{C_RESET} {scenario.get('domain', 'UNKNOWN')} | Forest Functional Level: {scenario.get('forest_functional_level', '2016')}")
    except Exception as exc:
        print(f"{C_RED}[!] Error loading scenario: {exc}{C_RESET}")
        sys.exit(1)

    export_data = {}

    if args.command in ["full-audit", "kerberos-audit"]:
        export_data["kerberos"] = run_kerberos_audit(scenario)

    if args.command in ["full-audit", "attack-graph"]:
        export_data["attack_graph"] = run_attack_graph(scenario)

    if args.command in ["full-audit", "shadow-admins"]:
        export_data["shadow_admins"] = run_shadow_admins(scenario)

    if args.command == "full-audit":
        export_data["scorecard"] = run_hardening_and_scorecard(
            scenario,
            export_data["kerberos"],
            export_data["attack_graph"],
            export_data["shadow_admins"]
        )

    if args.export_json:
        with open(args.export_json, "w", encoding="utf-8") as f:
            json.dump(export_data, f, indent=2)
        print(f"\n{C_GREEN}[+] Full telemetry successfully exported to {args.export_json}{C_RESET}")

    print(f"\n{C_CYAN}{C_BOLD}[+] ARGUS Active Directory Audit Execution Completed Successfully.{C_RESET}\n")

if __name__ == "__main__":
    main()
