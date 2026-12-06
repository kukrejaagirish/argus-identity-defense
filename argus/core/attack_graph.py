"""
Active Directory Attack Graph & Escalation Path Engine
Performs directed graph traversal (BFS / Shortest Path) to identify multi-hop
escalation paths from low-privileged entities to Tier-0 (Domain Admins / DC).
"""

from typing import Dict, List, Set, Tuple, Any, Optional
from collections import deque

class AttackGraphEngine:
    """Models Active Directory ACLs and group memberships as a directed graph."""

    def __init__(self, domain_data: Dict[str, Any]):
        self.domain = domain_data.get("domain", "CORP.LOCAL")
        self.tier0_targets = domain_data.get("tier0_targets", [
            "DOMAIN ADMINS",
            "ENTERPRISE ADMINS",
            "DC01.CORP.LOCAL",
            "KRBTGT"
        ])
        # adjacency list: node -> list of (target_node, relationship_type, risk_weight)
        self.graph: Dict[str, List[Tuple[str, str, int]]] = {}
        self.reverse_graph: Dict[str, List[Tuple[str, str, int]]] = {}
        self.nodes: Set[str] = set()
        
        self._build_graph(domain_data)

    def _add_edge(self, source: str, target: str, relationship: str, weight: int = 1):
        src = source.upper()
        dst = target.upper()
        self.nodes.add(src)
        self.nodes.add(dst)
        
        if src not in self.graph:
            self.graph[src] = []
        self.graph[src].append((dst, relationship, weight))
        
        if dst not in self.reverse_graph:
            self.reverse_graph[dst] = []
        self.reverse_graph[dst].append((src, relationship, weight))

    def _build_graph(self, domain_data: Dict[str, Any]):
        """Parse users, groups, computers, and ACLs into graph edges."""
        # 1. User memberships
        for user in domain_data.get("users", []):
            sam = user.get("samAccountName", "").upper()
            for grp in user.get("memberOf", []):
                self._add_edge(sam, grp.upper(), "MemberOf", 1)

        # 2. Group nestings
        for group in domain_data.get("groups", []):
            grp_name = group.get("name", "").upper()
            for parent in group.get("memberOf", []):
                self._add_edge(grp_name, parent.upper(), "MemberOf", 1)

        # 3. Explicit ACLs / Permissions
        for acl in domain_data.get("acls", []):
            principal = acl.get("principal", "").upper()
            target = acl.get("target", "").upper()
            right = acl.get("right", "GenericAll")
            weight = acl.get("weight", 2)
            self._add_edge(principal, target, right, weight)

        # 4. Local Admin / Session rights
        for session in domain_data.get("sessions", []):
            user = session.get("user", "").upper()
            computer = session.get("computer", "").upper()
            self._add_edge(user, computer, "HasSession", 2)

        for admin in domain_data.get("local_admins", []):
            principal = admin.get("principal", "").upper()
            computer = admin.get("computer", "").upper()
            self._add_edge(principal, computer, "AdminTo", 1)

    def find_shortest_path(self, start_node: str, end_node: str) -> Optional[List[Dict[str, str]]]:
        """BFS shortest path finding between start_node and end_node."""
        src = start_node.upper()
        dst = end_node.upper()

        if src not in self.nodes or dst not in self.nodes:
            return None

        visited = {src}
        queue = deque([(src, [])])

        while queue:
            current, path = queue.popleft()
            if current == dst:
                return path

            for neighbor, rel, _ in self.graph.get(current, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    new_path = list(path)
                    new_path.append({
                        "from": current,
                        "relationship": rel,
                        "to": neighbor
                    })
                    queue.append((neighbor, new_path))
        return None

    def find_all_paths_to_tier0(self, entry_points: List[str]) -> List[Dict[str, Any]]:
        """Identify critical attack paths from low-privilege entries to any Tier-0 object."""
        attack_paths = []
        for entry in entry_points:
            src = entry.upper()
            for t0 in self.tier0_targets:
                dst = t0.upper()
                path = self.find_shortest_path(src, dst)
                if path:
                    hop_count = len(path)
                    attack_paths.append({
                        "entry_point": src,
                        "target_tier0": dst,
                        "hop_count": hop_count,
                        "path": path,
                        "risk_level": "CRITICAL" if hop_count <= 2 else ("HIGH" if hop_count <= 4 else "MEDIUM")
                    })
        return attack_paths

    def identify_choke_points(self) -> List[Dict[str, Any]]:
        """Identify high-centrality intermediate nodes whose compromise grants access to multiple Tier-0 assets."""
        choke_point_scores: Dict[str, int] = {}
        t0_upper = {t.upper() for t in self.tier0_targets}

        for node in self.nodes:
            if node in t0_upper:
                continue
            
            # Count how many Tier-0 assets this node can reach directly or in 1 hop
            reachable_t0 = 0
            for neighbor, rel, _ in self.graph.get(node, []):
                if neighbor in t0_upper:
                    reachable_t0 += 1
                else:
                    for n2, _, _ in self.graph.get(neighbor, []):
                        if n2 in t0_upper:
                            reachable_t0 += 1
                            break
            
            # Count incoming edges (how many accounts can reach this node)
            incoming_count = len(self.reverse_graph.get(node, []))
            
            if reachable_t0 > 0 and incoming_count > 0:
                choke_point_scores[node] = reachable_t0 * incoming_count

        sorted_chokes = sorted(choke_point_scores.items(), key=lambda x: x[1], reverse=True)
        return [
            {
                "choke_node": node,
                "centrality_score": score,
                "remediation_impact": "Disrupting access to this node severes multiple transitive escalation paths.",
                "action": f"Audit ACLs and isolate {node} into Tier-1 or Protected Group."
            }
            for node, score in sorted_chokes[:5]
        ]
