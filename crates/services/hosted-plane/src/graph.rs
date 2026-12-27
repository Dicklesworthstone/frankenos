//! `STA.09 G3` (`fos-nw1th`: `fos-f2qz`, `fos-pe87`, `fos-07es`):
//! Scoped `graph_*` system graph views with exact authorized-reference equivalence
//! and strict non-interference for hidden-component mutations (both visible results
//! and observable caller charges!).
#![forbid(unsafe_code)]

use crate::durable;
use crate::json::JsonValue;
use crate::witness::{PlaneError, ProfileJail};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EdgeKind {
    Delegates,
    OwnsRegion,
    HoldsCapability,
    MemberOfZone,
}

impl EdgeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delegates => "delegates",
            Self::OwnsRegion => "owns_region",
            Self::HoldsCapability => "holds_capability",
            Self::MemberOfZone => "member_of_zone",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GraphNode {
    pub id: String,
    pub scope: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub scope: String,
}

/// Observable resource charge billed to the querying caller (`fos-pe87`).
/// Must depend ONLY on authorized-scope index entries, NEVER on hidden components!
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryCharge {
    pub visible_nodes_scanned: usize,
    pub visible_edges_scanned: usize,
    pub fuel_units: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraversalView {
    pub cut_generation: u64,
    pub reachable_nodes: Vec<String>,
    pub reachable_edges: Vec<(String, String, EdgeKind)>,
    pub charge: QueryCharge,
    pub digest: String,
}

/// System graph backing `graph_nodes` and `graph_edges`, partitioned by authorization
/// scope so queries never touch, traverse, or charge callers for unauthorized scopes!
#[derive(Debug, Default, Clone)]
pub struct SystemGraph {
    pub cut_generation: u64,
    // Raw authoritative tables
    raw_nodes: BTreeMap<String, GraphNode>,
    raw_edges: BTreeSet<GraphEdge>,
    // Scope-partitioned adjacency index so queries incur zero work/charge on hidden components!
    scoped_nodes: BTreeMap<String, BTreeSet<String>>,
    scoped_adj: BTreeMap<String, BTreeMap<String, Vec<(String, EdgeKind)>>>,
    // Per-scope mutation counters so `TraversalView::cut_generation` never leaks hidden writes!
    scoped_generations: BTreeMap<String, u64>,
}

impl SystemGraph {
    pub fn new() -> Self {
        Self::default()
    }

    fn bump_scope(&mut self, scope: &str) {
        let ctr = self
            .scoped_generations
            .entry(scope.to_string())
            .or_insert(0);
        *ctr = ctr.saturating_add(1);
    }

    pub fn scope_generation(&self, scope: &str) -> u64 {
        self.scoped_generations.get(scope).copied().unwrap_or(0)
    }

    pub fn add_node(&mut self, id: &str, scope: &str, label: &str) {
        self.cut_generation = self.cut_generation.saturating_add(1);
        let node = GraphNode {
            id: id.to_string(),
            scope: scope.to_string(),
            label: label.to_string(),
        };
        if let Some(prev) = self.raw_nodes.insert(id.to_string(), node)
            && prev.scope != scope
        {
            if let Some(old_set) = self.scoped_nodes.get_mut(&prev.scope) {
                old_set.remove(id);
            }
            self.bump_scope(&prev.scope);
        }
        self.scoped_nodes
            .entry(scope.to_string())
            .or_default()
            .insert(id.to_string());
        self.bump_scope(scope);
    }

    pub fn add_edge(&mut self, from: &str, to: &str, kind: EdgeKind, scope: &str) {
        let edge = GraphEdge {
            from: from.to_string(),
            to: to.to_string(),
            kind,
            scope: scope.to_string(),
        };
        if self.raw_edges.insert(edge) {
            self.cut_generation = self.cut_generation.saturating_add(1);
            let list = self
                .scoped_adj
                .entry(scope.to_string())
                .or_default()
                .entry(from.to_string())
                .or_default();
            list.push((to.to_string(), kind));
            list.sort();
            list.dedup();
            self.bump_scope(scope);
        }
    }

    pub fn remove_edge(&mut self, from: &str, to: &str, kind: EdgeKind, scope: &str) -> bool {
        let edge = GraphEdge {
            from: from.to_string(),
            to: to.to_string(),
            kind,
            scope: scope.to_string(),
        };
        if self.raw_edges.remove(&edge) {
            self.cut_generation = self.cut_generation.saturating_add(1);
            self.bump_scope(scope);
            if let Some(by_from) = self.scoped_adj.get_mut(scope)
                && let Some(list) = by_from.get_mut(from)
            {
                list.retain(|item| item != &(to.to_string(), kind));
            }
            true
        } else {
            false
        }
    }

    /// Query reachable subgraph from `root` strictly inside `authorized_scopes`.
    /// Both traversal output AND `QueryCharge` read ONLY from `scoped_nodes` and `scoped_adj`
    /// keyed by `authorized_scopes`, guaranteeing strict non-interference (`fos-pe87`).
    pub fn query_reachable(
        &self,
        authorized_scopes: &BTreeSet<String>,
        root: &str,
    ) -> TraversalView {
        let is_visible_node = |id: &str| -> bool {
            authorized_scopes.iter().any(|sc| {
                self.scoped_nodes
                    .get(sc)
                    .is_some_and(|set| set.contains(id))
            })
        };

        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut edges: BTreeSet<(String, String, EdgeKind)> = BTreeSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        let mut nodes_scanned = 0usize;
        let mut edges_scanned = 0usize;

        if is_visible_node(root) {
            visited.insert(root.to_string());
            queue.push_back(root.to_string());
        }

        while let Some(cur) = queue.pop_front() {
            nodes_scanned += 1;
            for sc in authorized_scopes {
                if let Some(adj_map) = self.scoped_adj.get(sc)
                    && let Some(neighbors) = adj_map.get(&cur)
                {
                    for (dst, kind) in neighbors {
                        edges_scanned += 1;
                        if is_visible_node(dst) {
                            edges.insert((cur.clone(), dst.clone(), *kind));
                            if visited.insert(dst.clone()) {
                                queue.push_back(dst.clone());
                            }
                        }
                    }
                }
            }
        }

        let reachable_nodes: Vec<String> = visited.into_iter().collect();
        let reachable_edges: Vec<(String, String, EdgeKind)> = edges.into_iter().collect();
        let charge = QueryCharge {
            visible_nodes_scanned: nodes_scanned,
            visible_edges_scanned: edges_scanned,
            fuel_units: (nodes_scanned as u64) * 10 + (edges_scanned as u64) * 3,
        };
        let digest = blake3_hex(
            format!(
                "graph-view:{:?}|{:?}|{}|{}|{}",
                reachable_nodes,
                reachable_edges,
                charge.visible_nodes_scanned,
                charge.visible_edges_scanned,
                charge.fuel_units
            )
            .as_bytes(),
        );
        let scoped_cut_generation = authorized_scopes
            .iter()
            .filter_map(|sc| self.scoped_generations.get(sc).copied())
            .fold(0u64, u64::saturating_add);
        TraversalView {
            cut_generation: scoped_cut_generation,
            reachable_nodes,
            reachable_edges,
            charge,
            digest,
        }
    }

    /// Independent reference traversal operating directly over filtered raw table rows (`fos-f2qz`).
    pub fn reference_authorized_traversal(
        &self,
        authorized_scopes: &BTreeSet<String>,
        root: &str,
    ) -> (Vec<String>, Vec<(String, String, EdgeKind)>) {
        let auth_nodes: BTreeSet<String> = self
            .raw_nodes
            .values()
            .filter(|n| authorized_scopes.contains(&n.scope))
            .map(|n| n.id.clone())
            .collect();
        let auth_edges: Vec<&GraphEdge> = self
            .raw_edges
            .iter()
            .filter(|e| {
                authorized_scopes.contains(&e.scope)
                    && auth_nodes.contains(&e.from)
                    && auth_nodes.contains(&e.to)
            })
            .collect();

        let mut visited = BTreeSet::new();
        let mut out_edges = BTreeSet::new();
        let mut queue = VecDeque::new();
        if auth_nodes.contains(root) {
            visited.insert(root.to_string());
            queue.push_back(root.to_string());
        }
        while let Some(cur) = queue.pop_front() {
            for e in &auth_edges {
                if e.from == cur {
                    out_edges.insert((e.from.clone(), e.to.clone(), e.kind));
                    if visited.insert(e.to.clone()) {
                        queue.push_back(e.to.clone());
                    }
                }
            }
        }
        (
            visited.into_iter().collect(),
            out_edges.into_iter().collect(),
        )
    }

    /// Deliberate negative-control charge calculator that leaks total raw edge count.
    pub fn leaky_raw_charge(&self) -> usize {
        self.raw_edges.len()
    }

    pub fn save_snapshot(&self, path: &Path) -> Result<(), PlaneError> {
        let mut out = String::new();
        for n in self.raw_nodes.values() {
            out.push_str(&format!(
                "N\t{}\t{}\t{}\n",
                escape_snap_field(&n.id),
                escape_snap_field(&n.scope),
                escape_snap_field(&n.label)
            ));
        }
        for e in &self.raw_edges {
            out.push_str(&format!(
                "E\t{}\t{}\t{}\t{}\n",
                escape_snap_field(&e.from),
                escape_snap_field(&e.to),
                e.kind.as_str(),
                escape_snap_field(&e.scope)
            ));
        }
        if self.cut_generation > 0 || !self.scoped_generations.is_empty() {
            out.push_str(&format!("C\t{}\n", self.cut_generation));
            for (scope, scope_gen) in &self.scoped_generations {
                out.push_str(&format!("G\t{}\t{scope_gen}\n", escape_snap_field(scope)));
            }
        }
        Ok(durable::replace(path, out.as_bytes(), Some(0o600))?)
    }

    pub fn rebuild_from_snapshot(path: &Path) -> Result<Self, PlaneError> {
        let raw = fs::read_to_string(path).map_err(|e| PlaneError::Io(e.to_string()))?;
        if raw.is_empty() {
            return Ok(Self::new());
        }
        let Some(body) = raw.strip_suffix('\n') else {
            return Err(PlaneError::InvalidInput(
                "unterminated trailing graph snapshot line".into(),
            ));
        };
        let mut g = Self::new();
        let mut saved_cut: Option<u64> = None;
        let mut saved_scopes: BTreeMap<String, u64> = BTreeMap::new();
        for (line_idx, line) in body.split('\n').enumerate() {
            if line.contains('\r') {
                return Err(PlaneError::InvalidInput(format!(
                    "malformed graph snapshot line `{line}`"
                )));
            }
            if line.trim().is_empty() {
                return Err(PlaneError::InvalidInput(format!(
                    "blank line in graph snapshot at line {}",
                    line_idx + 1
                )));
            }
            let p: Vec<&str> = line.split('\t').collect();
            if p.first().copied() == Some("N") && p.len() == 4 {
                let id = unescape_snap_field(p[1])?;
                let scope = unescape_snap_field(p[2])?;
                let label = unescape_snap_field(p[3])?;
                g.add_node(&id, &scope, &label);
            } else if p.first().copied() == Some("E") && p.len() == 5 {
                let from = unescape_snap_field(p[1])?;
                let to = unescape_snap_field(p[2])?;
                let kind = match p[3] {
                    "delegates" => EdgeKind::Delegates,
                    "owns_region" => EdgeKind::OwnsRegion,
                    "holds_capability" => EdgeKind::HoldsCapability,
                    "member_of_zone" => EdgeKind::MemberOfZone,
                    other => {
                        return Err(PlaneError::InvalidInput(format!("bad edge kind {other}")));
                    }
                };
                let scope = unescape_snap_field(p[4])?;
                g.add_edge(&from, &to, kind, &scope);
            } else if p.first().copied() == Some("C") && p.len() == 2 {
                if saved_cut.is_some() {
                    return Err(PlaneError::InvalidInput(
                        "duplicate cut_generation line in graph snapshot".into(),
                    ));
                }
                let cut: u64 = p[1].parse().map_err(|_| {
                    PlaneError::InvalidInput(format!("bad cut_generation `{}`", p[1]))
                })?;
                saved_cut = Some(cut);
            } else if p.first().copied() == Some("G") && p.len() == 3 {
                let scope = unescape_snap_field(p[1])?;
                let scope_gen: u64 = p[2].parse().map_err(|_| {
                    PlaneError::InvalidInput(format!("bad scope generation `{}`", p[2]))
                })?;
                if saved_scopes.insert(scope, scope_gen).is_some() {
                    return Err(PlaneError::InvalidInput(
                        "duplicate scope generation line in graph snapshot".into(),
                    ));
                }
            } else {
                return Err(PlaneError::InvalidInput(format!(
                    "malformed graph snapshot line `{line}`"
                )));
            }
        }
        if let Some(cut) = saved_cut {
            if cut < g.cut_generation {
                return Err(PlaneError::InvalidInput(
                    "graph snapshot cut_generation below replayed entries".into(),
                ));
            }
            g.cut_generation = cut;
        }
        if !saved_scopes.is_empty() {
            for (scope, replayed) in &g.scoped_generations {
                if saved_scopes.get(scope).copied().unwrap_or(0) < *replayed {
                    return Err(PlaneError::InvalidInput(format!(
                        "graph snapshot scope generation below replayed entries for `{scope}`"
                    )));
                }
            }
            for (scope, &scope_gen) in &saved_scopes {
                if scope_gen > g.cut_generation {
                    return Err(PlaneError::InvalidInput(format!(
                        "graph snapshot scope generation {scope_gen} exceeds cut_generation {} for `{scope}`",
                        g.cut_generation
                    )));
                }
            }
            g.scoped_generations = saved_scopes;
        }
        Ok(g)
    }
}

fn escape_snap_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            '\0' => out.push_str("%00"),
            _ => out.push(ch),
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unescape_snap_field(s: &str) -> Result<String, PlaneError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PlaneError::InvalidInput(
                    "truncated percent escape in graph snapshot".into(),
                ));
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or_else(|| {
                PlaneError::InvalidInput("invalid percent escape in graph snapshot".into())
            })?;
            let lo = hex_nibble(bytes[i + 2]).ok_or_else(|| {
                PlaneError::InvalidInput("invalid percent escape in graph snapshot".into())
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| PlaneError::InvalidInput("invalid utf-8 in graph snapshot".into()))
}

/// Integrated `STA.09` runner for `hosted-plane sta09 --profile <dir>`.
pub fn run_sta09_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let jail = ProfileJail::open(profile_root)?;
    let mut g = SystemGraph::new();

    // Visible scope `zone-alpha`: A -> B -> D, plus A -> HiddenMiddle -> C (where HiddenMiddle is in `zone-hidden`!)
    g.add_node("principal-A", "zone-alpha", "root-agent");
    g.add_node("principal-B", "zone-alpha", "visible-worker");
    g.add_node("principal-C", "zone-alpha", "downstream-target");
    g.add_node("principal-D", "zone-alpha", "leaf-cap");
    g.add_node("principal-HiddenMid", "zone-hidden", "secret-broker");
    g.add_node("hidden-leaf-0", "zone-hidden", "secret-store");

    g.add_edge(
        "principal-A",
        "principal-B",
        EdgeKind::Delegates,
        "zone-alpha",
    );
    g.add_edge(
        "principal-B",
        "principal-D",
        EdgeKind::HoldsCapability,
        "zone-alpha",
    );
    // Delegation passing through a hidden middle principal (`fos-f2qz`)
    g.add_edge(
        "principal-A",
        "principal-HiddenMid",
        EdgeKind::Delegates,
        "zone-hidden",
    );
    g.add_edge(
        "principal-HiddenMid",
        "principal-C",
        EdgeKind::Delegates,
        "zone-hidden",
    );
    g.add_edge(
        "principal-HiddenMid",
        "hidden-leaf-0",
        EdgeKind::OwnsRegion,
        "zone-hidden",
    );

    let alpha_scope: BTreeSet<String> = ["zone-alpha".to_string()].into_iter().collect();

    // 1. fos-f2qz: compare graph view vs independent reference over authorized rows only + clean rebuild
    let view_before = g.query_reachable(&alpha_scope, "principal-A");
    let (ref_nodes, ref_edges) = g.reference_authorized_traversal(&alpha_scope, "principal-A");

    let snap_path = jail.resolve_rel("sta09_graph.snap")?;
    g.save_snapshot(&snap_path)?;
    let rebuilt = SystemGraph::rebuild_from_snapshot(&snap_path)?;
    let view_rebuilt = rebuilt.query_reachable(&alpha_scope, "principal-A");

    let fos_f2qz = view_before.reachable_nodes == ref_nodes
        && view_before.reachable_edges == ref_edges
        && !view_before
            .reachable_nodes
            .contains(&"principal-HiddenMid".to_string())
        && !view_before
            .reachable_nodes
            .contains(&"principal-C".to_string())
        && view_before
            .reachable_nodes
            .contains(&"principal-D".to_string())
        && view_rebuilt.digest == view_before.digest;

    // 2. fos-pe87: mutate hidden component heavily (add 60 hidden nodes/edges, then remove 25) ->
    //              visible result AND caller QueryCharge stay bit-identical!
    let leaky_before = g.leaky_raw_charge();
    for i in 1..=60 {
        let node = format!("hidden-leaf-{i}");
        g.add_node(&node, "zone-hidden", "mutated-secret");
        g.add_edge(
            "principal-HiddenMid",
            &node,
            EdgeKind::OwnsRegion,
            "zone-hidden",
        );
    }
    let view_after_adds = g.query_reachable(&alpha_scope, "principal-A");
    let leaky_after_adds = g.leaky_raw_charge();

    for i in 1..=25 {
        let node = format!("hidden-leaf-{i}");
        let _ = g.remove_edge(
            "principal-HiddenMid",
            &node,
            EdgeKind::OwnsRegion,
            "zone-hidden",
        );
    }
    let view_after_removes = g.query_reachable(&alpha_scope, "principal-A");

    let fos_pe87 = view_after_adds.cut_generation == view_before.cut_generation
        && view_after_adds.reachable_nodes == view_before.reachable_nodes
        && view_after_adds.reachable_edges == view_before.reachable_edges
        && view_after_adds.charge == view_before.charge
        && view_after_adds.digest == view_before.digest
        && view_after_removes.cut_generation == view_before.cut_generation
        && view_after_removes.reachable_nodes == view_before.reachable_nodes
        && view_after_removes.reachable_edges == view_before.reachable_edges
        && view_after_removes.charge == view_before.charge
        && view_after_removes.digest == view_before.digest
        && leaky_after_adds > leaky_before; // confirms negative control detects hidden mutation!

    let all_passed = fos_f2qz && fos_pe87;
    Ok(JsonValue::obj(vec![
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::from(attempt)),
        ("embedding", JsonValue::str_val("Hosted")),
        ("fos_f2qz", JsonValue::Bool(fos_f2qz)),
        ("fos_pe87", JsonValue::Bool(fos_pe87)),
        ("visible_digest", JsonValue::str_val(&view_before.digest)),
        ("fuel_units", JsonValue::from(view_before.charge.fuel_units)),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::{EdgeKind, SystemGraph, run_sta09_integrated};
    use crate::json::JsonValue;
    use std::collections::BTreeSet;
    use std::env;
    use std::fs;

    fn scopes(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn cycles_dangling_edges_overwrites_and_restart_order_stay_consistent() {
        let dir = env::temp_dir().join(format!("fos-graph-audit-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).expect("create temp dir");
        let snap = dir.join("graph.snap");

        // 1. Cycles: self-loop, 3-cycle, multi-edge cycle, and cycle through a hidden node.
        let mut g = SystemGraph::new();
        g.add_node("c", "vis", "node-c");
        g.add_node("a", "vis", "node-a");
        g.add_node("b", "vis", "node-b");
        g.add_node("h", "hidden", "secret-h");
        g.add_edge("a", "a", EdgeKind::Delegates, "vis");
        g.add_edge("a", "b", EdgeKind::Delegates, "vis");
        g.add_edge("a", "b", EdgeKind::HoldsCapability, "vis");
        g.add_edge("b", "c", EdgeKind::OwnsRegion, "vis");
        g.add_edge("c", "a", EdgeKind::MemberOfZone, "vis");
        g.add_edge("a", "h", EdgeKind::Delegates, "vis");
        g.add_edge("h", "a", EdgeKind::Delegates, "hidden");
        // 2. Dangling edge to a node that does not exist.
        g.add_edge("a", "does-not-exist", EdgeKind::Delegates, "vis");

        let vis = scopes(&["vis"]);
        let view = g.query_reachable(&vis, "a");
        let (ref_nodes, ref_edges) = g.reference_authorized_traversal(&vis, "a");
        assert_eq!(view.reachable_nodes, vec!["a", "b", "c"]);
        assert_eq!(view.reachable_nodes, ref_nodes);
        assert_eq!(view.reachable_edges, ref_edges);
        assert!(!view.reachable_nodes.contains(&"does-not-exist".to_string()));
        assert!(!view.reachable_nodes.contains(&"h".to_string()));
        // Adding the missing target in a hidden scope must not change visible view or charge.
        g.add_node("does-not-exist", "hidden", "hidden-ghost");
        let view_after_hidden_ghost = g.query_reachable(&vis, "a");
        assert_eq!(view_after_hidden_ghost, view);

        // 3. Duplicate edge must NOT advance cut_generation when nothing changed.
        let gen_before_dup = g.cut_generation;
        let view_gen_before_dup = g.query_reachable(&vis, "a").cut_generation;
        g.add_edge("a", "b", EdgeKind::Delegates, "vis");
        assert_eq!(
            g.cut_generation, gen_before_dup,
            "duplicate add_edge must not advance global cut_generation"
        );
        assert_eq!(
            g.query_reachable(&vis, "a").cut_generation,
            view_gen_before_dup
        );

        // 4. Node added twice with other content (label change + scope change) and edge removal,
        //    then snapshot save + rebuild must preserve traversal order and updated content.
        g.add_node("b", "vis", "node-b-updated");
        g.add_node("x", "old_scope", "moving-node");
        g.add_node("x", "vis", "moved-node");
        assert!(g.remove_edge("a", "b", EdgeKind::HoldsCapability, "vis"));

        let view_before = g.query_reachable(&vis, "a");

        g.save_snapshot(&snap).expect("save snapshot");
        let rebuilt = SystemGraph::rebuild_from_snapshot(&snap).expect("rebuild snapshot");
        let view_after = rebuilt.query_reachable(&vis, "a");

        assert_eq!(view_after.reachable_nodes, view_before.reachable_nodes);
        assert_eq!(view_after.reachable_edges, view_before.reachable_edges);
        assert_eq!(view_after.charge, view_before.charge);
        assert_eq!(view_after.digest, view_before.digest);
        assert_eq!(
            rebuilt.raw_nodes.get("b").map(|n| n.label.as_str()),
            Some("node-b-updated")
        );
        assert_eq!(
            rebuilt
                .raw_nodes
                .get("x")
                .map(|n| (n.scope.as_str(), n.label.as_str())),
            Some(("vis", "moved-node"))
        );

        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn snapshot_restart_preserves_cut_generation_and_scoped_generations() {
        let dir = env::temp_dir().join(format!("fos-graph-gen-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).expect("create temp dir");
        let snap = dir.join("gen.snap");

        let mut g = SystemGraph::new();
        g.add_node("a", "vis", "v1");
        g.add_node("a", "vis", "v2");
        g.add_node("x", "old_scope", "moving");
        g.add_node("x", "vis", "moved");
        g.add_edge("a", "x", EdgeKind::Delegates, "vis");
        assert!(g.remove_edge("a", "x", EdgeKind::Delegates, "vis"));

        let vis = scopes(&["vis"]);
        let old_scope = scopes(&["old_scope"]);
        let vis_before = g.query_reachable(&vis, "a");
        let old_before = g.query_reachable(&old_scope, "x");
        let global_before = g.cut_generation;

        g.save_snapshot(&snap).expect("save snapshot");
        let rebuilt = SystemGraph::rebuild_from_snapshot(&snap).expect("rebuild snapshot");
        let vis_after = rebuilt.query_reachable(&vis, "a");
        let old_after = rebuilt.query_reachable(&old_scope, "x");

        assert_eq!(
            rebuilt.cut_generation, global_before,
            "global cut_generation must not shrink after snapshot restart"
        );
        assert_eq!(
            vis_after.cut_generation, vis_before.cut_generation,
            "visible scoped cut_generation must not shrink after snapshot restart"
        );
        assert_eq!(
            old_after.cut_generation, old_before.cut_generation,
            "emptied scope cut_generation must not shrink after snapshot restart"
        );
        // Legacy snapshots without C/G lines still load cleanly, while raw CR or
        // contradictory cut_generation below replayed entries fail closed.
        let legacy = dir.join("legacy.snap");
        fs::write(&legacy, "N\ta\tvis\tok\n").expect("write legacy");
        assert_eq!(
            SystemGraph::rebuild_from_snapshot(&legacy)
                .expect("legacy snap")
                .cut_generation,
            1
        );
        let bad_cr = dir.join("cr.snap");
        fs::write(&bad_cr, "N\ta\tvis\tok\r\n").expect("write cr");
        assert!(SystemGraph::rebuild_from_snapshot(&bad_cr).is_err());
        let bad_cut = dir.join("bad_cut.snap");
        fs::write(&bad_cut, "N\ta\tvis\tok\nC\t0\n").expect("write bad cut");
        assert!(SystemGraph::rebuild_from_snapshot(&bad_cut).is_err());
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn sta09_integrated_preserves_attempt_above_i64_max() {
        let dir = env::temp_dir().join(format!("fos-sta09-wide-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).expect("create temp dir");
        let wide_attempt = i64::MAX as u64 + 1;
        let report =
            run_sta09_integrated(&dir, "wide-attempt", wide_attempt).expect("sta09 integrated");
        assert_eq!(
            report.get("attempt"),
            Some(&JsonValue::Wide(wide_attempt)),
            "attempt > i64::MAX must not wrap to negative i64: {report:?}"
        );
        drop(fs::remove_dir_all(&dir));
    }

    /// Stranger audit Part 4 (Finding 8): `rebuild_from_snapshot` must refuse contradictory
    /// snapshots where a scope generation (`G`) exceeds global `cut_generation` (`C`), or
    /// where `G` appears without `C` and exceeds the replayed `cut_generation`.
    #[test]
    fn stranger_p4_snapshot_refuses_scope_generation_exceeding_cut_generation() {
        let dir = env::temp_dir().join(format!("fos-graph-stranger-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).expect("create temp dir");

        let bad_gt = dir.join("bad_g_gt_c.snap");
        fs::write(&bad_gt, "N\ta\tvis\tok\nC\t1\nG\tvis\t999\n").unwrap();
        assert!(
            SystemGraph::rebuild_from_snapshot(&bad_gt).is_err(),
            "snapshot with scope_generation 999 > cut_generation 1 must fail closed"
        );

        let bad_no_c = dir.join("bad_g_no_c.snap");
        fs::write(&bad_no_c, "N\ta\tvis\tok\nG\tvis\t5\n").unwrap();
        assert!(
            SystemGraph::rebuild_from_snapshot(&bad_no_c).is_err(),
            "snapshot with G=5 without C (replayed cut_generation=1) must fail closed"
        );

        drop(fs::remove_dir_all(&dir));
    }

    /// #59286 missing behavioral test 4 (`graph.rs:398`): a snapshot whose `G` scope
    /// generation lies below the replayed entries for that scope must be refused.
    #[test]
    fn behavior_59286_4_snapshot_refuses_scope_generation_below_replayed_entries() {
        let dir = env::temp_dir().join(format!("fos-graph-59286-4-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).expect("create temp dir");

        let below = dir.join("below_replayed.snap");
        fs::write(&below, "N\ta\tvis\tok\nN\tb\tvis\tok\nC\t2\nG\tvis\t1\n")
            .expect("write below_replayed");
        assert!(
            SystemGraph::rebuild_from_snapshot(&below).is_err(),
            "snapshot with G vis=1 below 2 replayed entries in scope vis must fail closed"
        );

        drop(fs::remove_dir_all(&dir));
    }
}
