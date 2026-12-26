// SPDX-License-Identifier: Apache-2.0

//! Bounded, non-recursive `OASIS CSAF 2.0` (`csaf_vex`) parser and `VexTargetScope` filter
//! (`ADR 0016`).

use std::collections::{HashMap, HashSet};

use serde_json::Value;
use uirapia_core::{
    Baseline, Finding, OpenVexRule, ParsedCpe, SbomReport, parse_cpe23, parse_purl,
    sanitize_snippet,
};

/// Maximum JSON container nesting depth (`{` / `[`) accepted for any `VEX` or `CSAF` input.
pub const MAX_VEX_JSON_DEPTH: usize = 64;

/// Maximum `product_tree.branches` nesting depth accepted in a `CSAF 2.0` document.
pub const MAX_CSAF_BRANCH_DEPTH: usize = 32;

/// Maximum total product/branch nodes visited while indexing `product_tree`.
pub const MAX_CSAF_PRODUCT_NODES: usize = 100_000;

/// Maximum `product_tree.relationships` entries accepted in a `CSAF 2.0` document.
pub const MAX_CSAF_RELATIONSHIPS: usize = 100_000;

/// Maximum transitive `relationship` inheritance hops followed per `product_id`.
pub const MAX_CSAF_RELATIONSHIP_HOPS: usize = 8;

/// Maximum expanded [`OpenVexRule`] records emitted from a single `CSAF 2.0` document.
pub const MAX_CSAF_RULES: usize = 200_000;

/// Maximum distinct `PURL`/`CPE` identifiers attached to a single resolved `CSAF` product.
pub const MAX_CSAF_IDS_PER_PRODUCT: usize = 256;

/// Maximum total distinct resolved `PURL`/`CPE` identifiers tracked across a `CSAF` document.
pub const MAX_CSAF_TOTAL_RESOLVED_IDS: usize = 200_000;

/// Maximum relationship graph traversal visits executed while resolving `CSAF` relationships.
pub const MAX_CSAF_RELATIONSHIP_VISITS: usize = 200_000;

/// Maximum accumulated note bytes retained per product inside a `CSAF` vulnerability.
pub const MAX_CSAF_NOTE_BYTES_PER_PRODUCT: usize = 1_024;

/// Maximum `(product_id, note)` expansion mappings processed per `CSAF` vulnerability.
pub const MAX_CSAF_NOTE_UPDATES_PER_VULN: usize = 100_000;

/// Linear byte-level check rejecting deeply nested JSON containers before `serde_json` parses.
pub fn check_json_nesting_depth(raw: &str, max_depth: usize) -> Result<(), String> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in raw.as_bytes() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(format!(
                        "VEX/CSAF JSON exceeds maximum nesting depth of {max_depth}"
                    ));
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

/// Active scan scope used to prune unrelated vendor product trees and vulnerability rules.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct VexTargetScope {
    pub vuln_ids: HashSet<String>,
    pub package_names: HashSet<String>,
    pub fingerprints: HashSet<String>,
}

impl VexTargetScope {
    /// Builds a [`VexTargetScope`] from discovered findings and optional `SBOM` report.
    #[must_use]
    pub fn from_findings_and_sbom(findings: &[Finding], sbom: &SbomReport) -> Self {
        let mut scope = Self::default();
        for f in findings {
            scope
                .fingerprints
                .insert(f.fingerprint.to_ascii_lowercase());
            if let Some(legacy) = &f.legacy_fingerprint {
                scope.fingerprints.insert(legacy.to_ascii_lowercase());
            }
            if let Some(vid) = &f.vuln_id {
                scope.vuln_ids.insert(vid.trim().to_ascii_lowercase());
            }
            for alias in &f.aliases {
                scope.vuln_ids.insert(alias.trim().to_ascii_lowercase());
            }
            if let Some(purl) = &f.purl
                && let Some(parsed) = parse_purl(purl)
            {
                scope.package_names.insert(parsed.name.to_ascii_lowercase());
            }
        }
        for comp in &sbom.components {
            scope.package_names.insert(comp.name.to_ascii_lowercase());
        }
        for vuln in &sbom.vulnerabilities {
            scope.vuln_ids.insert(vuln.id.trim().to_ascii_lowercase());
            scope
                .fingerprints
                .insert(vuln.fingerprint.to_ascii_lowercase());
            if let Some(legacy) = &vuln.legacy_fingerprint {
                scope.fingerprints.insert(legacy.to_ascii_lowercase());
            }
            scope
                .package_names
                .insert(vuln.package_name.to_ascii_lowercase());
        }
        scope
    }

    /// Returns `true` when at least one vulnerability ID or fingerprint constrains parsing.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.vuln_ids.is_empty() || !self.fingerprints.is_empty()
    }

    /// Returns `true` when `id` matches a tracked vulnerability identifier (case-insensitive).
    #[must_use]
    pub fn matches_vuln_id(&self, id: &str) -> bool {
        self.vuln_ids.contains(&id.trim().to_ascii_lowercase())
    }

    /// Returns `true` when `fp` matches a tracked primary or legacy finding fingerprint.
    #[must_use]
    pub fn matches_fingerprint(&self, fp: &str) -> bool {
        self.fingerprints.contains(&fp.trim().to_ascii_lowercase())
    }
}

/// Parsed `OASIS CSAF 2.0` (`csaf_vex`) document metadata and normalized matching rules.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct CsafVexDocument {
    pub document_id: Option<String>,
    pub publisher: Option<String>,
    pub title: Option<String>,
    pub rules: Vec<OpenVexRule>,
}

impl CsafVexDocument {
    /// Converts extracted rules into a [`Baseline`] suitable for [`uirapia_core::VexPolicy`].
    #[must_use]
    pub fn into_baseline(self) -> Baseline {
        Baseline::new(Vec::new(), self.rules)
    }
}

#[derive(Debug, Clone, Default)]
struct ProductIdentifiers {
    purls: Vec<String>,
    seen_purls: HashSet<String>,
    cpes: Vec<ParsedCpe>,
    seen_cpes: HashSet<ParsedCpe>,
}

impl ProductIdentifiers {
    fn len(&self) -> usize {
        self.purls.len().saturating_add(self.cpes.len())
    }

    fn insert_purl(&mut self, purl: String) {
        if self.seen_purls.insert(purl.clone()) {
            self.purls.push(purl);
        }
    }

    fn insert_cpe(&mut self, cpe: ParsedCpe) {
        if self.seen_cpes.insert(cpe.clone()) {
            self.cpes.push(cpe);
        }
    }

    fn extend_unique_bounded(
        &mut self,
        other: &Self,
        max_per_product: usize,
        total_budget: &mut usize,
        max_total: usize,
    ) -> Result<(), String> {
        for purl in &other.purls {
            if self.seen_purls.contains(purl) {
                continue;
            }
            if self.len() >= max_per_product {
                return Err(format!(
                    "CSAF product exceeds maximum of {max_per_product} identifiers"
                ));
            }
            let next_total = total_budget.saturating_add(1);
            if next_total > max_total {
                return Err(format!(
                    "CSAF product_tree exceeds maximum of {max_total} resolved identifiers"
                ));
            }
            *total_budget = next_total;
            self.seen_purls.insert(purl.clone());
            self.purls.push(purl.clone());
        }
        for cpe in &other.cpes {
            if self.seen_cpes.contains(cpe) {
                continue;
            }
            if self.len() >= max_per_product {
                return Err(format!(
                    "CSAF product exceeds maximum of {max_per_product} identifiers"
                ));
            }
            let next_total = total_budget.saturating_add(1);
            if next_total > max_total {
                return Err(format!(
                    "CSAF product_tree exceeds maximum of {max_total} resolved identifiers"
                ));
            }
            *total_budget = next_total;
            self.seen_cpes.insert(cpe.clone());
            self.cpes.push(cpe.clone());
        }
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.purls.is_empty() && self.cpes.is_empty()
    }
}

#[derive(Debug, Default)]
struct ProductIndex {
    products: HashMap<String, ProductIdentifiers>,
    groups: HashMap<String, Vec<String>>,
}

fn extract_product_identifiers(fpn: &Value) -> ProductIdentifiers {
    let mut ids = ProductIdentifiers::default();
    let Some(helper) = fpn.get("product_identification_helper") else {
        return ids;
    };
    if let Some(raw_purl) = helper.get("purl").and_then(Value::as_str) {
        let trimmed = raw_purl.trim();
        if parse_purl(trimmed).is_some() {
            ids.insert_purl(trimmed.to_string());
        }
    }
    if let Some(raw_cpe) = helper.get("cpe").and_then(Value::as_str)
        && let Some(parsed) = parse_cpe23(raw_cpe)
    {
        ids.insert_cpe(parsed);
    }
    ids
}

fn record_full_product_name(
    fpn: &Value,
    index: &mut ProductIndex,
    visited_nodes: &mut usize,
    total_ids: &mut usize,
) -> Result<(), String> {
    *visited_nodes = visited_nodes.saturating_add(1);
    if *visited_nodes > MAX_CSAF_PRODUCT_NODES {
        return Err(format!(
            "CSAF product_tree exceeds maximum of {MAX_CSAF_PRODUCT_NODES} nodes"
        ));
    }
    let Some(product_id) = fpn
        .get("product_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };
    let ids = extract_product_identifiers(fpn);
    index
        .products
        .entry(product_id.to_string())
        .or_default()
        .extend_unique_bounded(
            &ids,
            MAX_CSAF_IDS_PER_PRODUCT,
            total_ids,
            MAX_CSAF_TOTAL_RESOLVED_IDS,
        )?;
    Ok(())
}

fn walk_csaf_branches(
    branches: &[Value],
    index: &mut ProductIndex,
    visited_nodes: &mut usize,
    total_ids: &mut usize,
) -> Result<(), String> {
    let mut stack: Vec<(&Value, usize)> = branches.iter().rev().map(|b| (b, 1)).collect();
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_CSAF_BRANCH_DEPTH {
            return Err(format!(
                "CSAF product_tree.branches exceeds maximum nesting depth of {MAX_CSAF_BRANCH_DEPTH}"
            ));
        }
        *visited_nodes = visited_nodes.saturating_add(1);
        if *visited_nodes > MAX_CSAF_PRODUCT_NODES {
            return Err(format!(
                "CSAF product_tree exceeds maximum of {MAX_CSAF_PRODUCT_NODES} nodes"
            ));
        }
        if let Some(fpn) = node.get("product") {
            record_full_product_name(fpn, index, visited_nodes, total_ids)?;
        }
        if let Some(children) = node.get("branches").and_then(Value::as_array) {
            let next_depth = depth.saturating_add(1);
            for child in children.iter().rev() {
                stack.push((child, next_depth));
            }
        }
    }
    Ok(())
}

struct RelationshipBounds {
    per_product: usize,
    total_ids: usize,
    visits: usize,
}

const DEFAULT_RELATIONSHIP_BOUNDS: RelationshipBounds = RelationshipBounds {
    per_product: MAX_CSAF_IDS_PER_PRODUCT,
    total_ids: MAX_CSAF_TOTAL_RESOLVED_IDS,
    visits: MAX_CSAF_RELATIONSHIP_VISITS,
};

fn resolve_relationships_bounded(
    relationships: &[Value],
    index: &mut ProductIndex,
    total_ids: &mut usize,
    bounds: &RelationshipBounds,
) -> Result<(), String> {
    if relationships.len() > MAX_CSAF_RELATIONSHIPS {
        return Err(format!(
            "CSAF product_tree.relationships exceeds maximum of {MAX_CSAF_RELATIONSHIPS} entries"
        ));
    }
    let mut rel_parents: HashMap<String, Vec<String>> = HashMap::new();
    for rel in relationships {
        let Some(fpn) = rel.get("full_product_name") else {
            continue;
        };
        let Some(rel_id) = fpn
            .get("product_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let own_ids = extract_product_identifiers(fpn);
        index
            .products
            .entry(rel_id.to_string())
            .or_default()
            .extend_unique_bounded(&own_ids, bounds.per_product, total_ids, bounds.total_ids)?;
        if let Some(parent_ref) = rel
            .get("product_reference")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            rel_parents
                .entry(rel_id.to_string())
                .or_default()
                .push(parent_ref.to_string());
        }
    }

    let mut rel_ids: Vec<String> = rel_parents.keys().cloned().collect();
    rel_ids.sort();
    let mut resolved_updates: Vec<(String, ProductIdentifiers)> = Vec::with_capacity(rel_ids.len());
    let mut visits = 0usize;
    for start_id in rel_ids {
        let mut collected = index.products.get(&start_id).cloned().unwrap_or_default();
        let mut seen = HashSet::new();
        seen.insert(start_id.clone());
        let mut stack: Vec<(String, usize)> = rel_parents
            .get(&start_id)
            .into_iter()
            .flatten()
            .map(|p| (p.clone(), 1))
            .collect();
        while let Some((cur, hop)) = stack.pop() {
            visits = visits.saturating_add(1);
            if visits > bounds.visits {
                return Err(format!(
                    "CSAF product_tree.relationships exceeds maximum of {} traversal visits",
                    bounds.visits
                ));
            }
            if !seen.insert(cur.clone()) {
                continue;
            }
            if let Some(parent_ids) = index.products.get(&cur) {
                collected.extend_unique_bounded(
                    parent_ids,
                    bounds.per_product,
                    total_ids,
                    bounds.total_ids,
                )?;
            }
            if hop < MAX_CSAF_RELATIONSHIP_HOPS
                && let Some(next_parents) = rel_parents.get(&cur)
            {
                for np in next_parents {
                    stack.push((np.clone(), hop + 1));
                }
            }
        }
        resolved_updates.push((start_id, collected));
    }
    for (id, ids) in resolved_updates {
        index.products.insert(id, ids);
    }
    Ok(())
}

fn build_product_index(product_tree: Option<&Value>) -> Result<ProductIndex, String> {
    let mut index = ProductIndex::default();
    let Some(tree) = product_tree else {
        return Ok(index);
    };
    let mut visited_nodes = 0usize;
    let mut total_ids = 0usize;
    if let Some(fpns) = tree.get("full_product_names").and_then(Value::as_array) {
        for fpn in fpns {
            record_full_product_name(fpn, &mut index, &mut visited_nodes, &mut total_ids)?;
        }
    }
    if let Some(branches) = tree.get("branches").and_then(Value::as_array) {
        walk_csaf_branches(branches, &mut index, &mut visited_nodes, &mut total_ids)?;
    }
    if let Some(groups) = tree.get("product_groups").and_then(Value::as_array) {
        for grp in groups {
            let Some(gid) = grp
                .get("group_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let members = grp
                .get("product_ids")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            index.groups.insert(gid.to_string(), members);
        }
    }
    if let Some(rels) = tree.get("relationships").and_then(Value::as_array) {
        resolve_relationships_bounded(
            rels,
            &mut index,
            &mut total_ids,
            &DEFAULT_RELATIONSHIP_BOUNDS,
        )?;
    }
    Ok(index)
}

fn append_product_note(
    notes: &mut HashMap<String, String>,
    pid: &str,
    raw_text: &str,
    updates: &mut usize,
    max_updates: usize,
    max_note_bytes: usize,
) -> Result<(), String> {
    *updates = updates.saturating_add(1);
    if *updates > max_updates {
        return Err(format!(
            "CSAF vulnerability notes exceed maximum of {max_updates} product mappings"
        ));
    }
    if let Some(existing) = notes.get_mut(pid) {
        if !existing.contains(raw_text) {
            let needed = existing
                .len()
                .saturating_add(3)
                .saturating_add(raw_text.len());
            if needed > max_note_bytes {
                return Err(format!(
                    "CSAF product note exceeds maximum of {max_note_bytes} bytes"
                ));
            }
            existing.push_str(" | ");
            existing.push_str(raw_text);
        }
    } else {
        if raw_text.len() > max_note_bytes {
            return Err(format!(
                "CSAF product note exceeds maximum of {max_note_bytes} bytes"
            ));
        }
        notes.insert(pid.to_string(), raw_text.to_string());
    }
    Ok(())
}

fn collect_notes_by_product_bounded(
    items: Option<&Vec<Value>>,
    groups: &HashMap<String, Vec<String>>,
    text_key: &str,
    impact_only: bool,
    max_updates: usize,
    max_note_bytes: usize,
) -> Result<HashMap<String, String>, String> {
    let mut notes: HashMap<String, String> = HashMap::new();
    let Some(list) = items else {
        return Ok(notes);
    };
    let mut updates = 0usize;
    for entry in list {
        if impact_only
            && !entry
                .get("category")
                .and_then(Value::as_str)
                .is_some_and(|c| c.eq_ignore_ascii_case("impact"))
        {
            continue;
        }
        let Some(raw_text) = entry
            .get(text_key)
            .and_then(Value::as_str)
            .map(sanitize_snippet)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if let Some(pids) = entry.get("product_ids").and_then(Value::as_array) {
            for pid in pids
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                append_product_note(
                    &mut notes,
                    pid,
                    &raw_text,
                    &mut updates,
                    max_updates,
                    max_note_bytes,
                )?;
            }
        }
        if let Some(gids) = entry.get("group_ids").and_then(Value::as_array) {
            for gid in gids.iter().filter_map(Value::as_str).map(str::trim) {
                if let Some(members) = groups.get(gid) {
                    for pid in members {
                        append_product_note(
                            &mut notes,
                            pid,
                            &raw_text,
                            &mut updates,
                            max_updates,
                            max_note_bytes,
                        )?;
                    }
                }
            }
        }
    }
    Ok(notes)
}

fn collect_notes_by_product(
    items: Option<&Vec<Value>>,
    groups: &HashMap<String, Vec<String>>,
    text_key: &str,
    impact_only: bool,
) -> Result<HashMap<String, String>, String> {
    collect_notes_by_product_bounded(
        items,
        groups,
        text_key,
        impact_only,
        MAX_CSAF_NOTE_UPDATES_PER_VULN,
        MAX_CSAF_NOTE_BYTES_PER_PRODUCT,
    )
}

fn collect_vuln_ids(vuln: &Value) -> Vec<String> {
    let mut ids = Vec::new();
    if let Some(cve) = vuln
        .get("cve")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ids.push(cve.to_string());
    }
    if let Some(extra_ids) = vuln.get("ids").and_then(Value::as_array) {
        for item in extra_ids {
            if let Some(txt) = item
                .get("text")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !ids
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(txt))
            {
                ids.push(txt.to_string());
            }
        }
    }
    ids
}

fn push_rules_for_product(
    vuln_id: &str,
    ids: &ProductIdentifiers,
    status: &str,
    justification: &str,
    ordinal: usize,
    out: &mut Vec<OpenVexRule>,
) -> Result<(), String> {
    for purl in &ids.purls {
        let Some(parsed) = parse_purl(purl) else {
            continue;
        };
        if out.len() >= MAX_CSAF_RULES {
            return Err(format!(
                "CSAF document exceeds maximum of {MAX_CSAF_RULES} expanded rules"
            ));
        }
        let mut rule = OpenVexRule::new(
            vuln_id.to_string(),
            Some(parsed.purl_type),
            parsed.namespace,
            Some(parsed.name),
            parsed.version,
            status.to_string(),
            justification.to_string(),
        );
        rule.qualifiers = parsed.qualifiers;
        rule.statement_ordinal = Some(ordinal);
        out.push(rule);
    }
    for cpe in &ids.cpes {
        if out.len() >= MAX_CSAF_RULES {
            return Err(format!(
                "CSAF document exceeds maximum of {MAX_CSAF_RULES} expanded rules"
            ));
        }
        let mut rule = OpenVexRule::from_cpe(
            vuln_id.to_string(),
            cpe.vendor.clone(),
            cpe.product.clone(),
            cpe.version.clone(),
            status.to_string(),
            justification.to_string(),
        );
        rule.statement_ordinal = Some(ordinal);
        out.push(rule);
    }
    Ok(())
}

fn process_csaf_vulnerability(
    vuln: &Value,
    index: &ProductIndex,
    scope: Option<&VexTargetScope>,
    ordinal: &mut usize,
    out: &mut Vec<OpenVexRule>,
) -> Result<(), String> {
    let vuln_ids = collect_vuln_ids(vuln);
    if vuln_ids.is_empty() {
        return Ok(());
    }
    if scope.is_some_and(|s| s.is_active() && !vuln_ids.iter().any(|id| s.matches_vuln_id(id))) {
        return Ok(());
    }
    let Some(product_status) = vuln.get("product_status").and_then(Value::as_object) else {
        return Ok(());
    };
    let flags = collect_notes_by_product(
        vuln.get("flags").and_then(Value::as_array),
        &index.groups,
        "label",
        false,
    )?;
    let threats = collect_notes_by_product(
        vuln.get("threats").and_then(Value::as_array),
        &index.groups,
        "details",
        true,
    )?;

    // Fail-safe increasing-risk order so intra-document conflicts resolve toward active risk
    // (`known_affected` / `under_investigation` override `fixed` / `known_not_affected`).
    for (bucket, mapped_status) in [
        ("known_not_affected", "not_affected"),
        ("fixed", "fixed"),
        ("under_investigation", "under_investigation"),
        ("known_affected", "affected"),
    ] {
        let Some(pids) = product_status.get(bucket).and_then(Value::as_array) else {
            continue;
        };
        for pid in pids.iter().filter_map(Value::as_str).map(str::trim) {
            let Some(prod_ids) = index.products.get(pid) else {
                continue;
            };
            if prod_ids.is_empty() {
                continue;
            }
            let justification = match (flags.get(pid), threats.get(pid)) {
                (Some(f), Some(t)) => format!("{f} | {t}"),
                (Some(f), None) => f.clone(),
                (None, Some(t)) => t.clone(),
                (None, None) => String::new(),
            };
            for vid in &vuln_ids {
                if scope.is_some_and(|s| s.is_active() && !s.matches_vuln_id(vid)) {
                    continue;
                }
                push_rules_for_product(
                    vid,
                    prod_ids,
                    mapped_status,
                    &justification,
                    *ordinal,
                    out,
                )?;
                *ordinal = ordinal.saturating_add(1);
            }
        }
    }
    Ok(())
}

pub(crate) fn parse_csaf_vex_value_scoped(
    root: &Value,
    scope: Option<&VexTargetScope>,
) -> Result<CsafVexDocument, String> {
    let Some(doc) = root.get("document").and_then(Value::as_object) else {
        return Err("invalid CSAF 2.0 document: missing `document` object".to_string());
    };
    let version = doc
        .get("csaf_version")
        .and_then(Value::as_str)
        .unwrap_or("");
    if version != "2.0" {
        return Err(format!(
            "unsupported CSAF version `{version}` (expected `2.0`)"
        ));
    }
    let category = doc.get("category").and_then(Value::as_str).unwrap_or("");
    if category != "csaf_vex" {
        return Err(format!(
            "unsupported CSAF category `{category}` (expected `csaf_vex`)"
        ));
    }

    let document_id = doc
        .get("tracking")
        .and_then(|t| t.get("id"))
        .and_then(Value::as_str)
        .map(sanitize_snippet);
    let publisher = doc
        .get("publisher")
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .map(sanitize_snippet);
    let title = doc
        .get("title")
        .and_then(Value::as_str)
        .map(sanitize_snippet);

    let index = build_product_index(root.get("product_tree"))?;
    let mut rules = Vec::new();
    let mut ordinal = 0usize;
    if let Some(vulns) = root.get("vulnerabilities").and_then(Value::as_array) {
        for vuln in vulns {
            process_csaf_vulnerability(vuln, &index, scope, &mut ordinal, &mut rules)?;
        }
    }

    Ok(CsafVexDocument {
        document_id,
        publisher,
        title,
        rules,
    })
}

/// Parses and validates an `OASIS CSAF 2.0` (`csaf_vex`) document, keeping only vulnerability
/// rules matching `scope` when active.
pub fn parse_csaf_vex_json_scoped(
    raw: &str,
    scope: Option<&VexTargetScope>,
) -> Result<CsafVexDocument, String> {
    check_json_nesting_depth(raw, MAX_VEX_JSON_DEPTH)?;
    let root: Value =
        serde_json::from_str(raw).map_err(|err| format!("invalid CSAF 2.0 JSON: {err}"))?;
    parse_csaf_vex_value_scoped(&root, scope)
}

/// Parses and validates an `OASIS CSAF 2.0` (`csaf_vex`) document without scope pruning.
///
/// # Examples
///
/// ```
/// use uirapia_sarif::parse_csaf_vex_json;
///
/// let csaf = r#"{
///   "document": { "category": "csaf_vex", "csaf_version": "2.0", "title": "Demo VEX" },
///   "product_tree": {
///     "full_product_names": [{
///       "product_id": "p1",
///       "name": "openssl",
///       "product_identification_helper": { "purl": "pkg:deb/debian/openssl@3.0.13" }
///     }]
///   },
///   "vulnerabilities": [{
///     "cve": "CVE-2025-0001",
///     "product_status": { "known_not_affected": ["p1"] }
///   }]
/// }"#;
/// let doc = parse_csaf_vex_json(csaf).expect("valid CSAF 2.0 VEX");
/// assert_eq!(doc.rules.len(), 1);
/// ```
pub fn parse_csaf_vex_json(raw: &str) -> Result<CsafVexDocument, String> {
    parse_csaf_vex_json_scoped(raw, None)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uirapia_core::{
        Confidence, EngineKind, Severity, SourcePosition, VexAuthority, VexPolicy, VexStatus,
    };

    use super::*;

    fn sample_csaf() -> serde_json::Value {
        serde_json::json!({
            "document": {
                "category": "csaf_vex",
                "csaf_version": "2.0",
                "title": "Vendor Advisory",
                "publisher": { "name": "Debian Security" },
                "tracking": { "id": "DSA-2025-001" }
            },
            "product_tree": {
                "branches": [{
                    "category": "vendor",
                    "name": "Debian",
                    "branches": [{
                        "category": "product_version",
                        "name": "openssl",
                        "product": {
                            "product_id": "deb-openssl",
                            "name": "openssl 3.0.13",
                            "product_identification_helper": {
                                "purl": "pkg:deb/debian/openssl@3.0.13"
                            }
                        }
                    }]
                }],
                "full_product_names": [{
                    "product_id": "cpe-curl",
                    "name": "curl 7.88.1",
                    "product_identification_helper": {
                        "cpe": "cpe:2.3:a:debian:curl:7.88.1:*:*:*:*:*:*:*"
                    }
                }, {
                    "product_id": "unidentifiable",
                    "name": "opaque appliance"
                }],
                "product_groups": [{
                    "group_id": "grp-core",
                    "product_ids": ["deb-openssl", "rel-openssl"]
                }],
                "relationships": [{
                    "product_reference": "deb-openssl",
                    "relates_to_product_reference": "unidentifiable",
                    "category": "default_component_of",
                    "full_product_name": {
                        "product_id": "rel-openssl",
                        "name": "openssl in app"
                    }
                }]
            },
            "vulnerabilities": [
                {
                    "cve": "CVE-2025-1001",
                    "ids": [{ "system_name": "GHSA", "text": "GHSA-aaaa-bbbb-cccc" }],
                    "flags": [{ "label": "vulnerable_code_not_in_execute_path", "group_ids": ["grp-core"] }],
                    "threats": [{ "category": "impact", "details": "Not reachable in default build", "product_ids": ["deb-openssl"] }],
                    "product_status": {
                        "known_not_affected": ["deb-openssl", "cpe-curl", "unidentifiable"]
                    }
                },
                {
                    "cve": "CVE-2025-2002",
                    "product_status": {
                        "known_not_affected": ["deb-openssl"],
                        "known_affected": ["deb-openssl"]
                    }
                }
            ]
        })
    }

    #[test]
    fn parses_csaf_branches_relationships_groups_flags_threats_and_cpe() {
        let parsed = parse_csaf_vex_json(&sample_csaf().to_string());
        assert!(parsed.is_ok());
        let Ok(doc) = parsed else { return };
        assert_eq!(doc.document_id.as_deref(), Some("DSA-2025-001"));
        assert_eq!(doc.publisher.as_deref(), Some("Debian Security"));
        assert!(
            doc.rules
                .iter()
                .all(|r| r.pkg_name.as_deref() != Some("opaque appliance"))
        );

        let mut policy = VexPolicy::empty();
        policy.add_layer(VexAuthority::VendorCsaf, doc.into_baseline());
        let resolver = policy.resolver();

        let mut f_deb = Finding::new(
            "UIRAPIA-SCA-001".to_string(),
            EngineKind::Sca,
            Severity::High,
            Confidence::High,
            "Vulnerable dependency `openssl@3.0.13` (CVE-2025-1001: test)".to_string(),
            PathBuf::from("var/lib/dpkg/status"),
            SourcePosition::one(),
            "1".repeat(64),
        );
        f_deb.purl = Some("pkg:deb/debian/openssl@3.0.13".to_string());
        let dec = resolver.resolve_finding(&f_deb);
        assert_eq!(dec.as_ref().map(|d| d.status), Some(VexStatus::NotAffected));
        assert!(
            dec.as_ref()
                .is_some_and(|d| d.note.contains("vulnerable_code_not_in_execute_path")
                    && d.note.contains("Not reachable"))
        );

        let mut f_curl = f_deb.clone();
        f_curl.message =
            "Vulnerable dependency `curl@7.88.1` (GHSA-aaaa-bbbb-cccc: test)".to_string();
        f_curl.purl = Some("pkg:deb/debian/curl@7.88.1".to_string());
        f_curl.fingerprint = "2".repeat(64);
        assert_eq!(
            resolver.resolve_finding(&f_curl).map(|d| d.status),
            Some(VexStatus::NotAffected)
        );

        // Intra-document conflict (`known_not_affected` + `known_affected`) fails safe to Affected!
        let mut f_conflict = f_deb;
        f_conflict.message =
            "Vulnerable dependency `openssl@3.0.13` (CVE-2025-2002: test)".to_string();
        f_conflict.fingerprint = "3".repeat(64);
        assert_eq!(
            resolver.resolve_finding(&f_conflict).map(|d| d.status),
            Some(VexStatus::Affected)
        );
    }

    #[test]
    fn rejects_invalid_version_category_deep_branches_and_deep_json() {
        let wrong_ver = r#"{"document":{"csaf_version":"1.2","category":"csaf_vex"}}"#;
        assert!(parse_csaf_vex_json(wrong_ver).is_err());
        let wrong_cat =
            r#"{"document":{"csaf_version":"2.0","category":"csaf_security_advisory"}}"#;
        assert!(parse_csaf_vex_json(wrong_cat).is_err());
        assert!(parse_csaf_vex_json("{}").is_err());

        let mut nested_branch = serde_json::json!({
            "category": "product_version",
            "name": "leaf"
        });
        for _ in 0..=MAX_CSAF_BRANCH_DEPTH {
            nested_branch = serde_json::json!({
                "category": "vendor",
                "name": "lvl",
                "branches": [nested_branch]
            });
        }
        let deep_branches = serde_json::json!({
            "document": { "csaf_version": "2.0", "category": "csaf_vex" },
            "product_tree": { "branches": [nested_branch] }
        });
        assert!(
            parse_csaf_vex_json(&deep_branches.to_string())
                .is_err_and(|e| e.contains("nesting depth"))
        );

        let deep_json = format!(
            "{}{}",
            "[".repeat(MAX_VEX_JSON_DEPTH + 1),
            "]".repeat(MAX_VEX_JSON_DEPTH + 1)
        );
        assert!(check_json_nesting_depth(&deep_json, MAX_VEX_JSON_DEPTH).is_err());
        let quoted_braces = format!("\"{}\"", "{".repeat(MAX_VEX_JSON_DEPTH + 10));
        assert!(check_json_nesting_depth(&quoted_braces, MAX_VEX_JSON_DEPTH).is_ok());
    }

    #[test]
    fn cyclic_relationships_terminate_and_scope_prunes_unrelated_cves() {
        let cyclic = serde_json::json!({
            "document": { "csaf_version": "2.0", "category": "csaf_vex" },
            "product_tree": {
                "relationships": [
                    {
                        "product_reference": "b",
                        "relates_to_product_reference": "b",
                        "category": "default_component_of",
                        "full_product_name": {
                            "product_id": "a",
                            "name": "a",
                            "product_identification_helper": { "purl": "pkg:deb/debian/openssl@3.0.13" }
                        }
                    },
                    {
                        "product_reference": "a",
                        "relates_to_product_reference": "a",
                        "category": "default_component_of",
                        "full_product_name": { "product_id": "b", "name": "b" }
                    }
                ]
            },
            "vulnerabilities": [
                { "cve": "CVE-2025-1111", "product_status": { "fixed": ["b"] } },
                { "cve": "CVE-2025-9999", "product_status": { "known_not_affected": ["b"] } }
            ]
        });
        let mut scope = VexTargetScope::default();
        scope.vuln_ids.insert("cve-2025-1111".to_string());
        let parsed = parse_csaf_vex_json_scoped(&cyclic.to_string(), Some(&scope));
        assert!(parsed.is_ok());
        if let Ok(doc) = parsed {
            assert_eq!(doc.rules.len(), 1);
            assert_eq!(
                doc.rules.first().map(|r| r.vuln_id.as_str()),
                Some("CVE-2025-1111")
            );
        }
    }

    #[test]
    fn csaf_json_depth_scope_and_identifier_dedup_boundaries() {
        assert!(ProductIdentifiers::default().is_empty());
        let ok_depth = format!(
            "{}{}",
            "{".repeat(MAX_VEX_JSON_DEPTH),
            "}".repeat(MAX_VEX_JSON_DEPTH)
        );
        let bad_depth = format!(
            "{}{}",
            "{".repeat(MAX_VEX_JSON_DEPTH + 1),
            "}".repeat(MAX_VEX_JSON_DEPTH + 1)
        );
        assert!(check_json_nesting_depth(&ok_depth, MAX_VEX_JSON_DEPTH).is_ok());
        assert!(check_json_nesting_depth(&bad_depth, MAX_VEX_JSON_DEPTH).is_err());
        assert!(
            check_json_nesting_depth(&"{}".repeat(MAX_VEX_JSON_DEPTH + 5), MAX_VEX_JSON_DEPTH)
                .is_ok()
        );
        let escaped = format!(r#"{{"a":"\"{{{}{}"}}"#, "{".repeat(MAX_VEX_JSON_DEPTH), "}");
        assert!(check_json_nesting_depth(&escaped, MAX_VEX_JSON_DEPTH).is_ok());
        let escaped_bs_then_deep = format!(
            r#"{{"a":"\\","b":{}{}}}"#,
            "[".repeat(MAX_VEX_JSON_DEPTH),
            "]".repeat(MAX_VEX_JSON_DEPTH)
        );
        assert!(check_json_nesting_depth(&escaped_bs_then_deep, MAX_VEX_JSON_DEPTH).is_err());

        let mut f = Finding::new(
            "UIRAPIA-SCA-001".to_string(),
            EngineKind::Sca,
            Severity::High,
            Confidence::High,
            "msg".to_string(),
            PathBuf::from("Cargo.lock"),
            SourcePosition::one(),
            "Ab".repeat(32),
        );
        f.legacy_fingerprint = Some("Cd".repeat(32));
        f.vuln_id = Some("CVE-2025-1234".to_string());
        f.aliases = vec!["GHSA-1111-2222-3333".to_string()];
        f.purl = Some("pkg:cargo/openssl@0.10.50".to_string());
        assert!(!VexTargetScope::default().is_active());
        let fp_only = VexTargetScope {
            fingerprints: ["a".repeat(64)].into_iter().collect(),
            ..VexTargetScope::default()
        };
        assert!(fp_only.is_active());
        assert!(fp_only.matches_fingerprint(&"A".repeat(64)));
        assert!(!fp_only.matches_fingerprint(&"b".repeat(64)));
        let scope = VexTargetScope::from_findings_and_sbom(&[f], &SbomReport::default());
        assert!(scope.is_active());
        assert!(scope.matches_vuln_id("ghsa-1111-2222-3333"));
        assert!(scope.matches_fingerprint(&"cd".repeat(32)));
        assert!(scope.package_names.contains("openssl"));

        let fpn_dup = serde_json::json!({
            "product_id": "p1",
            "product_identification_helper": { "purl": "pkg:cargo/openssl@0.10.50" }
        });
        let fpn_bad = serde_json::json!({
            "product_id": "p2",
            "product_identification_helper": { "purl": "not-a-purl" }
        });
        assert_eq!(extract_product_identifiers(&fpn_dup).purls.len(), 1);
        assert!(extract_product_identifiers(&fpn_bad).is_empty());

        let dup_flags = vec![
            serde_json::json!({"label": "inline_mitigations_already_exist", "product_ids": ["p1"]}),
            serde_json::json!({"label": "inline_mitigations_already_exist", "product_ids": ["p1"]}),
        ];
        let notes = collect_notes_by_product(Some(&dup_flags), &HashMap::new(), "label", false);
        assert_eq!(
            notes.ok().and_then(|m| m.get("p1").cloned()),
            Some("inline_mitigations_already_exist".to_string())
        );
    }

    #[test]
    fn csaf_node_branch_relationship_count_and_hop_caps() {
        let fpn = serde_json::json!({
            "product_id": "p1",
            "product_identification_helper": { "purl": "pkg:cargo/openssl@0.10.50" }
        });
        let mut idx = ProductIndex::default();
        let mut visited = MAX_CSAF_PRODUCT_NODES - 1;
        let mut total_ids = 0usize;
        assert!(record_full_product_name(&fpn, &mut idx, &mut visited, &mut total_ids).is_ok());
        assert!(record_full_product_name(&fpn, &mut idx, &mut visited, &mut total_ids).is_err());

        let mut exact_branch = serde_json::json!({ "category": "product_version", "name": "leaf" });
        for _ in 1..MAX_CSAF_BRANCH_DEPTH {
            exact_branch = serde_json::json!({
                "category": "vendor", "name": "n", "branches": [exact_branch]
            });
        }
        let mut b_idx = ProductIndex::default();
        let mut b_vis = 0usize;
        let mut branch_id_count = 0usize;
        assert!(
            walk_csaf_branches(
                std::slice::from_ref(&exact_branch),
                &mut b_idx,
                &mut b_vis,
                &mut branch_id_count
            )
            .is_ok()
        );
        let mut b_vis_cap = MAX_CSAF_PRODUCT_NODES - 1;
        let one_a = [serde_json::json!({"name": "a"})];
        let one_b = [serde_json::json!({"name": "b"})];
        assert!(
            walk_csaf_branches(&one_a, &mut b_idx, &mut b_vis_cap, &mut branch_id_count).is_ok()
        );
        assert_eq!(b_vis_cap, MAX_CSAF_PRODUCT_NODES);
        assert!(
            walk_csaf_branches(&one_b, &mut b_idx, &mut b_vis_cap, &mut branch_id_count).is_err()
        );

        let mut hop_rels = vec![serde_json::json!({
            "full_product_name": {
                "product_id": "p0",
                "name": "root",
                "product_identification_helper": { "purl": "pkg:deb/debian/openssl@3.0.13" }
            }
        })];
        for i in 1..=(MAX_CSAF_RELATIONSHIP_HOPS + 1) {
            hop_rels.push(serde_json::json!({
                "product_reference": format!("p{}", i - 1),
                "relates_to_product_reference": "p0",
                "full_product_name": { "product_id": format!("p{i}"), "name": "node" }
            }));
        }
        let mut h_idx = ProductIndex::default();
        let mut hop_id_count = 0usize;
        assert!(
            resolve_relationships_bounded(
                &hop_rels,
                &mut h_idx,
                &mut hop_id_count,
                &DEFAULT_RELATIONSHIP_BOUNDS
            )
            .is_ok()
        );
        assert_eq!(
            h_idx
                .products
                .get(&format!("p{MAX_CSAF_RELATIONSHIP_HOPS}"))
                .map_or(0, |ids| ids.purls.len()),
            1
        );
        assert_eq!(
            h_idx
                .products
                .get(&format!("p{}", MAX_CSAF_RELATIONSHIP_HOPS + 1))
                .map_or(0, |ids| ids.purls.len()),
            0
        );

        let mut r_idx = ProductIndex::default();
        let mut r_count = 0usize;
        assert!(
            resolve_relationships_bounded(
                &vec![Value::Null; MAX_CSAF_RELATIONSHIPS],
                &mut r_idx,
                &mut r_count,
                &DEFAULT_RELATIONSHIP_BOUNDS
            )
            .is_ok()
        );
        assert!(
            resolve_relationships_bounded(
                &vec![Value::Null; MAX_CSAF_RELATIONSHIPS + 1],
                &mut r_idx,
                &mut r_count,
                &DEFAULT_RELATIONSHIP_BOUNDS
            )
            .is_err()
        );
    }

    #[test]
    fn csaf_product_identifiers_bounded_for_purls_and_cpes() {
        let mut dst = ProductIdentifiers::default();
        let mut one = ProductIdentifiers::default();
        one.insert_purl("pkg:cargo/a@1.0".to_string());
        let mut budget = 0usize;
        assert!(dst.extend_unique_bounded(&one, 2, &mut budget, 1).is_ok());
        // Duplicate does not consume budget or exceed per-product cap.
        assert!(dst.extend_unique_bounded(&one, 2, &mut budget, 1).is_ok());
        assert_eq!(budget, 1);

        let mut two = ProductIdentifiers::default();
        let Some(cpe1) = parse_cpe23("cpe:2.3:a:debian:openssl:3.0.13:*:*:*:*:*:*:*") else {
            return;
        };
        two.insert_cpe(cpe1);
        assert!(dst.extend_unique_bounded(&two, 2, &mut budget, 2).is_ok());
        assert!(dst.extend_unique_bounded(&two, 2, &mut budget, 2).is_ok());
        assert_eq!(budget, 2);

        let mut third_purl = ProductIdentifiers::default();
        third_purl.insert_purl("pkg:cargo/b@1.0".to_string());
        assert!(
            dst.extend_unique_bounded(&third_purl, 2, &mut budget, 10)
                .is_err()
        );
        assert!(
            dst.extend_unique_bounded(&third_purl, 10, &mut budget, 2)
                .is_err()
        );

        let mut third_cpe = ProductIdentifiers::default();
        let Some(cpe2) = parse_cpe23("cpe:2.3:a:debian:curl:7.88.1:*:*:*:*:*:*:*") else {
            return;
        };
        third_cpe.insert_cpe(cpe2);
        assert!(
            dst.extend_unique_bounded(&third_cpe, 2, &mut budget, 10)
                .is_err()
        );
        assert!(
            dst.extend_unique_bounded(&third_cpe, 10, &mut budget, 2)
                .is_err()
        );
        assert_eq!(dst.len(), 2);
        assert_eq!(budget, 2);
    }

    #[test]
    fn csaf_relationship_visit_and_total_id_caps_enforce_exact_boundaries() {
        let rels = vec![
            serde_json::json!({
                "product_reference": "base",
                "full_product_name": { "product_id": "a", "name": "a" }
            }),
            serde_json::json!({
                "product_reference": "base",
                "full_product_name": { "product_id": "b", "name": "b" }
            }),
        ];
        let mut idx_ok = ProductIndex::default();
        let mut count_ok = 0usize;
        let ok_bounds = RelationshipBounds {
            per_product: 4,
            total_ids: 4,
            visits: 2,
        };
        assert!(
            resolve_relationships_bounded(&rels, &mut idx_ok, &mut count_ok, &ok_bounds).is_ok()
        );

        let mut idx_err = ProductIndex::default();
        let mut count_err = 0usize;
        let tight_visits = RelationshipBounds {
            per_product: 4,
            total_ids: 4,
            visits: 1,
        };
        assert!(
            resolve_relationships_bounded(&rels, &mut idx_err, &mut count_err, &tight_visits)
                .is_err()
        );

        let mut base_ids = ProductIdentifiers::default();
        base_ids.insert_purl("pkg:deb/debian/openssl@3.0.13".to_string());
        let mut idx_id_cap = ProductIndex::default();
        idx_id_cap.products.insert("base".to_string(), base_ids);
        let mut used = 1usize;
        let tight_ids = RelationshipBounds {
            per_product: 4,
            total_ids: 2,
            visits: 10,
        };
        assert!(
            resolve_relationships_bounded(&rels, &mut idx_id_cap, &mut used, &tight_ids).is_err()
        );
    }

    #[test]
    fn csaf_note_update_and_byte_caps_and_dos_bombs_fail_closed() {
        let mut groups = HashMap::new();
        groups.insert("g1".to_string(), vec!["p1".to_string(), "p2".to_string()]);
        let exact_insert = vec![serde_json::json!({ "label": "abcd", "product_ids": ["p1"] })];
        assert!(
            collect_notes_by_product_bounded(Some(&exact_insert), &groups, "label", false, 1, 4)
                .is_ok()
        );
        assert!(
            collect_notes_by_product_bounded(Some(&exact_insert), &groups, "label", false, 1, 3)
                .is_err()
        );
        let two_items = vec![
            serde_json::json!({ "label": "ab", "product_ids": ["p1"] }),
            serde_json::json!({ "label": "cd", "group_ids": ["g1"] }),
        ];
        // 3 updates total (`p1` + `p1` + `p2`); append `"ab" + " | " + "cd"` == 7 bytes.
        assert!(
            collect_notes_by_product_bounded(Some(&two_items), &groups, "label", false, 3, 7)
                .is_ok()
        );
        assert!(
            collect_notes_by_product_bounded(Some(&two_items), &groups, "label", false, 2, 7)
                .is_err()
        );
        assert!(
            collect_notes_by_product_bounded(Some(&two_items), &groups, "label", false, 3, 6)
                .is_err()
        );

        // Hub-and-spoke relationship bomb exceeding MAX_CSAF_IDS_PER_PRODUCT (256).
        let mut bomb_rels = Vec::new();
        for i in 0..300 {
            bomb_rels.push(serde_json::json!({
                "product_reference": format!("b{i}"),
                "full_product_name": {
                    "product_id": "hub",
                    "name": "hub",
                    "product_identification_helper": {
                        "purl": format!("pkg:cargo/dep{i}@1.0.0")
                    }
                }
            }));
        }
        let rel_bomb = serde_json::json!({
            "document": { "csaf_version": "2.0", "category": "csaf_vex", "title": "Rel Bomb" },
            "product_tree": { "relationships": bomb_rels },
            "vulnerabilities": []
        });
        assert!(parse_csaf_vex_json(&rel_bomb.to_string()).is_err());

        // Group-note amplification bomb exceeding MAX_CSAF_NOTE_UPDATES_PER_VULN (100_000).
        let group_members: Vec<String> = (0..2_000).map(|i| format!("p{i}")).collect();
        let flags: Vec<Value> = (0..55)
            .map(|i| serde_json::json!({ "label": format!("f{i}"), "group_ids": ["g"] }))
            .collect();
        let note_bomb = serde_json::json!({
            "document": { "csaf_version": "2.0", "category": "csaf_vex", "title": "Note Bomb" },
            "product_tree": { "product_groups": [{ "group_id": "g", "product_ids": group_members }] },
            "vulnerabilities": [{ "cve": "CVE-2025-9999", "flags": flags, "product_status": {} }]
        });
        assert!(parse_csaf_vex_json(&note_bomb.to_string()).is_err());
    }
}
