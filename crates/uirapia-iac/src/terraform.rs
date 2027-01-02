// SPDX-License-Identifier: Apache-2.0

//! Zero-copy streaming auditor for `Terraform` / `OpenTofu` configurations
//! (`.tf`, `.tf.json`, `.tofu`, `.tofu.json`) covering `UIRAPIA-TF-001..005`.

use std::borrow::Cow;
use std::sync::LazyLock;

use aho_corasick::AhoCorasick;
use serde_json::Value;
use uirapia_core::{
    Confidence, CweId, EngineKind, Finding, ScannedFile, Severity, compute_fingerprint,
    compute_fingerprint_v2, disambiguate_v2_fingerprints,
};

pub const RULE_TF_OPEN_INGRESS: &str = "UIRAPIA-TF-001";
pub const RULE_TF_PUBLIC_STORAGE_OR_DB: &str = "UIRAPIA-TF-002";
pub const RULE_TF_UNENCRYPTED_AT_REST: &str = "UIRAPIA-TF-003";
pub const RULE_TF_IAM_WILDCARD: &str = "UIRAPIA-TF-004";
pub const RULE_TF_INSECURE_TLS_OR_HTTP: &str = "UIRAPIA-TF-005";

const MAX_HCL_DEPTH: usize = 64;

const TF_PREFILTER_NEEDLES: &[&str] = &[
    "0.0.0.0/0",
    "::/0",
    "public-read",
    "public_access",
    "publicly_accessible",
    "allUsers",
    "allAuthenticatedUsers",
    "allow_nested_items_to_be_public",
    "allow_blob_public_access",
    "container_access_type",
    "encrypted",
    "encryption",
    "require_ssl",
    "iam_policy",
    "aws_iam_",
    "roles/owner",
    "roles/editor",
    "lb_listener",
    "alb_listener",
    "aws_elb",
    "https_traffic_only",
    "ssl_policy",
    "tls_version",
    "minimum_protocol_version",
    "security_policy",
    "security_group",
    "compute_firewall",
    "network_security",
    "s3_bucket",
    "db_instance",
    "rds_cluster",
    "aws_ebs_volume",
    "aws_efs_file_system",
];

static TF_PREFILTER: LazyLock<Option<AhoCorasick>> = LazyLock::new(|| {
    AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(TF_PREFILTER_NEEDLES)
        .ok()
});

const SENSITIVE_PORTS: &[i64] = &[
    22, 23, 3389, 3306, 5432, 6379, 27017, 9200, 5601, 2375, 2379, 6443,
];

fn has_ascii_suffix_ignore_case(s: &str, suffix: &str) -> bool {
    s.len() > suffix.len()
        && s.get(s.len() - suffix.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

fn is_terraform_json_name(name: &str) -> bool {
    has_ascii_suffix_ignore_case(name, ".tf.json")
        || has_ascii_suffix_ignore_case(name, ".tofu.json")
}

pub(crate) fn is_terraform_file(file: &ScannedFile) -> bool {
    if crate::has_ext_ascii_ci(file, "tf") || crate::has_ext_ascii_ci(file, "tofu") {
        return true;
    }
    file.file_name_str().is_some_and(is_terraform_json_name)
}

fn is_audited_tf_resource_type(is_data: bool, res_type: &str) -> bool {
    if is_data {
        return res_type == "aws_iam_policy_document";
    }
    matches!(
        res_type,
        "aws_security_group"
            | "aws_security_group_rule"
            | "aws_vpc_security_group_ingress_rule"
            | "google_compute_firewall"
            | "azurerm_network_security_group"
            | "azurerm_network_security_rule"
            | "aws_s3_bucket"
            | "aws_s3_bucket_acl"
            | "aws_s3_bucket_public_access_block"
            | "aws_db_instance"
            | "aws_rds_cluster"
            | "google_storage_bucket_iam_binding"
            | "google_storage_bucket_iam_member"
            | "azurerm_storage_account"
            | "azurerm_storage_container"
            | "aws_ebs_volume"
            | "aws_efs_file_system"
            | "aws_ebs_encryption_by_default"
            | "azurerm_managed_disk"
            | "google_sql_database_instance"
            | "aws_iam_policy"
            | "aws_iam_role_policy"
            | "aws_iam_user_policy"
            | "aws_iam_group_policy"
            | "google_project_iam_binding"
            | "google_project_iam_member"
            | "google_organization_iam_binding"
            | "google_organization_iam_member"
            | "aws_lb_listener"
            | "aws_alb_listener"
            | "aws_elb"
            | "aws_api_gateway_domain_name"
            | "aws_cloudfront_distribution"
            | "google_compute_ssl_policy"
    )
}

#[derive(Debug)]
enum TfVal<'a> {
    Bool(bool),
    Int(i64),
    Str(Cow<'a, str>),
    List(Vec<TfVal<'a>>),
    Obj(Vec<(Cow<'a, str>, TfVal<'a>, usize)>),
    Other,
}

impl TfVal<'_> {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_ref()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Str(s) if s.eq_ignore_ascii_case("true") => Some(true),
            Self::Str(s) if s.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Str(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    fn iter_strings(&self) -> Vec<&str> {
        match self {
            Self::Str(s) => vec![s.as_ref()],
            Self::List(items) => items.iter().filter_map(Self::as_str).collect(),
            _ => Vec::new(),
        }
    }
}

#[derive(Debug, Default)]
struct TfBlock<'a> {
    block_type: &'a str,
    offset: usize,
    attrs: Vec<(&'a str, TfVal<'a>, usize)>,
    children: Vec<TfBlock<'a>>,
}

impl<'a> TfBlock<'a> {
    fn attr_entry(&self, key: &str) -> Option<(&TfVal<'a>, usize)> {
        self.attrs
            .iter()
            .rfind(|(k, _, _)| *k == key)
            .map(|(_, val, off)| (val, *off))
    }

    fn attr_str(&self, key: &str) -> Option<(&str, usize)> {
        let (val, off) = self.attr_entry(key)?;
        val.as_str().map(|s| (s, off))
    }

    fn attr_bool(&self, key: &str) -> Option<(bool, usize)> {
        let (val, off) = self.attr_entry(key)?;
        val.as_bool().map(|b| (b, off))
    }

    fn attr_i64(&self, key: &str) -> Option<i64> {
        self.attr_entry(key).and_then(|(val, _)| val.as_i64())
    }

    fn attr_has_any_cidr(&self, key: &str) -> Option<usize> {
        let (val, off) = self.attr_entry(key)?;
        let hit = val
            .iter_strings()
            .into_iter()
            .any(|s| matches!(s.trim(), "0.0.0.0/0" | "::/0"));
        hit.then_some(off)
    }

    fn children_named(&self, name: &str) -> impl Iterator<Item = &TfBlock<'a>> {
        self.children.iter().filter(move |b| b.block_type == name)
    }
}

struct HclCursor<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> HclCursor<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_two(&self) -> Option<&[u8]> {
        self.bytes.get(self.pos..self.pos + 2)
    }

    fn skip_ws_and_comments_keep_comma(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else if b == b'#' {
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == b'\n' {
                        break;
                    }
                }
            } else if self.peek_two() == Some(b"//") {
                self.pos += 2;
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == b'\n' {
                        break;
                    }
                }
            } else if self.peek_two() == Some(b"/*") {
                self.pos += 2;
                while self.pos < self.bytes.len() {
                    if self.peek_two() == Some(b"*/") {
                        self.pos += 2;
                        break;
                    }
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn skip_ws_and_comments(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() || b == b',' {
                self.pos += 1;
            } else if b == b'#' {
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == b'\n' {
                        break;
                    }
                }
            } else if self.peek_two() == Some(b"//") {
                self.pos += 2;
                while let Some(c) = self.peek() {
                    self.pos += 1;
                    if c == b'\n' {
                        break;
                    }
                }
            } else if self.peek_two() == Some(b"/*") {
                self.pos += 2;
                while self.pos < self.bytes.len() {
                    if self.peek_two() == Some(b"*/") {
                        self.pos += 2;
                        break;
                    }
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn skip_ws_only(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn read_ident(&mut self) -> Option<&'a str> {
        let start = self.pos;
        let first = self.peek()?;
        if !(first.is_ascii_alphabetic()
            || first == b'_'
            || first == b'-'
            || first.is_ascii_digit())
        {
            return None;
        }
        self.pos += 1;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.') {
                self.pos += 1;
            } else {
                break;
            }
        }
        self.src.get(start..self.pos)
    }

    fn read_quoted_string(&mut self) -> Option<Cow<'a, str>> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let start = self.pos;
        let mut has_escape = false;
        let mut interp_depth = 0usize;

        while let Some(b) = self.peek() {
            if b == b'\\' {
                has_escape = true;
                self.pos += 1;
                if self.peek().is_some() {
                    self.pos += 1;
                }
                continue;
            }
            if interp_depth == 0 && self.peek_two() == Some(b"${") {
                interp_depth = 1;
                self.pos += 2;
                continue;
            }
            if interp_depth > 0 {
                if b == b'{' {
                    interp_depth += 1;
                } else if b == b'}' {
                    interp_depth -= 1;
                } else if b == b'"' {
                    let _ = self.read_quoted_string_inner();
                    continue;
                }
                self.pos += 1;
                continue;
            }
            if b == b'"' {
                let raw = self.src.get(start..self.pos).unwrap_or("");
                self.pos += 1;
                return Some(if has_escape {
                    Cow::Owned(unescape_hcl_str(raw))
                } else {
                    Cow::Borrowed(raw)
                });
            }
            self.pos += 1;
        }
        None
    }

    fn read_quoted_string_inner(&mut self) -> bool {
        if self.peek() != Some(b'"') {
            return false;
        }
        self.pos += 1;
        while let Some(b) = self.peek() {
            if b == b'\\' {
                self.pos += 1;
                if self.peek().is_some() {
                    self.pos += 1;
                }
                continue;
            }
            self.pos += 1;
            if b == b'"' {
                return true;
            }
        }
        false
    }

    fn read_heredoc(&mut self) -> Option<Cow<'a, str>> {
        if self.peek_two() != Some(b"<<") {
            return None;
        }
        self.pos += 2;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let marker = self.read_ident()?;
        while let Some(b) = self.peek() {
            self.pos += 1;
            if b == b'\n' {
                break;
            }
        }
        let body_start = self.pos;
        while self.pos < self.bytes.len() {
            let line_start = self.pos;
            while let Some(b) = self.peek() {
                if b == b'\n' {
                    break;
                }
                self.pos += 1;
            }
            let line_end = self.pos;
            if self.peek() == Some(b'\n') {
                self.pos += 1;
            }
            let line = self.src.get(line_start..line_end).unwrap_or("").trim();
            if line == marker {
                let body = self.src.get(body_start..line_start).unwrap_or("");
                return Some(Cow::Borrowed(body));
            }
        }
        Some(Cow::Borrowed(self.src.get(body_start..).unwrap_or("")))
    }

    fn skip_balanced(&mut self, open: u8, close: u8) {
        if self.peek() != Some(open) {
            return;
        }
        self.pos += 1;
        let mut nesting = 1usize;
        while nesting > 0 && self.pos < self.bytes.len() {
            self.skip_ws_and_comments();
            let before = self.pos;
            let Some(b) = self.peek() else {
                break;
            };
            if b == b'"' {
                if self.read_quoted_string().is_none() {
                    self.pos += 1;
                }
            } else if self.peek_two() == Some(b"<<") {
                if self.read_heredoc().is_none() {
                    self.pos += 2;
                }
            } else if b == open {
                nesting = nesting.saturating_add(1);
                self.pos += 1;
            } else if b == close {
                nesting -= 1;
                self.pos += 1;
            } else {
                self.pos += 1;
            }
            if self.pos == before {
                self.pos += 1;
            }
        }
    }

    fn read_primary_value(&mut self, depth: usize) -> TfVal<'a> {
        self.skip_ws_and_comments();
        let Some(b) = self.peek() else {
            return TfVal::Other;
        };
        if depth > MAX_HCL_DEPTH {
            match b {
                b'{' => self.skip_balanced(b'{', b'}'),
                b'[' => self.skip_balanced(b'[', b']'),
                b'(' => self.skip_balanced(b'(', b')'),
                b'"' => {
                    let _ = self.read_quoted_string();
                }
                _ => {
                    self.pos += 1;
                }
            }
            return TfVal::Other;
        }
        if b == b'"' {
            return self.read_quoted_string().map_or(TfVal::Other, TfVal::Str);
        }
        if self.peek_two() == Some(b"<<") {
            return self.read_heredoc().map_or(TfVal::Other, TfVal::Str);
        }
        if b == b'[' {
            return self.read_list(depth + 1);
        }
        if b == b'{' {
            return self.read_object(depth + 1);
        }
        if b == b'(' {
            self.pos += 1;
            let inner = self.read_value(depth + 1);
            self.skip_ws_and_comments_keep_comma();
            if self.peek() == Some(b')') {
                self.pos += 1;
            }
            return inner;
        }
        if b == b'!' && self.peek_two() != Some(b"!=") {
            self.pos += 1;
            let _ = self.read_value(depth + 1);
            return TfVal::Other;
        }
        if let Some(ident) = self.read_ident() {
            return self.finish_ident_value(ident, depth);
        }
        self.pos += 1;
        TfVal::Other
    }

    fn read_value(&mut self, depth: usize) -> TfVal<'a> {
        let mut val = self.read_primary_value(depth);
        if depth > MAX_HCL_DEPTH {
            return val;
        }
        for _ in 0..MAX_HCL_DEPTH {
            self.skip_ws_and_comments_keep_comma();
            let Some(b) = self.peek() else {
                break;
            };
            match b {
                b'[' => {
                    self.skip_balanced(b'[', b']');
                    val = TfVal::Other;
                }
                b'(' => {
                    self.skip_balanced(b'(', b')');
                    val = TfVal::Other;
                }
                b'.' => {
                    self.pos += 1;
                    if self.peek() == Some(b'*') {
                        self.pos += 1;
                    } else {
                        let _ = self.read_ident();
                    }
                    val = TfVal::Other;
                }
                b'?' => {
                    self.pos += 1;
                    let _ = self.read_value(depth + 1);
                    self.skip_ws_and_comments_keep_comma();
                    if self.peek() == Some(b':') {
                        self.pos += 1;
                        let _ = self.read_value(depth + 1);
                    }
                    return TfVal::Other;
                }
                _ => {
                    let two = self.peek_two();
                    if matches!(two, Some(b"==" | b"!=" | b"<=" | b">=" | b"&&" | b"||")) {
                        self.pos += 2;
                        let _ = self.read_value(depth + 1);
                        return TfVal::Other;
                    }
                    if matches!(b, b'+' | b'-' | b'*' | b'/' | b'%' | b'<' | b'>')
                        && !matches!(two, Some(b"=>" | b"<<" | b"//" | b"/*"))
                    {
                        self.pos += 1;
                        let _ = self.read_value(depth + 1);
                        return TfVal::Other;
                    }
                    break;
                }
            }
        }
        val
    }

    fn finish_ident_value(&mut self, ident: &'a str, depth: usize) -> TfVal<'a> {
        if ident == "true" {
            return TfVal::Bool(true);
        }
        if ident == "false" {
            return TfVal::Bool(false);
        }
        if let Ok(num) = ident.parse::<i64>() {
            return TfVal::Int(num);
        }
        let save = self.pos;
        self.skip_ws_only();
        if self.peek() == Some(b'(') {
            if ident == "jsonencode" {
                self.pos += 1;
                let inner = self.read_value(depth + 1);
                self.skip_ws_and_comments();
                if self.peek() == Some(b')') {
                    self.pos += 1;
                }
                return inner;
            }
            self.skip_balanced(b'(', b')');
            return TfVal::Other;
        }
        self.pos = save;
        TfVal::Str(Cow::Borrowed(ident))
    }

    fn read_list(&mut self, depth: usize) -> TfVal<'a> {
        if self.peek() != Some(b'[') {
            return TfVal::Other;
        }
        if depth > MAX_HCL_DEPTH {
            self.skip_balanced(b'[', b']');
            return TfVal::Other;
        }
        self.pos += 1;
        let mut items = Vec::new();
        while self.pos < self.bytes.len() {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.pos += 1;
                break;
            }
            let before = self.pos;
            let val = self.read_value(depth + 1);
            if items.len() < 128 {
                items.push(val);
            }
            if self.pos == before {
                self.pos += 1;
            }
        }
        TfVal::List(items)
    }

    fn read_object(&mut self, depth: usize) -> TfVal<'a> {
        if self.peek() != Some(b'{') {
            return TfVal::Other;
        }
        if depth > MAX_HCL_DEPTH {
            self.skip_balanced(b'{', b'}');
            return TfVal::Other;
        }
        self.pos += 1;
        let mut entries = Vec::new();
        while self.pos < self.bytes.len() {
            self.skip_ws_and_comments();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let before = self.pos;
            if self.peek_two() == Some(b"=>") {
                self.pos += 2;
                let _ = self.read_value(depth + 1);
                continue;
            }
            let key_off = self.pos;
            let key = if self.peek() == Some(b'"') {
                self.read_quoted_string()
            } else {
                self.read_ident().map(Cow::Borrowed)
            };
            if let Some(k) = key {
                self.skip_ws_and_comments();
                if self.peek_two() == Some(b"=>") {
                    self.pos += 2;
                    let _ = self.read_value(depth + 1);
                } else if matches!(self.peek(), Some(b'=' | b':')) {
                    self.pos += 1;
                    let val = self.read_value(depth + 1);
                    if entries.len() < 128 {
                        entries.push((k, val, key_off));
                    }
                }
            }
            if self.pos == before {
                self.skip_unexpected_token();
            }
        }
        TfVal::Obj(entries)
    }

    fn read_block_body(
        &mut self,
        block_type: &'a str,
        block_off: usize,
        depth: usize,
    ) -> TfBlock<'a> {
        let mut block = TfBlock {
            block_type,
            offset: block_off,
            attrs: Vec::new(),
            children: Vec::new(),
        };
        if self.peek() != Some(b'{') {
            return block;
        }
        if depth > MAX_HCL_DEPTH {
            self.skip_balanced(b'{', b'}');
            return block;
        }
        self.pos += 1;
        while self.pos < self.bytes.len() {
            self.skip_ws_and_comments();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                break;
            }
            let before = self.pos;
            let item_off = self.pos;
            if let Some(key) = self.read_ident() {
                self.skip_ws_and_comments();
                if self.peek() == Some(b'=') {
                    self.pos += 1;
                    let val = self.read_value(depth + 1);
                    block.attrs.push((key, val, item_off));
                    continue;
                }
                while matches!(self.peek(), Some(b'"'))
                    || self
                        .peek()
                        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                {
                    let label_before = self.pos;
                    if self.peek() == Some(b'"') {
                        let _ = self.read_quoted_string();
                    } else {
                        let _ = self.read_ident();
                    }
                    self.skip_ws_and_comments();
                    if self.pos == label_before {
                        break;
                    }
                }
                if self.peek() == Some(b'{') {
                    let child = self.read_block_body(key, item_off, depth + 1);
                    block.children.push(child);
                }
            }
            if self.pos == before {
                self.skip_unexpected_token();
            }
        }
        block
    }

    fn skip_unexpected_token(&mut self) {
        match self.peek() {
            Some(b'{') => self.skip_balanced(b'{', b'}'),
            Some(b'[') => self.skip_balanced(b'[', b']'),
            Some(b'(') => self.skip_balanced(b'(', b')'),
            Some(b'"') => {
                if self.read_quoted_string().is_none() {
                    self.pos += 1;
                }
            }
            _ if self.peek_two() == Some(b"<<") => {
                if self.read_heredoc().is_none() {
                    self.pos += 2;
                }
            }
            _ => self.pos += 1,
        }
    }
}

fn unescape_hcl_str(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') | None => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[derive(Clone, Copy)]
struct TfEvalCtx<'a> {
    file: &'a ScannedFile,
    scope: &'a str,
}

struct TfFindingSpec<'a> {
    rule_id: &'a str,
    severity: Severity,
    cwe_num: u32,
    byte_offset: usize,
    fp_detail: &'a str,
    message: String,
    remediation: &'a str,
}

fn push_tf_finding(ctx: &TfEvalCtx<'_>, spec: TfFindingSpec<'_>, findings: &mut Vec<Finding>) {
    let TfFindingSpec {
        rule_id,
        severity,
        cwe_num,
        byte_offset,
        fp_detail,
        message,
        remediation,
    } = spec;
    let pos = ctx
        .file
        .line_index
        .position_at_byte(&ctx.file.content, byte_offset);
    let rel = ctx.file.rel_path_str();
    let snippet = ctx
        .file
        .line_index
        .sanitized_line(&ctx.file.content, pos.line);
    let v1_token = format!("line:{}:{fp_detail}", pos.line.get());
    let legacy_v1 = compute_fingerprint(rule_id, &rel, &v1_token);
    let fp_v2 = compute_fingerprint_v2(rule_id, &rel, ctx.scope, fp_detail, 0);
    let owasp = match cwe_num {
        732 | 269 => "A01:2021",
        311 | 319 | 295 => "A02:2021",
        _ => "A05:2021",
    };
    let mut finding = Finding::new(
        rule_id.to_string(),
        EngineKind::Iac,
        severity,
        Confidence::High,
        message,
        ctx.file.rel_path.clone(),
        pos,
        fp_v2,
    );
    finding.cwe = CweId::new(cwe_num);
    finding.owasp = Some(owasp.to_string());
    finding.remediation = Some(remediation.to_string());
    finding.end_line = Some(pos.line);
    finding.snippet = snippet;
    finding.legacy_fingerprint = Some(legacy_v1);
    let clean_scope = uirapia_core::sanitize_snippet(ctx.scope);
    finding.scope = (!clean_scope.is_empty()).then_some(clean_scope);
    findings.push(finding);
}

fn port_range_covers_sensitive(from: i64, to: i64) -> Option<(Severity, String)> {
    let (lo, hi) = if from <= to { (from, to) } else { (to, from) };
    if lo == 0 && hi == 65535 {
        return Some((Severity::Critical, "all ports (`0-65535`)".to_string()));
    }
    if (lo..=hi).contains(&22) || (lo..=hi).contains(&3389) || (lo..=hi).contains(&23) {
        let port = if (lo..=hi).contains(&22) {
            22
        } else if (lo..=hi).contains(&3389) {
            3389
        } else {
            23
        };
        return Some((Severity::Critical, format!("admin port `{port}`")));
    }
    for &p in SENSITIVE_PORTS {
        if (lo..=hi).contains(&p) {
            return Some((Severity::High, format!("sensitive port `{p}`")));
        }
    }
    None
}

fn eval_aws_ports(block: &TfBlock<'_>) -> Option<(Severity, String)> {
    let proto = block
        .attr_str("protocol")
        .or_else(|| block.attr_str("ip_protocol"))
        .map_or("", |(s, _)| s.trim());
    if proto == "-1" || proto.eq_ignore_ascii_case("all") {
        return Some((Severity::Critical, "all protocols (`-1`)".to_string()));
    }
    let from = block.attr_i64("from_port");
    let to = block.attr_i64("to_port");
    match (from, to) {
        (Some(f), Some(t)) => port_range_covers_sensitive(f, t),
        (Some(f), None) => port_range_covers_sensitive(f, f),
        (None, Some(t)) => port_range_covers_sensitive(t, t),
        (None, None) => None,
    }
}

fn parse_port_token_range(tok: &str) -> Option<(i64, i64)> {
    let t = tok.trim();
    if t == "*" || t.eq_ignore_ascii_case("all") {
        return Some((0, 65535));
    }
    if let Some((a, b)) = t.split_once('-') {
        let lo = a.trim().parse::<i64>().ok()?;
        let hi = b.trim().parse::<i64>().ok()?;
        return Some((lo, hi));
    }
    let single = t.parse::<i64>().ok()?;
    Some((single, single))
}

fn check_aws_sg(
    ctx: &TfEvalCtx<'_>,
    res_type: &str,
    res_name: &str,
    block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    if res_type == "aws_security_group" {
        for ingress in block.children_named("ingress") {
            let cidr_off = ingress
                .attr_has_any_cidr("cidr_blocks")
                .or_else(|| ingress.attr_has_any_cidr("ipv6_cidr_blocks"));
            if let Some(off) = cidr_off
                && let Some((sev, port_desc)) = eval_aws_ports(ingress)
            {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_OPEN_INGRESS,
                        severity: sev,
                        cwe_num: 284,
                        byte_offset: off,
                        fp_detail: "aws-sg-ingress",
                        message: format!(
                            "Security group `{res_name}` exposes {port_desc} to `0.0.0.0/0` or `::/0`."
                        ),
                        remediation: "Restrict `cidr_blocks` / `ipv6_cidr_blocks` to trusted private CIDRs or bastion ranges.",
                    },
                    findings,
                );
            }
        }
    } else if res_type == "aws_security_group_rule" {
        let is_ingress = block
            .attr_str("type")
            .is_some_and(|(t, _)| t.eq_ignore_ascii_case("ingress"));
        if !is_ingress {
            return;
        }
        let cidr_off = block
            .attr_has_any_cidr("cidr_blocks")
            .or_else(|| block.attr_has_any_cidr("ipv6_cidr_blocks"));
        if let Some(off) = cidr_off
            && let Some((sev, port_desc)) = eval_aws_ports(block)
        {
            push_tf_finding(
                ctx,
                TfFindingSpec {
                    rule_id: RULE_TF_OPEN_INGRESS,
                    severity: sev,
                    cwe_num: 284,
                    byte_offset: off,
                    fp_detail: "aws-sg-rule",
                    message: format!(
                        "Security group rule `{res_name}` exposes {port_desc} to the public Internet."
                    ),
                    remediation: "Limit ingress `cidr_blocks` to specific internal prefixes.",
                },
                findings,
            );
        }
    } else if res_type == "aws_vpc_security_group_ingress_rule" {
        let cidr_off = block
            .attr_str("cidr_ipv4")
            .and_then(|(s, off)| (s.trim() == "0.0.0.0/0").then_some(off))
            .or_else(|| {
                block
                    .attr_str("cidr_ipv6")
                    .and_then(|(s, off)| (s.trim() == "::/0").then_some(off))
            });
        if let Some(off) = cidr_off
            && let Some((sev, port_desc)) = eval_aws_ports(block)
        {
            push_tf_finding(
                ctx,
                TfFindingSpec {
                    rule_id: RULE_TF_OPEN_INGRESS,
                    severity: sev,
                    cwe_num: 284,
                    byte_offset: off,
                    fp_detail: "aws-vpc-sg-ingress",
                    message: format!(
                        "VPC ingress rule `{res_name}` exposes {port_desc} to `0.0.0.0/0` or `::/0`."
                    ),
                    remediation: "Restrict `cidr_ipv4` / `cidr_ipv6` to trusted address blocks.",
                },
                findings,
            );
        }
    }
}

fn check_gcp_firewall(
    ctx: &TfEvalCtx<'_>,
    res_name: &str,
    block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    if let Some((dir, _)) = block.attr_str("direction")
        && !dir.eq_ignore_ascii_case("INGRESS")
    {
        return;
    }
    let Some(cidr_off) = block.attr_has_any_cidr("source_ranges") else {
        return;
    };
    for allow in block.children_named("allow") {
        let is_all_proto = allow
            .attr_str("protocol")
            .is_some_and(|(p, _)| p.eq_ignore_ascii_case("all"));
        let port_list = allow.attr_entry("ports").map(|(v, _)| v.iter_strings());
        let exposed = match port_list {
            None => Some((Severity::Critical, "all ports".to_string())),
            Some(ports) if ports.is_empty() && is_all_proto => {
                Some((Severity::Critical, "all protocols/ports".to_string()))
            }
            Some(ports) => ports
                .into_iter()
                .filter_map(parse_port_token_range)
                .find_map(|(lo, hi)| port_range_covers_sensitive(lo, hi)),
        };
        if let Some((sev, desc)) = exposed {
            push_tf_finding(
                ctx,
                TfFindingSpec {
                    rule_id: RULE_TF_OPEN_INGRESS,
                    severity: sev,
                    cwe_num: 284,
                    byte_offset: cidr_off,
                    fp_detail: "gcp-fw",
                    message: format!(
                        "GCP firewall `{res_name}` allows public `0.0.0.0/0` ingress on {desc}."
                    ),
                    remediation: "Restrict `source_ranges` away from `0.0.0.0/0` or `::/0` on management and database ports.",
                },
                findings,
            );
            break;
        }
    }
}

fn check_azure_nsr(
    ctx: &TfEvalCtx<'_>,
    res_name: &str,
    rule_block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    let inbound = rule_block
        .attr_str("direction")
        .is_some_and(|(d, _)| d.eq_ignore_ascii_case("Inbound"));
    let allow = rule_block
        .attr_str("access")
        .is_some_and(|(a, _)| a.eq_ignore_ascii_case("Allow"));
    if !inbound || !allow {
        return;
    }
    let open_src_off = ["source_address_prefix", "source_address_prefixes"]
        .into_iter()
        .find_map(|key| {
            let (val, off) = rule_block.attr_entry(key)?;
            val.iter_strings()
                .into_iter()
                .any(|s| matches!(s.trim(), "*" | "0.0.0.0/0" | "Internet" | "::/0"))
                .then_some(off)
        });
    let Some(off) = open_src_off else {
        return;
    };
    let port_hit = ["destination_port_range", "destination_port_ranges"]
        .into_iter()
        .find_map(|key| {
            let (val, _) = rule_block.attr_entry(key)?;
            val.iter_strings()
                .into_iter()
                .filter_map(parse_port_token_range)
                .find_map(|(lo, hi)| port_range_covers_sensitive(lo, hi))
        });
    if let Some((sev, desc)) = port_hit {
        push_tf_finding(
            ctx,
            TfFindingSpec {
                rule_id: RULE_TF_OPEN_INGRESS,
                severity: sev,
                cwe_num: 284,
                byte_offset: off,
                fp_detail: "azure-nsr",
                message: format!(
                    "Azure NSG rule `{res_name}` allows public inbound traffic on {desc}."
                ),
                remediation: "Restrict `source_address_prefix` to trusted corporate or VNet ranges.",
            },
            findings,
        );
    }
}

fn eval_tf_001_ingress(
    ctx: &TfEvalCtx<'_>,
    res_type: &str,
    res_name: &str,
    block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    match res_type {
        "aws_security_group"
        | "aws_security_group_rule"
        | "aws_vpc_security_group_ingress_rule" => {
            check_aws_sg(ctx, res_type, res_name, block, findings);
        }
        "google_compute_firewall" => check_gcp_firewall(ctx, res_name, block, findings),
        "azurerm_network_security_rule" => check_azure_nsr(ctx, res_name, block, findings),
        "azurerm_network_security_group" => {
            for rule in block.children_named("security_rule") {
                check_azure_nsr(ctx, res_name, rule, findings);
            }
        }
        _ => {}
    }
}

fn eval_tf_002_aws_and_gcp_public(
    ctx: &TfEvalCtx<'_>,
    res_type: &str,
    res_name: &str,
    block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    match res_type {
        "aws_s3_bucket" | "aws_s3_bucket_acl" => {
            if let Some((acl, off)) = block.attr_str("acl")
                && matches!(acl.trim(), "public-read" | "public-read-write")
            {
                let sev = if acl.trim() == "public-read-write" {
                    Severity::Critical
                } else {
                    Severity::High
                };
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_PUBLIC_STORAGE_OR_DB,
                        severity: sev,
                        cwe_num: 732,
                        byte_offset: off,
                        fp_detail: "s3-acl-public",
                        message: format!("S3 bucket `{res_name}` configures public ACL `{acl}`."),
                        remediation: "Use `acl = \"private\"` paired with `aws_s3_bucket_public_access_block`.",
                    },
                    findings,
                );
            }
        }
        "aws_s3_bucket_public_access_block" => {
            for flag in [
                "block_public_acls",
                "block_public_policy",
                "ignore_public_acls",
                "restrict_public_buckets",
            ] {
                if let Some((false, off)) = block.attr_bool(flag) {
                    push_tf_finding(
                        ctx,
                        TfFindingSpec {
                            rule_id: RULE_TF_PUBLIC_STORAGE_OR_DB,
                            severity: Severity::High,
                            cwe_num: 732,
                            byte_offset: off,
                            fp_detail: flag,
                            message: format!(
                                "S3 public access block `{res_name}` disables `{flag} = false`."
                            ),
                            remediation: "Set all four `aws_s3_bucket_public_access_block` flags to `true`.",
                        },
                        findings,
                    );
                    break;
                }
            }
        }
        "aws_db_instance" | "aws_rds_cluster" => {
            if let Some((true, off)) = block.attr_bool("publicly_accessible") {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_PUBLIC_STORAGE_OR_DB,
                        severity: Severity::High,
                        cwe_num: 732,
                        byte_offset: off,
                        fp_detail: "rds-public",
                        message: format!(
                            "RDS resource `{res_name}` sets `publicly_accessible = true`."
                        ),
                        remediation: "Set `publicly_accessible = false` and place database subnets inside private VPC tiers.",
                    },
                    findings,
                );
            }
        }
        "google_storage_bucket_iam_binding" | "google_storage_bucket_iam_member" => {
            for key in ["member", "members"] {
                if let Some((val, off)) = block.attr_entry(key)
                    && val
                        .iter_strings()
                        .into_iter()
                        .any(|m| matches!(m.trim(), "allUsers" | "allAuthenticatedUsers"))
                {
                    push_tf_finding(
                        ctx,
                        TfFindingSpec {
                            rule_id: RULE_TF_PUBLIC_STORAGE_OR_DB,
                            severity: Severity::Critical,
                            cwe_num: 732,
                            byte_offset: off,
                            fp_detail: "gcs-public-iam",
                            message: format!(
                                "GCS IAM `{res_name}` grants bucket access to `allUsers` or `allAuthenticatedUsers`."
                            ),
                            remediation: "Remove `allUsers` and `allAuthenticatedUsers` from GCS IAM bindings.",
                        },
                        findings,
                    );
                    break;
                }
            }
        }
        _ => {}
    }
}

fn eval_tf_002_public_exposure(
    ctx: &TfEvalCtx<'_>,
    res_type: &str,
    res_name: &str,
    block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    if res_type == "azurerm_storage_account" {
        for flag in [
            "allow_nested_items_to_be_public",
            "allow_blob_public_access",
        ] {
            if let Some((true, off)) = block.attr_bool(flag) {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_PUBLIC_STORAGE_OR_DB,
                        severity: Severity::High,
                        cwe_num: 732,
                        byte_offset: off,
                        fp_detail: flag,
                        message: format!(
                            "Azure Storage account `{res_name}` enables public blob access (`{flag} = true`)."
                        ),
                        remediation: "Set `allow_nested_items_to_be_public = false` on Azure Storage accounts.",
                    },
                    findings,
                );
                break;
            }
        }
    } else if res_type == "azurerm_storage_container" {
        if let Some((access_type, off)) = block.attr_str("container_access_type")
            && (access_type.eq_ignore_ascii_case("blob")
                || access_type.eq_ignore_ascii_case("container"))
        {
            push_tf_finding(
                ctx,
                TfFindingSpec {
                    rule_id: RULE_TF_PUBLIC_STORAGE_OR_DB,
                    severity: Severity::High,
                    cwe_num: 732,
                    byte_offset: off,
                    fp_detail: "azure-container-public",
                    message: format!(
                        "Azure Storage container `{res_name}` uses anonymous access `{access_type}`."
                    ),
                    remediation: "Set `container_access_type = \"private\"`.",
                },
                findings,
            );
        }
    } else {
        eval_tf_002_aws_and_gcp_public(ctx, res_type, res_name, block, findings);
    }
}

fn eval_tf_003_aws_encryption(
    ctx: &TfEvalCtx<'_>,
    res_type: &str,
    res_name: &str,
    block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    match res_type {
        "aws_db_instance" | "aws_rds_cluster" => {
            let is_replica = block.attr_entry("replicate_source_db").is_some()
                || block.attr_entry("snapshot_identifier").is_some();
            if let Some((false, off)) = block.attr_bool("storage_encrypted") {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_UNENCRYPTED_AT_REST,
                        severity: Severity::High,
                        cwe_num: 311,
                        byte_offset: off,
                        fp_detail: "rds-unencrypted",
                        message: format!(
                            "RDS resource `{res_name}` explicitly disables `storage_encrypted = false`."
                        ),
                        remediation: "Set `storage_encrypted = true` and configure a customer-managed KMS key.",
                    },
                    findings,
                );
            } else if block.attr_entry("storage_encrypted").is_none() && !is_replica {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_UNENCRYPTED_AT_REST,
                        severity: Severity::High,
                        cwe_num: 311,
                        byte_offset: block.offset,
                        fp_detail: "rds-no-storage-encrypted",
                        message: format!(
                            "RDS resource `{res_name}` omits `storage_encrypted = true`."
                        ),
                        remediation: "Explicitly enable `storage_encrypted = true` with KMS encryption.",
                    },
                    findings,
                );
            }
        }
        "aws_ebs_volume" | "aws_efs_file_system" => {
            let from_snap = block.attr_entry("snapshot_id").is_some();
            if let Some((false, off)) = block.attr_bool("encrypted") {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_UNENCRYPTED_AT_REST,
                        severity: Severity::High,
                        cwe_num: 311,
                        byte_offset: off,
                        fp_detail: "ebs-efs-unencrypted",
                        message: format!(
                            "Storage volume `{res_name}` disables encryption (`encrypted = false`)."
                        ),
                        remediation: "Set `encrypted = true` on EBS volumes and EFS file systems.",
                    },
                    findings,
                );
            } else if block.attr_entry("encrypted").is_none() && !from_snap {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_UNENCRYPTED_AT_REST,
                        severity: Severity::High,
                        cwe_num: 311,
                        byte_offset: block.offset,
                        fp_detail: "ebs-efs-missing-encrypted",
                        message: format!("Storage volume `{res_name}` omits `encrypted = true`."),
                        remediation: "Explicitly configure `encrypted = true`.",
                    },
                    findings,
                );
            }
        }
        "aws_ebs_encryption_by_default" => {
            if let Some((false, off)) = block.attr_bool("enabled") {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_UNENCRYPTED_AT_REST,
                        severity: Severity::High,
                        cwe_num: 311,
                        byte_offset: off,
                        fp_detail: "ebs-default-disabled",
                        message: format!(
                            "Account EBS default encryption `{res_name}` sets `enabled = false`."
                        ),
                        remediation: "Set `enabled = true` on `aws_ebs_encryption_by_default`.",
                    },
                    findings,
                );
            }
        }
        _ => {}
    }
}

fn eval_tf_003_encryption(
    ctx: &TfEvalCtx<'_>,
    res_type: &str,
    res_name: &str,
    block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    match res_type {
        "azurerm_managed_disk" => {
            for enc in block.children_named("encryption_settings") {
                if let Some((false, off)) = enc.attr_bool("enabled") {
                    push_tf_finding(
                        ctx,
                        TfFindingSpec {
                            rule_id: RULE_TF_UNENCRYPTED_AT_REST,
                            severity: Severity::High,
                            cwe_num: 311,
                            byte_offset: off,
                            fp_detail: "azure-disk-unencrypted",
                            message: format!(
                                "Azure managed disk `{res_name}` sets `encryption_settings.enabled = false`."
                            ),
                            remediation: "Enable encryption or host-based encryption on Azure managed disks.",
                        },
                        findings,
                    );
                }
            }
        }
        "azurerm_storage_account" => {
            if let Some((false, off)) = block.attr_bool("infrastructure_encryption_enabled") {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_UNENCRYPTED_AT_REST,
                        severity: Severity::High,
                        cwe_num: 311,
                        byte_offset: off,
                        fp_detail: "azure-infra-enc-false",
                        message: format!(
                            "Azure Storage `{res_name}` disables `infrastructure_encryption_enabled = false`."
                        ),
                        remediation: "Enable `infrastructure_encryption_enabled = true` on sensitive storage accounts.",
                    },
                    findings,
                );
            }
        }
        "google_sql_database_instance" => {
            for settings in block.children_named("settings") {
                for ip_cfg in settings.children_named("ip_configuration") {
                    if let Some((false, off)) = ip_cfg.attr_bool("require_ssl") {
                        push_tf_finding(
                            ctx,
                            TfFindingSpec {
                                rule_id: RULE_TF_INSECURE_TLS_OR_HTTP,
                                severity: Severity::High,
                                cwe_num: 319,
                                byte_offset: off,
                                fp_detail: "gcp-sql-no-ssl",
                                message: format!(
                                    "Cloud SQL `{res_name}` disables `require_ssl = false`."
                                ),
                                remediation: "Set `ip_configuration.require_ssl = true`.",
                            },
                            findings,
                        );
                    }
                }
            }
        }
        _ => eval_tf_003_aws_encryption(ctx, res_type, res_name, block, findings),
    }
}

fn is_wildcard_action_token(tok: &str) -> bool {
    let t = tok.trim();
    t == "*" || t == "*:*" || t.ends_with(":*")
}

fn val_has_wildcard_action(val: &TfVal<'_>) -> bool {
    val.iter_strings().into_iter().any(is_wildcard_action_token)
}

fn val_has_wildcard_resource(val: &TfVal<'_>) -> bool {
    val.iter_strings().into_iter().any(|s| s.trim() == "*")
}

fn json_has_wildcard(val: &Value, is_action: bool) -> bool {
    match val {
        Value::String(s) => {
            if is_action {
                is_wildcard_action_token(s)
            } else {
                s.trim() == "*"
            }
        }
        Value::Array(arr) => arr.iter().filter_map(Value::as_str).any(|s| {
            if is_action {
                is_wildcard_action_token(s)
            } else {
                s.trim() == "*"
            }
        }),
        _ => false,
    }
}

fn check_iam_json_doc(json_val: &Value) -> bool {
    let Some(stmt_val) = json_val.get("Statement") else {
        return false;
    };
    let stmts: Vec<&Value> = match stmt_val {
        Value::Array(arr) => arr.iter().collect(),
        obj @ Value::Object(_) => vec![obj],
        _ => Vec::new(),
    };
    stmts.into_iter().any(|st| {
        let effect = st.get("Effect").and_then(Value::as_str).unwrap_or("Allow");
        let is_allow = effect.eq_ignore_ascii_case("Allow");
        let wildcard_act = st.get("Action").is_some_and(|v| json_has_wildcard(v, true));
        let wildcard_res = st
            .get("Resource")
            .is_some_and(|v| json_has_wildcard(v, false));
        is_allow && wildcard_act && wildcard_res
    })
}

fn check_iam_tf_obj(entries: &[(Cow<'_, str>, TfVal<'_>, usize)]) -> bool {
    let Some((_, stmt_val, _)) = entries.iter().find(|(k, _, _)| k.as_ref() == "Statement") else {
        return false;
    };
    let stmts: Vec<&TfVal<'_>> = match stmt_val {
        TfVal::List(arr) => arr.iter().collect(),
        obj @ TfVal::Obj(_) => vec![obj],
        _ => Vec::new(),
    };
    stmts.into_iter().any(|st| {
        let TfVal::Obj(fields) = st else {
            return false;
        };
        let effect = fields
            .iter()
            .find(|(k, _, _)| k.as_ref() == "Effect")
            .and_then(|(_, v, _)| v.as_str())
            .unwrap_or("Allow");
        if !effect.eq_ignore_ascii_case("Allow") {
            return false;
        }
        let act = fields
            .iter()
            .find(|(k, _, _)| k.as_ref() == "Action")
            .is_some_and(|(_, v, _)| val_has_wildcard_action(v));
        let res = fields
            .iter()
            .find(|(k, _, _)| k.as_ref() == "Resource")
            .is_some_and(|(_, v, _)| val_has_wildcard_resource(v));
        act && res
    })
}

fn eval_tf_004_iam(
    ctx: &TfEvalCtx<'_>,
    is_data: bool,
    res_type: &str,
    res_name: &str,
    block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    if is_data && res_type == "aws_iam_policy_document" {
        for stmt in block.children_named("statement") {
            let effect = stmt.attr_str("effect").map_or("Allow", |(s, _)| s);
            if !effect.eq_ignore_ascii_case("Allow") {
                continue;
            }
            let act_hit = stmt
                .attr_entry("actions")
                .is_some_and(|(v, _)| val_has_wildcard_action(v));
            let res_hit = stmt
                .attr_entry("resources")
                .is_some_and(|(v, _)| val_has_wildcard_resource(v));
            if act_hit && res_hit {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_IAM_WILDCARD,
                        severity: Severity::High,
                        cwe_num: 269,
                        byte_offset: stmt.offset,
                        fp_detail: "iam-doc-wildcard",
                        message: format!(
                            "IAM policy document `{res_name}` grants `Allow` on wildcard actions and resources (`*`)."
                        ),
                        remediation: "Scope `actions` and `resources` in `aws_iam_policy_document` to least-privilege ARNs.",
                    },
                    findings,
                );
            }
        }
        return;
    }

    if matches!(
        res_type,
        "aws_iam_policy" | "aws_iam_role_policy" | "aws_iam_user_policy" | "aws_iam_group_policy"
    ) && let Some((pol_val, off)) = block.attr_entry("policy")
    {
        let hit = match pol_val {
            TfVal::Str(json_str) => {
                serde_json::from_str::<Value>(json_str).is_ok_and(|v| check_iam_json_doc(&v))
            }
            TfVal::Obj(entries) => check_iam_tf_obj(entries),
            _ => false,
        };
        if hit {
            push_tf_finding(
                ctx,
                TfFindingSpec {
                    rule_id: RULE_TF_IAM_WILDCARD,
                    severity: Severity::High,
                    cwe_num: 269,
                    byte_offset: off,
                    fp_detail: "iam-inline-wildcard",
                    message: format!(
                        "IAM policy `{res_name}` permits `Action: \"*\"` on `Resource: \"*\"`."
                    ),
                    remediation: "Replace `*` IAM wildcards with explicit service actions and resource ARNs.",
                },
                findings,
            );
        }
        return;
    }

    if matches!(
        res_type,
        "google_project_iam_binding"
            | "google_project_iam_member"
            | "google_organization_iam_binding"
            | "google_organization_iam_member"
    ) && let Some((role, off)) = block.attr_str("role")
    {
        let public_member = ["member", "members"].into_iter().any(|k| {
            block.attr_entry(k).is_some_and(|(v, _)| {
                v.iter_strings()
                    .into_iter()
                    .any(|m| matches!(m.trim(), "allUsers" | "allAuthenticatedUsers"))
            })
        });
        if role.trim() == "roles/owner" || (role.trim() == "roles/editor" && public_member) {
            push_tf_finding(
                ctx,
                TfFindingSpec {
                    rule_id: RULE_TF_IAM_WILDCARD,
                    severity: Severity::High,
                    cwe_num: 269,
                    byte_offset: off,
                    fp_detail: "gcp-iam-owner",
                    message: format!(
                        "GCP IAM binding `{res_name}` assigns overly broad primitive role `{role}`."
                    ),
                    remediation: "Use granular predefined or custom GCP IAM roles instead of `roles/owner`.",
                },
                findings,
            );
        }
    }
}

fn lb_listener_redirects_to_https(block: &TfBlock<'_>) -> bool {
    block.children_named("default_action").any(|action| {
        let is_redirect = action
            .attr_str("type")
            .is_some_and(|(t, _)| t.eq_ignore_ascii_case("redirect"));
        let to_https = action.children_named("redirect").any(|redir| {
            redir
                .attr_str("protocol")
                .is_some_and(|(p, _)| p.eq_ignore_ascii_case("HTTPS"))
        });
        is_redirect && to_https
    })
}

fn is_legacy_aws_ssl_policy(policy: &str) -> bool {
    let upper = policy.to_ascii_uppercase();
    if upper.contains("TLS13-1-0")
        || upper.contains("TLS13-1-1")
        || upper.contains("FS-1-1-")
        || upper.contains("FS-2018-06")
    {
        return true;
    }
    (upper.contains("TLS-1-0")
        || upper.contains("TLS-1-1")
        || upper.contains("2015-05")
        || upper.contains("2016-08"))
        && !upper.contains("TLS-1-2")
        && !upper.contains("TLS-1-3")
        && !upper.contains("TLS13")
}

fn eval_tf_005_aws_cloudfront(
    ctx: &TfEvalCtx<'_>,
    res_name: &str,
    block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    for cert in block.children_named("viewer_certificate") {
        if let Some((ver, off)) = cert.attr_str("minimum_protocol_version")
            && matches!(
                ver.trim(),
                "SSLv3" | "TLSv1" | "TLSv1_2016" | "TLSv1.1_2016"
            )
        {
            push_tf_finding(
                ctx,
                TfFindingSpec {
                    rule_id: RULE_TF_INSECURE_TLS_OR_HTTP,
                    severity: Severity::Medium,
                    cwe_num: 319,
                    byte_offset: off,
                    fp_detail: "cloudfront-legacy-tls",
                    message: format!(
                        "CloudFront distribution `{res_name}` allows legacy `minimum_protocol_version = \"{ver}\"`."
                    ),
                    remediation: "Set `minimum_protocol_version = \"TLSv1.2_2021\"`.",
                },
                findings,
            );
        }
    }
}

fn eval_tf_005_aws_tls(
    ctx: &TfEvalCtx<'_>,
    res_type: &str,
    res_name: &str,
    block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    match res_type {
        "aws_lb_listener" | "aws_alb_listener" => {
            if let Some((proto, off)) = block.attr_str("protocol")
                && proto.eq_ignore_ascii_case("HTTP")
                && !lb_listener_redirects_to_https(block)
            {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_INSECURE_TLS_OR_HTTP,
                        severity: Severity::Medium,
                        cwe_num: 319,
                        byte_offset: off,
                        fp_detail: "lb-plaintext-http",
                        message: format!(
                            "Load balancer listener `{res_name}` serves unencrypted `HTTP` without redirecting to `HTTPS`."
                        ),
                        remediation: "Switch listener `protocol = \"HTTPS\"` or redirect `HTTP` traffic to `HTTPS`.",
                    },
                    findings,
                );
            }
            if let Some((policy, off)) = block.attr_str("ssl_policy")
                && is_legacy_aws_ssl_policy(policy)
            {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_INSECURE_TLS_OR_HTTP,
                        severity: Severity::Medium,
                        cwe_num: 319,
                        byte_offset: off,
                        fp_detail: "lb-legacy-tls",
                        message: format!(
                            "Load balancer listener `{res_name}` configures legacy `ssl_policy = \"{policy}\"`."
                        ),
                        remediation: "Use a modern TLS 1.2+ or TLS 1.3 security policy (`ELBSecurityPolicy-TLS13-1-2-2021-06`).",
                    },
                    findings,
                );
            }
        }
        "aws_elb" => {
            for listener in block.children_named("listener") {
                if let Some((proto, off)) = listener.attr_str("lb_protocol")
                    && proto.eq_ignore_ascii_case("http")
                {
                    push_tf_finding(
                        ctx,
                        TfFindingSpec {
                            rule_id: RULE_TF_INSECURE_TLS_OR_HTTP,
                            severity: Severity::Medium,
                            cwe_num: 319,
                            byte_offset: off,
                            fp_detail: "elb-plaintext-http",
                            message: format!(
                                "Classic ELB `{res_name}` exposes plaintext `HTTP` listener (`lb_protocol = \"{proto}\"`)."
                            ),
                            remediation: "Terminate TLS on the ELB listener (`lb_protocol = \"https\"`) or migrate to ALB with HTTPS redirection.",
                        },
                        findings,
                    );
                }
            }
        }
        "aws_api_gateway_domain_name" => {
            if let Some((sec_pol, off)) = block.attr_str("security_policy")
                && sec_pol.eq_ignore_ascii_case("TLS_1_0")
            {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_INSECURE_TLS_OR_HTTP,
                        severity: Severity::Medium,
                        cwe_num: 319,
                        byte_offset: off,
                        fp_detail: "apigw-tls10",
                        message: format!(
                            "API Gateway domain `{res_name}` permits deprecated `TLS_1_0`."
                        ),
                        remediation: "Upgrade `security_policy` to `TLS_1_2`.",
                    },
                    findings,
                );
            }
        }
        "aws_cloudfront_distribution" => {
            eval_tf_005_aws_cloudfront(ctx, res_name, block, findings);
        }
        _ => {}
    }
}

fn eval_tf_005_tls(
    ctx: &TfEvalCtx<'_>,
    res_type: &str,
    res_name: &str,
    block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    match res_type {
        "azurerm_storage_account" => {
            for flag in ["https_traffic_only_enabled", "enable_https_traffic_only"] {
                if let Some((false, off)) = block.attr_bool(flag) {
                    push_tf_finding(
                        ctx,
                        TfFindingSpec {
                            rule_id: RULE_TF_INSECURE_TLS_OR_HTTP,
                            severity: Severity::Medium,
                            cwe_num: 319,
                            byte_offset: off,
                            fp_detail: flag,
                            message: format!(
                                "Azure Storage `{res_name}` allows plaintext HTTP (`{flag} = false`)."
                            ),
                            remediation: "Set `https_traffic_only_enabled = true`.",
                        },
                        findings,
                    );
                    break;
                }
            }
            if let Some((tls, off)) = block.attr_str("min_tls_version")
                && (tls.eq_ignore_ascii_case("TLS1_0") || tls.eq_ignore_ascii_case("TLS1_1"))
            {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_INSECURE_TLS_OR_HTTP,
                        severity: Severity::Medium,
                        cwe_num: 319,
                        byte_offset: off,
                        fp_detail: "azure-legacy-tls",
                        message: format!(
                            "Azure Storage `{res_name}` allows deprecated `min_tls_version = \"{tls}\"`."
                        ),
                        remediation: "Set `min_tls_version = \"TLS1_2\"`.",
                    },
                    findings,
                );
            }
        }
        "google_compute_ssl_policy" => {
            if let Some((tls, off)) = block.attr_str("min_tls_version")
                && (tls.eq_ignore_ascii_case("TLS_1_0") || tls.eq_ignore_ascii_case("TLS_1_1"))
            {
                push_tf_finding(
                    ctx,
                    TfFindingSpec {
                        rule_id: RULE_TF_INSECURE_TLS_OR_HTTP,
                        severity: Severity::Medium,
                        cwe_num: 319,
                        byte_offset: off,
                        fp_detail: "gcp-ssl-legacy-tls",
                        message: format!(
                            "GCP SSL policy `{res_name}` permits deprecated `min_tls_version = \"{tls}\"`."
                        ),
                        remediation: "Upgrade `min_tls_version` to `TLS_1_2`.",
                    },
                    findings,
                );
            }
        }
        _ => eval_tf_005_aws_tls(ctx, res_type, res_name, block, findings),
    }
}

fn evaluate_tf_resource(
    file: &ScannedFile,
    is_data: bool,
    res_type: &str,
    res_name: &str,
    block: &TfBlock<'_>,
    findings: &mut Vec<Finding>,
) {
    let scope = format!(
        "{}.{res_type}.{res_name}",
        if is_data { "data" } else { "resource" }
    );
    let ctx = TfEvalCtx {
        file,
        scope: &scope,
    };
    if is_data {
        eval_tf_004_iam(&ctx, true, res_type, res_name, block, findings);
        return;
    }
    eval_tf_001_ingress(&ctx, res_type, res_name, block, findings);
    eval_tf_002_public_exposure(&ctx, res_type, res_name, block, findings);
    eval_tf_003_encryption(&ctx, res_type, res_name, block, findings);
    eval_tf_004_iam(&ctx, false, res_type, res_name, block, findings);
    eval_tf_005_tls(&ctx, res_type, res_name, block, findings);
}

fn json_to_tf_val(val: &Value, off: usize, depth: usize) -> TfVal<'_> {
    if depth > MAX_HCL_DEPTH {
        return TfVal::Other;
    }
    match val {
        Value::Bool(b) => TfVal::Bool(*b),
        Value::Number(n) => n.as_i64().map_or(TfVal::Other, TfVal::Int),
        Value::String(s) => TfVal::Str(Cow::Borrowed(s.as_str())),
        Value::Array(arr) => TfVal::List(
            arr.iter()
                .map(|v| json_to_tf_val(v, off, depth + 1))
                .collect(),
        ),
        Value::Object(map) => TfVal::Obj(
            map.iter()
                .map(|(k, v)| {
                    (
                        Cow::Borrowed(k.as_str()),
                        json_to_tf_val(v, off, depth + 1),
                        off,
                    )
                })
                .collect(),
        ),
        Value::Null => TfVal::Other,
    }
}

fn skip_json_ws(bytes: &[u8], mut idx: usize, limit: usize) -> usize {
    while idx < limit && bytes.get(idx).is_some_and(u8::is_ascii_whitespace) {
        idx += 1;
    }
    idx
}

fn skip_json_string(bytes: &[u8], start: usize, limit: usize) -> usize {
    let mut i = start + 1;
    while i < limit {
        match bytes.get(i) {
            Some(b'\\') => i += 2,
            Some(b'"') => return i + 1,
            Some(_) => i += 1,
            None => return limit,
        }
    }
    limit
}

fn skip_json_value(bytes: &[u8], start: usize, limit: usize) -> usize {
    let i = skip_json_ws(bytes, start, limit);
    match bytes.get(i) {
        Some(b'"') => skip_json_string(bytes, i, limit),
        Some(b'{') => find_json_container_end(bytes, i, limit, b'{', b'}'),
        Some(b'[') => find_json_container_end(bytes, i, limit, b'[', b']'),
        _ => {
            let mut j = i;
            while j < limit
                && !bytes
                    .get(j)
                    .is_some_and(|b| matches!(b, b',' | b'}' | b']') || b.is_ascii_whitespace())
            {
                j += 1;
            }
            j
        }
    }
}

fn find_json_container_end(bytes: &[u8], start: usize, limit: usize, open: u8, close: u8) -> usize {
    let mut i = start + 1;
    let mut depth = 1usize;
    while i < limit && depth > 0 {
        match bytes.get(i) {
            Some(b'"') => i = skip_json_string(bytes, i, limit),
            Some(&b) if b == open => {
                depth += 1;
                i += 1;
            }
            Some(&b) if b == close => {
                depth -= 1;
                i += 1;
            }
            Some(_) => i += 1,
            None => break,
        }
    }
    i
}

fn find_json_object_entries(
    content: &str,
    obj_start: usize,
    obj_end: usize,
) -> Vec<(String, usize, usize, usize)> {
    let bytes = content.as_bytes();
    let mut i = skip_json_ws(bytes, obj_start, obj_end);
    if bytes.get(i) != Some(&b'{') {
        return Vec::new();
    }
    i += 1;
    let mut entries = Vec::new();
    while i < obj_end {
        i = skip_json_ws(bytes, i, obj_end);
        if bytes.get(i) == Some(&b'}') {
            break;
        }
        if bytes.get(i) == Some(&b',') {
            i += 1;
            continue;
        }
        if bytes.get(i) != Some(&b'"') {
            break;
        }
        let key_off = i;
        let key_end = skip_json_string(bytes, i, obj_end);
        let raw_key = content.get(key_off..key_end).unwrap_or("");
        let decoded_key = serde_json::from_str::<String>(raw_key)
            .unwrap_or_else(|_| raw_key.trim_matches('"').to_string());
        i = skip_json_ws(bytes, key_end, obj_end);
        if bytes.get(i) != Some(&b':') {
            break;
        }
        let val_start = skip_json_ws(bytes, i + 1, obj_end);
        let val_end = skip_json_value(bytes, val_start, obj_end);
        entries.push((decoded_key, key_off, val_start, val_end));
        i = val_end;
    }
    entries
}

fn collect_json_array_item_spans(
    content: &str,
    arr_start: usize,
    arr_end: usize,
) -> Vec<(usize, usize)> {
    let bytes = content.as_bytes();
    let mut i = skip_json_ws(bytes, arr_start, arr_end);
    if bytes.get(i) != Some(&b'[') {
        return Vec::new();
    }
    i += 1;
    let mut items = Vec::new();
    while i < arr_end {
        i = skip_json_ws(bytes, i, arr_end);
        if bytes.get(i) == Some(&b']') {
            break;
        }
        if bytes.get(i) == Some(&b',') {
            i += 1;
            continue;
        }
        let item_start = i;
        let item_end = skip_json_value(bytes, item_start, arr_end);
        items.push((item_start, item_end));
        if item_end == item_start {
            break;
        }
        i = item_end;
    }
    items
}

fn json_obj_to_tf_block<'a>(
    file: &'a ScannedFile,
    block_type: &'a str,
    span_start: usize,
    span_end: usize,
    map: &'a serde_json::Map<String, Value>,
    depth: usize,
) -> TfBlock<'a> {
    let mut block = TfBlock {
        block_type,
        offset: span_start,
        attrs: Vec::new(),
        children: Vec::new(),
    };
    if depth > MAX_HCL_DEPTH {
        return block;
    }
    let raw_entries = find_json_object_entries(&file.content, span_start, span_end);
    for (k, v) in map {
        let (off, val_start, val_end) = raw_entries
            .iter()
            .find(|(rk, _, _, _)| rk == k)
            .map_or((span_start, span_start, span_end), |(_, ko, vs, ve)| {
                (*ko, *vs, *ve)
            });
        match v {
            Value::Object(child_map) => {
                if k == "policy" {
                    block
                        .attrs
                        .push((k.as_str(), json_to_tf_val(v, off, depth + 1), off));
                } else {
                    block.children.push(json_obj_to_tf_block(
                        file,
                        k.as_str(),
                        val_start,
                        val_end,
                        child_map,
                        depth + 1,
                    ));
                }
            }
            Value::Array(arr) if arr.iter().any(Value::is_object) => {
                let item_spans = collect_json_array_item_spans(&file.content, val_start, val_end);
                for (idx, item) in arr.iter().enumerate() {
                    if let Some(child_map) = item.as_object() {
                        let (is, ie) = item_spans.get(idx).copied().unwrap_or((val_start, val_end));
                        block.children.push(json_obj_to_tf_block(
                            file,
                            k.as_str(),
                            is,
                            ie,
                            child_map,
                            depth + 1,
                        ));
                    }
                }
            }
            _ => {
                block
                    .attrs
                    .push((k.as_str(), json_to_tf_val(v, off, depth + 1), off));
            }
        }
    }
    block
}

fn scan_tf_json(file: &ScannedFile, findings: &mut Vec<Finding>) {
    let Ok(root) = serde_json::from_str::<Value>(&file.content) else {
        return;
    };
    let root_entries = find_json_object_entries(&file.content, 0, file.content.len());
    for (section, is_data) in [("resource", false), ("data", true)] {
        let Some(types_map) = root.get(section).and_then(Value::as_object) else {
            continue;
        };
        let Some((_, _, sec_start, sec_end)) =
            root_entries.iter().find(|(k, _, _, _)| k == section)
        else {
            continue;
        };
        let type_entries = find_json_object_entries(&file.content, *sec_start, *sec_end);
        for (res_type, instances_val) in types_map {
            if !is_audited_tf_resource_type(is_data, res_type) {
                continue;
            }
            let Some(instances) = instances_val.as_object() else {
                continue;
            };
            let Some((_, _, type_start, type_end)) =
                type_entries.iter().find(|(k, _, _, _)| k == res_type)
            else {
                continue;
            };
            let inst_entries = find_json_object_entries(&file.content, *type_start, *type_end);
            for (res_name, body_val) in instances {
                let (res_start, res_end) = inst_entries
                    .iter()
                    .find(|(k, _, _, _)| k == res_name)
                    .map_or((*type_start, *type_end), |(_, _, vs, ve)| (*vs, *ve));
                match body_val {
                    Value::Object(m) => {
                        let block =
                            json_obj_to_tf_block(file, res_type.as_str(), res_start, res_end, m, 0);
                        evaluate_tf_resource(file, is_data, res_type, res_name, &block, findings);
                    }
                    Value::Array(arr) => {
                        let item_spans =
                            collect_json_array_item_spans(&file.content, res_start, res_end);
                        for (idx, item) in arr.iter().enumerate() {
                            if let Some(m) = item.as_object() {
                                let (is, ie) =
                                    item_spans.get(idx).copied().unwrap_or((res_start, res_end));
                                let block =
                                    json_obj_to_tf_block(file, res_type.as_str(), is, ie, m, 0);
                                evaluate_tf_resource(
                                    file, is_data, res_type, res_name, &block, findings,
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

fn read_hcl_label<'a>(cursor: &mut HclCursor<'a>) -> Option<Cow<'a, str>> {
    cursor.skip_ws_and_comments();
    if cursor.peek() == Some(b'"') {
        cursor.read_quoted_string()
    } else {
        cursor.read_ident().map(Cow::Borrowed)
    }
}

fn scan_tf_hcl(file: &ScannedFile, findings: &mut Vec<Finding>) {
    let mut cursor = HclCursor::new(&file.content);
    while cursor.pos < cursor.bytes.len() {
        cursor.skip_ws_and_comments();
        let top_off = cursor.pos;
        let Some(top_kw) = cursor.read_ident() else {
            if cursor.peek() == Some(b'{') {
                cursor.skip_balanced(b'{', b'}');
            } else if cursor.pos < cursor.bytes.len() {
                cursor.pos += 1;
            }
            continue;
        };
        if top_kw == "resource" || top_kw == "data" {
            let is_data = top_kw == "data";
            let Some(res_type) = read_hcl_label(&mut cursor) else {
                if cursor.pos == top_off {
                    cursor.pos += 1;
                }
                continue;
            };
            let Some(res_name) = read_hcl_label(&mut cursor) else {
                if cursor.pos == top_off {
                    cursor.pos += 1;
                }
                continue;
            };
            cursor.skip_ws_and_comments();
            if cursor.peek() == Some(b'{') {
                if is_audited_tf_resource_type(is_data, res_type.as_ref()) {
                    let block = cursor.read_block_body("resource_root", top_off, 1);
                    evaluate_tf_resource(
                        file,
                        is_data,
                        res_type.as_ref(),
                        res_name.as_ref(),
                        &block,
                        findings,
                    );
                } else {
                    cursor.skip_balanced(b'{', b'}');
                }
            }
            continue;
        }
        while cursor.pos < cursor.bytes.len() {
            cursor.skip_ws_and_comments();
            let before = cursor.pos;
            if cursor.peek() == Some(b'{') {
                cursor.skip_balanced(b'{', b'}');
                break;
            }
            if cursor.peek() == Some(b'=') {
                cursor.pos += 1;
                let _ = cursor.read_value(1);
                break;
            }
            if cursor.peek() == Some(b'"') {
                if cursor.read_quoted_string().is_none() {
                    cursor.pos += 1;
                    break;
                }
            } else if cursor.read_ident().is_none() {
                break;
            }
            if cursor.pos == before {
                cursor.pos += 1;
                break;
            }
        }
    }
}

pub(crate) fn scan_terraform(file: &ScannedFile) -> Vec<Finding> {
    if let Some(ac) = TF_PREFILTER.as_ref()
        && !ac.is_match(&file.content)
    {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let is_json = file.file_name_str().is_some_and(is_terraform_json_name);
    if is_json {
        scan_tf_json(file, &mut findings);
    } else {
        scan_tf_hcl(file, &mut findings);
    }
    findings.sort_by(|a, b| {
        (a.start.line, a.start.column, &a.rule_id).cmp(&(b.start.line, b.start.column, &b.rule_id))
    });
    disambiguate_v2_fingerprints(&mut findings);
    findings
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use uirapia_core::LineIndex;

    use super::*;

    fn scan_tf(name: &str, src: &str) -> Vec<Finding> {
        let file = ScannedFile {
            abs_path: PathBuf::from(name),
            rel_path: PathBuf::from(name),
            content: src.to_string(),
            line_index: LineIndex::new(src),
        };
        scan_terraform(&file)
    }

    #[test]
    fn ebs_efs_omitted_encrypted_and_hcl_ternary_blocks_are_detected() {
        let ebs_only = r#"
resource "aws_ebs_volume" "data" {
  availability_zone = "us-east-1a"
  size              = 40
}
"#;
        assert_eq!(
            scan_tf("ebs_data.tf", ebs_only)
                .iter()
                .filter(|f| f.rule_id == RULE_TF_UNENCRYPTED_AT_REST)
                .count(),
            1
        );

        let shared_efs_hcl = r#"
resource "aws_efs_file_system" "shared" {
  creation_token = "shared"
}
"#;
        assert_eq!(
            scan_tf("efs.tf", shared_efs_hcl)
                .iter()
                .filter(|f| f.rule_id == RULE_TF_UNENCRYPTED_AT_REST)
                .count(),
            1
        );

        let ebs_safe = r#"
resource "aws_ebs_volume" "enc" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = true
}
resource "aws_ebs_volume" "snap" {
  availability_zone = "us-east-1a"
  snapshot_id       = "snap-1"
}
"#;
        assert_eq!(scan_tf("ebs_safe.tf", ebs_safe).len(), 0);

        let ternary = r#"
resource "aws_security_group" "web" {
  tags = var.prod ? { Name = "web" } : {}
  env_tags = var.env == "prod" ? { Name = "web" } : { Name = "dev" }
  mapped = { for k, v in var.m : k => { x = v } }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"#;
        assert_eq!(
            scan_tf("ternary.tf", ternary)
                .iter()
                .filter(|f| f.rule_id == RULE_TF_OPEN_INGRESS)
                .count(),
            1
        );
    }

    #[test]
    fn tls13_legacy_policies_and_colliding_tf_json_offsets() {
        let tls13 = r#"
resource "aws_lb_listener" "p10" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-0-2021-06"
}
resource "aws_lb_listener" "p11" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-1-2021-06"
}
resource "aws_lb_listener" "p12" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
resource "aws_lb_listener" "p13" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-2021-06"
}
"#;
        let tls_hits = scan_tf("tls13.tf", tls13);
        assert_eq!(
            tls_hits
                .iter()
                .filter(|f| f.rule_id == RULE_TF_INSECURE_TLS_OR_HTTP)
                .count(),
            2,
            "expected TLS13-1-0 and TLS13-1-1 findings only: {tls_hits:?}"
        );

        let colliding_json = r#"{
  "variable": { "web": { "default": "ok" } },
  "resource": {
    "aws_s3_bucket": {
      "web": { "acl": "private" }
    },
    "aws_security_group": {
      "web": {
        "ingress": [
          { "from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"] },
          { "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"] }
        ]
      }
    }
  }
}"#;
        let json_hits = scan_tf("collide.tf.json", colliding_json);
        assert_eq!(json_hits.len(), 1, "got: {json_hits:?}");
        assert_eq!(
            json_hits.first().map(|f| f.start.line.get()),
            Some(11),
            "must anchor on line 11 (second ingress cidr_blocks), got: {json_hits:?}"
        );
    }

    #[test]
    fn multi_cloud_tf_rules_ingress_storage_and_encryption() {
        let hcl = r#"
resource "aws_vpc_security_group_ingress_rule" "v6_all" {
  ip_protocol = "-1"
  cidr_ipv6   = "::/0"
}
resource "aws_vpc_security_group_ingress_rule" "pg" {
  from_port   = 5432
  to_port     = 5432
  ip_protocol = "tcp"
  cidr_ipv4   = "0.0.0.0/0"
}
resource "azurerm_network_security_group" "nsg" {
  security_rule {
    direction                  = "Inbound"
    access                     = "Allow"
    source_address_prefix      = "Internet"
    destination_port_range     = "0-65535"
  }
}
resource "azurerm_network_security_rule" "nsr" {
  direction                = "Inbound"
  access                   = "Allow"
  source_address_prefixes  = ["*"]
  destination_port_ranges  = ["22"]
}
resource "aws_s3_bucket_acl" "rw" { acl = "public-read-write" }
resource "aws_s3_bucket_public_access_block" "off" { block_public_acls = false }
resource "aws_ebs_encryption_by_default" "off" { enabled = false }
resource "azurerm_managed_disk" "d" { encryption_settings { enabled = false } }
resource "azurerm_storage_account" "sa" {
  infrastructure_encryption_enabled = false
  min_tls_version                   = "TLS1_0"
}
resource "azurerm_storage_container" "c" { container_access_type = "blob" }
resource "google_sql_database_instance" "sql" {
  settings { ip_configuration { require_ssl = false } }
}
"#;
        let hits = scan_tf("multicloud_a.tf", hcl);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == RULE_TF_OPEN_INGRESS)
                .count(),
            4
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == RULE_TF_PUBLIC_STORAGE_OR_DB)
                .count(),
            3
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == RULE_TF_UNENCRYPTED_AT_REST)
                .count(),
            3
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == RULE_TF_INSECURE_TLS_OR_HTTP)
                .count(),
            2
        );
    }

    #[test]
    fn multi_cloud_tf_rules_iam_and_tls() {
        let hcl = r#"
data "aws_iam_policy_document" "doc" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}
resource "google_project_iam_binding" "owner" {
  role    = "roles/owner"
  members = ["user:a@example.com"]
}
resource "google_project_iam_binding" "pub_editor" {
  role    = "roles/editor"
  members = ["allUsers"]
}
resource "aws_api_gateway_domain_name" "api" { security_policy = "TLS_1_0" }
resource "aws_cloudfront_distribution" "cf" {
  viewer_certificate { minimum_protocol_version = "TLSv1.1_2016" }
}
resource "google_compute_ssl_policy" "gcp_tls" { min_tls_version = "TLS_1_1" }
"#;
        let hits = scan_tf("multicloud_b.tf", hcl);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == RULE_TF_IAM_WILDCARD)
                .count(),
            3
        );
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == RULE_TF_INSECURE_TLS_OR_HTTP)
                .count(),
            3
        );
    }

    #[test]
    fn aws_rds_publicly_accessible_flag_emits_public_exposure_finding() {
        let hcl = r#"
resource "aws_db_instance" "pub_db" {
  publicly_accessible = true
  storage_encrypted   = true
}
resource "aws_db_instance" "priv_db" {
  publicly_accessible = false
  storage_encrypted   = true
}
"#;
        let hits = scan_tf("rds_public.tf", hcl);
        assert_eq!(
            hits.iter()
                .filter(|f| f.rule_id == RULE_TF_PUBLIC_STORAGE_OR_DB)
                .count(),
            1,
            "got: {hits:?}"
        );
    }
}
