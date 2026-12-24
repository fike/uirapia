// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency `CVSS` v3.0, v3.1, and v4.0 base score parser for `OSV` advisory severity
//! classification.

use uirapia_core::Severity;

const MAX_CVSS_VECTOR_BYTES: usize = 512;

#[derive(Default)]
struct CvssV3Base {
    av: Option<f64>,
    ac: Option<f64>,
    pr_raw: Option<char>,
    ui: Option<f64>,
    scope_changed: Option<bool>,
    c: Option<f64>,
    i: Option<f64>,
    a: Option<f64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum V4Level {
    High,
    Low,
    None,
}

#[derive(Default)]
struct CvssV4Base {
    av: Option<char>,
    ac: Option<char>,
    at: Option<char>,
    pr: Option<char>,
    ui: Option<char>,
    vc: Option<V4Level>,
    vi: Option<V4Level>,
    va: Option<V4Level>,
    sc: Option<V4Level>,
    si: Option<V4Level>,
    sa: Option<V4Level>,
}

/// Maps a numeric `CVSS` base score (`0.0..=10.0`) to a canonical Uirapia [`Severity`].
pub(crate) fn cvss_score_to_severity(score: f64) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

/// Parses a `CVSS:3.0/...`, `CVSS:3.1/...`, or `CVSS:4.0/...` vector string into its base
/// score (`0.0..=10.0`), returning `None` for malformed or unsupported vectors.
///
/// `CVSS:3.0` and `CVSS:3.1` vectors implement the exact `FIRST.org` Base Score formulas, and
/// `CVSS:4.0` vectors implement the exact `FIRST.org` `MacroVector` lookup and severity-distance
/// interpolation for Base vectors (`CR`/`IR`/`AR` = `H`, `E` = `A`, `MSI`/`MSA` unmodified).
pub fn parse_cvss_base_score(vector: &str) -> Option<f64> {
    let trimmed = vector.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CVSS_VECTOR_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    if let Some(rest) = trimmed
        .strip_prefix("CVSS:3.1/")
        .or_else(|| trimmed.strip_prefix("CVSS:3.0/"))
    {
        return parse_cvss_v3(rest);
    }
    if let Some(rest) = trimmed.strip_prefix("CVSS:4.0/") {
        return parse_cvss_v4(rest);
    }
    None
}

fn set_unique<T>(slot: &mut Option<T>, val: T) -> Option<()> {
    if slot.is_some() {
        return None;
    }
    *slot = Some(val);
    Some(())
}

fn cia_v3_weight(val: &str) -> Option<f64> {
    match val {
        "H" => Some(0.56),
        "L" => Some(0.22),
        "N" => Some(0.0),
        _ => None,
    }
}

fn split_metric_pair(part: &str) -> Option<(&str, &str)> {
    let (key, val) = part.split_once(':')?;
    if key.is_empty()
        || val.is_empty()
        || !key.bytes().all(|b| b.is_ascii_alphanumeric())
        || !val.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    Some((key, val))
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn cvss_v3_roundup(raw: f64) -> f64 {
    let scaled = (raw.clamp(0.0, 10.0) * 100_000.0).round() as u32;
    if scaled.is_multiple_of(10_000) {
        f64::from(scaled) / 100_000.0
    } else {
        f64::from((scaled / 10_000) + 1) / 10.0
    }
}

fn parse_cvss_v3(rest: &str) -> Option<f64> {
    if rest.is_empty() {
        return None;
    }
    let mut base = CvssV3Base::default();
    for part in rest.split('/') {
        let (key, val) = split_metric_pair(part)?;
        match key {
            "AV" => set_unique(
                &mut base.av,
                match val {
                    "N" => 0.85,
                    "A" => 0.62,
                    "L" => 0.55,
                    "P" => 0.20,
                    _ => return None,
                },
            )?,
            "AC" => set_unique(
                &mut base.ac,
                match val {
                    "L" => 0.77,
                    "H" => 0.44,
                    _ => return None,
                },
            )?,
            "PR" => set_unique(
                &mut base.pr_raw,
                match val {
                    "N" => 'N',
                    "L" => 'L',
                    "H" => 'H',
                    _ => return None,
                },
            )?,
            "UI" => set_unique(
                &mut base.ui,
                match val {
                    "N" => 0.85,
                    "R" => 0.62,
                    _ => return None,
                },
            )?,
            "S" => set_unique(
                &mut base.scope_changed,
                match val {
                    "U" => false,
                    "C" => true,
                    _ => return None,
                },
            )?,
            "C" => set_unique(&mut base.c, cia_v3_weight(val)?)?,
            "I" => set_unique(&mut base.i, cia_v3_weight(val)?)?,
            "A" => set_unique(&mut base.a, cia_v3_weight(val)?)?,
            _ => {}
        }
    }

    let av = base.av?;
    let ac = base.ac?;
    let scope_changed = base.scope_changed?;
    let pr = match (base.pr_raw?, scope_changed) {
        ('N', _) => 0.85,
        ('L', false) => 0.62,
        ('L', true) => 0.68,
        ('H', false) => 0.27,
        ('H', true) => 0.50,
        _ => return None,
    };
    let ui = base.ui?;
    let iss = 1.0 - (1.0 - base.c?) * (1.0 - base.i?) * (1.0 - base.a?);
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let raw = if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    Some(cvss_v3_roundup(raw))
}

fn parse_v4_level(val: &str) -> Option<V4Level> {
    match val {
        "H" => Some(V4Level::High),
        "L" => Some(V4Level::Low),
        "N" => Some(V4Level::None),
        _ => None,
    }
}

fn single_char_metric(val: &str, allowed: &[char]) -> Option<char> {
    let mut chars = val.chars();
    let ch = chars.next()?;
    (chars.next().is_none() && allowed.contains(&ch)).then_some(ch)
}

fn parse_cvss_v4_fields(rest: &str) -> Option<CvssV4Base> {
    if rest.is_empty() {
        return None;
    }
    let mut base = CvssV4Base::default();
    for part in rest.split('/') {
        let (key, val) = split_metric_pair(part)?;
        match key {
            "AV" => set_unique(
                &mut base.av,
                single_char_metric(val, &['N', 'A', 'L', 'P'])?,
            )?,
            "AC" => set_unique(&mut base.ac, single_char_metric(val, &['L', 'H'])?)?,
            "AT" => set_unique(&mut base.at, single_char_metric(val, &['N', 'P'])?)?,
            "PR" => set_unique(&mut base.pr, single_char_metric(val, &['N', 'L', 'H'])?)?,
            "UI" => set_unique(&mut base.ui, single_char_metric(val, &['N', 'P', 'A'])?)?,
            "VC" => set_unique(&mut base.vc, parse_v4_level(val)?)?,
            "VI" => set_unique(&mut base.vi, parse_v4_level(val)?)?,
            "VA" => set_unique(&mut base.va, parse_v4_level(val)?)?,
            "SC" => set_unique(&mut base.sc, parse_v4_level(val)?)?,
            "SI" => set_unique(&mut base.si, parse_v4_level(val)?)?,
            "SA" => set_unique(&mut base.sa, parse_v4_level(val)?)?,
            _ => {}
        }
    }
    Some(base)
}

#[derive(Clone, Copy)]
struct V4Metrics {
    av: i8,
    ac: i8,
    at: i8,
    pr: i8,
    ui: i8,
    vc: i8,
    vi: i8,
    va: i8,
    sc: i8,
    si: i8,
    sa: i8,
}

fn v4_av_weight(ch: char) -> i8 {
    match ch {
        'N' => 0,
        'A' => 1,
        'L' => 2,
        _ => 3,
    }
}

fn v4_pr_weight(ch: char) -> i8 {
    match ch {
        'N' => 0,
        'L' => 1,
        _ => 2,
    }
}

fn v4_ui_weight(ch: char) -> i8 {
    match ch {
        'N' => 0,
        'P' => 1,
        _ => 2,
    }
}

fn v4_cia_weight(lvl: V4Level) -> i8 {
    match lvl {
        V4Level::High => 0,
        V4Level::Low => 1,
        V4Level::None => 2,
    }
}

fn v4_scia_weight(lvl: V4Level) -> i8 {
    match lvl {
        V4Level::High => 1,
        V4Level::Low => 2,
        V4Level::None => 3,
    }
}

fn v4_macrovector_base_tenths(eq1: u8, eq2: u8, eq3: u8, eq4: u8, eq6: u8) -> Option<u8> {
    match (eq1, eq2, eq3, eq4, eq6) {
        (0, 0, 0, 1, 0) => Some(100),
        (0, 0, 0, 1, 1) => Some(96),
        (0, 0, 0, 2, 0) | (0, 0, 1, 1, 0) => Some(93),
        (0, 0, 0, 2, 1) | (1, 1, 0, 1, 0) => Some(90),
        (0, 0, 1, 1, 1) | (0, 1, 0, 2, 0) | (0, 1, 1, 1, 0) => Some(92),
        (0, 0, 1, 2, 0) => Some(88),
        (0, 0, 1, 2, 1) => Some(80),
        (0, 0, 2, 1, 1) => Some(79),
        (0, 0, 2, 2, 1) => Some(69),
        (0, 1, 0, 1, 0) => Some(95),
        (0, 1, 0, 1, 1) => Some(91),
        (0, 1, 0, 2, 1) => Some(81),
        (0, 1, 1, 1, 1) => Some(82),
        (0, 1, 1, 2, 0) => Some(84),
        (0, 1, 1, 2, 1) | (2, 0, 0, 2, 0) => Some(70),
        (0, 1, 2, 1, 1) => Some(71),
        (0, 1, 2, 2, 1) => Some(63),
        (1, 0, 0, 1, 0) => Some(94),
        (1, 0, 0, 1, 1) => Some(89),
        (1, 0, 0, 2, 0) => Some(87),
        (1, 0, 0, 2, 1) => Some(75),
        (1, 0, 1, 1, 0) | (2, 0, 0, 1, 0) => Some(86),
        (1, 0, 1, 1, 1) => Some(76),
        (1, 0, 1, 2, 0) | (2, 0, 1, 1, 0) => Some(72),
        (1, 0, 1, 2, 1) | (2, 0, 1, 1, 1) => Some(57),
        (1, 0, 2, 1, 1) => Some(65),
        (1, 0, 2, 2, 1) | (2, 0, 1, 2, 0) => Some(53),
        (1, 1, 0, 1, 1) | (1, 1, 0, 2, 0) => Some(77),
        (1, 1, 0, 2, 1) => Some(66),
        (1, 1, 1, 1, 0) | (2, 0, 0, 1, 1) => Some(74),
        (1, 1, 1, 1, 1) => Some(59),
        (1, 1, 1, 2, 0) | (2, 1, 1, 1, 0) => Some(61),
        (1, 1, 1, 2, 1) => Some(52),
        (1, 1, 2, 1, 1) => Some(58),
        (1, 1, 2, 2, 1) => Some(23),
        (2, 0, 0, 2, 1) | (2, 1, 0, 2, 0) => Some(54),
        (2, 0, 1, 2, 1) => Some(36),
        (2, 0, 2, 1, 1) => Some(47),
        (2, 0, 2, 2, 1) | (2, 1, 2, 1, 1) => Some(24),
        (2, 1, 0, 1, 0) => Some(73),
        (2, 1, 0, 1, 1) => Some(55),
        (2, 1, 0, 2, 1) => Some(43),
        (2, 1, 1, 1, 1) => Some(51),
        (2, 1, 1, 2, 0) => Some(46),
        (2, 1, 1, 2, 1) => Some(18),
        (2, 1, 2, 2, 1) => Some(10),
        _ => None,
    }
}

fn first_non_neg_dist_eq1(eq1: u8, m: V4Metrics) -> i8 {
    let candidates: &[(i8, i8, i8)] = match eq1 {
        0 => &[(0, 0, 0)],
        1 => &[(1, 0, 0), (0, 1, 0), (0, 0, 1)],
        _ => &[(3, 0, 0), (1, 1, 1)],
    };
    for &(mav, mpr, mui) in candidates {
        let dav = m.av - mav;
        let dpr = m.pr - mpr;
        let dui = m.ui - mui;
        if dav >= 0 && dpr >= 0 && dui >= 0 {
            return dav + dpr + dui;
        }
    }
    0
}

fn first_non_neg_dist_eq2(eq2: u8, m: V4Metrics) -> i8 {
    let candidates: &[(i8, i8)] = match eq2 {
        0 => &[(0, 0)],
        _ => &[(1, 0), (0, 1)],
    };
    for &(mac, mat) in candidates {
        let dac = m.ac - mac;
        let dat = m.at - mat;
        if dac >= 0 && dat >= 0 {
            return dac + dat;
        }
    }
    0
}

fn first_non_neg_dist_eq3(eq3: u8, m: V4Metrics) -> i8 {
    // Base vectors always have CR=IR=AR=H (weight 0), so eq6 is 0 for eq3 in {0, 1} and 1 for eq3 == 2.
    let candidates: &[(i8, i8, i8)] = match eq3 {
        0 => &[(0, 0, 0)],
        1 => &[(1, 0, 0), (0, 1, 0)],
        _ => &[(1, 1, 1)],
    };
    for &(mvc, mvi, mva) in candidates {
        let dvc = m.vc - mvc;
        let dvi = m.vi - mvi;
        let dva = m.va - mva;
        if dvc >= 0 && dvi >= 0 && dva >= 0 {
            return dvc + dvi + dva;
        }
    }
    0
}

fn first_non_neg_dist_eq4(eq4: u8, m: V4Metrics) -> i8 {
    let (msc, msi, msa) = if eq4 == 1 { (1, 1, 1) } else { (2, 2, 2) };
    let dsc = (m.sc - msc).max(0);
    let dsi = (m.si - msi).max(0);
    let dsa = (m.sa - msa).max(0);
    dsc + dsi + dsa
}

fn v4_next_eq36(eq1: u8, eq2: u8, eq3: u8, eq4: u8, eq6: u8) -> Option<u8> {
    match (eq3, eq6) {
        (0, 0) => match (
            v4_macrovector_base_tenths(eq1, eq2, 0, eq4, 1),
            v4_macrovector_base_tenths(eq1, eq2, 1, eq4, 0),
        ) {
            (Some(l), Some(r)) => Some(l.max(r)),
            (Some(l), None) => Some(l),
            (None, Some(r)) => Some(r),
            (None, None) => None,
        },
        (1, 0) => v4_macrovector_base_tenths(eq1, eq2, 1, eq4, 1),
        _ => None,
    }
}

fn parse_cvss_v4(rest: &str) -> Option<f64> {
    let base = parse_cvss_v4_fields(rest)?;
    let (av, ac, at, pr, ui) = (base.av?, base.ac?, base.at?, base.pr?, base.ui?);
    let (vc, vi, va) = (base.vc?, base.vi?, base.va?);
    let (sc, si, sa) = (base.sc?, base.si?, base.sa?);

    if [vc, vi, va, sc, si, sa]
        .into_iter()
        .all(|lvl| lvl == V4Level::None)
    {
        return Some(0.0);
    }

    let eq1: u8 = if av == 'N' && pr == 'N' && ui == 'N' {
        0
    } else if (av == 'N' || pr == 'N' || ui == 'N') && av != 'P' {
        1
    } else {
        2
    };
    let eq2: u8 = u8::from(!(ac == 'L' && at == 'N'));
    let eq3: u8 = if vc == V4Level::High && vi == V4Level::High {
        0
    } else if vc == V4Level::High || vi == V4Level::High || va == V4Level::High {
        1
    } else {
        2
    };
    let eq4: u8 = if sc == V4Level::High || si == V4Level::High || sa == V4Level::High {
        1
    } else {
        2
    };
    let eq6: u8 = u8::from(eq3 == 2);

    let metrics = V4Metrics {
        av: v4_av_weight(av),
        ac: i8::from(ac == 'H'),
        at: i8::from(at == 'P'),
        pr: v4_pr_weight(pr),
        ui: v4_ui_weight(ui),
        vc: v4_cia_weight(vc),
        vi: v4_cia_weight(vi),
        va: v4_cia_weight(va),
        sc: v4_scia_weight(sc),
        si: v4_scia_weight(si),
        sa: v4_scia_weight(sa),
    };

    let cur = f64::from(v4_macrovector_base_tenths(eq1, eq2, eq3, eq4, eq6)?) / 10.0;
    let d1 = f64::from(first_non_neg_dist_eq1(eq1, metrics));
    let d2 = f64::from(first_non_neg_dist_eq2(eq2, metrics));
    let d3 = f64::from(first_non_neg_dist_eq3(eq3, metrics));
    let d4 = f64::from(first_non_neg_dist_eq4(eq4, metrics));

    let max_d1: f64 = match eq1 {
        0 => 1.0,
        1 => 4.0,
        _ => 5.0,
    };
    let max_d2: f64 = if eq2 == 0 { 1.0 } else { 2.0 };
    let max_d3: f64 = match eq3 {
        0 => 7.0,
        1 => 8.0,
        _ => 10.0,
    };
    let max_d4: f64 = if eq4 == 1 { 5.0 } else { 4.0 };

    let next_eq36 = v4_next_eq36(eq1, eq2, eq3, eq4, eq6);

    let mut total_norm = 0.0;
    let mut n_lower = 1u32; // eq5=0 always has an eq5=1 lower MacroVector with 0.0 distance.
    for (next_opt, dist, max_d) in [
        (
            v4_macrovector_base_tenths(eq1 + 1, eq2, eq3, eq4, eq6),
            d1,
            max_d1,
        ),
        (
            v4_macrovector_base_tenths(eq1, eq2 + 1, eq3, eq4, eq6),
            d2,
            max_d2,
        ),
        (next_eq36, d3, max_d3),
        (
            v4_macrovector_base_tenths(eq1, eq2, eq3, eq4 + 1, eq6),
            d4,
            max_d4,
        ),
    ] {
        if let Some(next_tenths) = next_opt {
            n_lower += 1;
            let avail = cur - (f64::from(next_tenths) / 10.0);
            total_norm += avail * (dist / max_d);
        }
    }

    let score = (cur - (total_norm / f64::from(n_lower))).clamp(0.0, 10.0);
    Some((score * 10.0).round() / 10.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx_eq(actual: Option<f64>, expected: f64) {
        assert!(
            actual.is_some_and(|v| (v - expected).abs() < 1e-6),
            "expected Some({expected}), got {actual:?}"
        );
    }

    #[test]
    fn parses_first_org_cvss_v31_and_v30_vectors_accurately() {
        approx_eq(
            parse_cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            9.8,
        );
        approx_eq(
            parse_cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            10.0,
        );
        approx_eq(
            parse_cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            7.5,
        );
        approx_eq(
            parse_cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            6.1,
        );
        approx_eq(
            parse_cvss_base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"),
            1.8,
        );
        approx_eq(
            parse_cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
            0.0,
        );
        approx_eq(
            parse_cvss_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C"),
            9.8,
        );
    }

    #[test]
    fn parses_cvss_v40_vectors_and_maps_macrovectors() {
        approx_eq(
            parse_cvss_base_score(
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
            ),
            10.0,
        );
        approx_eq(
            parse_cvss_base_score(
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
            ),
            9.3,
        );
        approx_eq(
            parse_cvss_base_score(
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N",
            ),
            8.7,
        );
        approx_eq(
            parse_cvss_base_score(
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
            ),
            7.1,
        );
        approx_eq(
            parse_cvss_base_score(
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
            ),
            6.9,
        );
        approx_eq(
            parse_cvss_base_score(
                "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N",
            ),
            5.1,
        );
        approx_eq(
            parse_cvss_base_score(
                "CVSS:4.0/AV:N/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
            ),
            1.8,
        );
        approx_eq(
            parse_cvss_base_score(
                "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N",
            ),
            1.0,
        );
        approx_eq(
            parse_cvss_base_score(
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
            ),
            0.0,
        );
    }

    #[test]
    fn rejects_malformed_duplicate_and_oversized_cvss_vectors() {
        assert_eq!(parse_cvss_base_score(""), None);
        assert_eq!(
            parse_cvss_base_score("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P"),
            None
        );
        assert_eq!(
            parse_cvss_base_score("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            None
        );
        assert_eq!(parse_cvss_base_score("CVSS:3.1/AV:N/AC:L"), None);
        assert_eq!(
            parse_cvss_base_score(
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/VC:L"
            ),
            None
        );
        let too_long = format!("CVSS:3.1/AV:N/{}", "X:Y/".repeat(200));
        assert_eq!(parse_cvss_base_score(&too_long), None);
    }
}
