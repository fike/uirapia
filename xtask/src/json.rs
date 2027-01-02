// SPDX-License-Identifier: Apache-2.0

//! Shared zero-dependency RFC 8259 JSON parser, stream parser (for paginated `gh api` arrays),
//! and JSON string serializer for `xtask` (`#450`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

const MAX_JSON_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_arr(&self) -> Option<&[Self]> {
        match self {
            Self::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub(crate) fn as_obj(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Obj(o) => Some(o),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Num(n) if n.is_finite() && *n >= 0.0 && n.fract() == 0.0 => {
                format!("{n:.0}").parse::<u64>().ok()
            }
            _ => None,
        }
    }

    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Num(n) if n.is_finite() && n.fract() == 0.0 => {
                format!("{n:.0}").parse::<i64>().ok()
            }
            _ => None,
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Self> {
        self.as_obj()?.get(key)
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            bytes: raw.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth limit exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b't') => self.expect_lit(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(format!("unexpected JSON byte `0x{b:02x}` at {}", self.pos)),
            None => Err("unexpected end of JSON input".to_string()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated \\u escape".to_string())?;
        let text = std::str::from_utf8(slice).map_err(|_| "invalid \\u escape".to_string())?;
        let code = u32::from_str_radix(text, 16).map_err(|_| "invalid hex in \\u".to_string())?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_unicode_escape(&mut self) -> Result<char, String> {
        let code = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&code) {
            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                return Err("lone high surrogate in JSON string".to_string());
            }
            self.pos += 2;
            let low = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err("invalid low surrogate in JSON string".to_string());
            }
            let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
            char::from_u32(combined)
                .ok_or_else(|| "invalid Unicode scalar from surrogate pair".to_string())
        } else if (0xDC00..=0xDFFF).contains(&code) {
            Err("lone low surrogate in JSON string".to_string())
        } else {
            char::from_u32(code).ok_or_else(|| "invalid Unicode scalar in \\u escape".to_string())
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected `\"` in JSON string".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self
                    .peek()
                    .ok_or_else(|| "truncated JSON escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => out.push(self.parse_unicode_escape()?),
                    other => return Err(format!("invalid JSON escape `\\{}`", char::from(other))),
                }
            } else if b < 0x80 {
                out.push(char::from(b));
                self.pos += 1;
            } else {
                let tail = std::str::from_utf8(self.bytes.get(self.pos..).unwrap_or(&[]))
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                let ch = tail
                    .chars()
                    .next()
                    .ok_or_else(|| "unexpected EOF in JSON UTF-8".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-'))
        {
            self.pos += 1;
        }
        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or_else(|| "invalid JSON number slice".to_string())?;
        let text = std::str::from_utf8(slice).map_err(|_| "invalid JSON number".to_string())?;
        let num = text
            .parse::<f64>()
            .map_err(|_| format!("invalid JSON number `{text}`"))?;
        Ok(JsonVal::Num(num))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(format!("expected `,` or `]` in JSON array at {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` after JSON key `{key}`"));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => {
                    return Err(format!(
                        "expected `,` or `}}` in JSON object at {}",
                        self.pos
                    ));
                }
            }
        }
    }
}

pub(crate) fn parse_json(raw: &str) -> Result<JsonVal, String> {
    let mut parser = JsonParser::new(raw);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing JSON content at byte {}", parser.pos));
    }
    Ok(val)
}

/// Parses one or more whitespace-separated top-level JSON values (e.g. `gh api --paginate`).
pub(crate) fn parse_json_stream(raw: &str) -> Result<Vec<JsonVal>, String> {
    let mut parser = JsonParser::new(raw);
    let mut values = Vec::new();
    loop {
        parser.skip_ws();
        if parser.pos >= parser.bytes.len() {
            break;
        }
        values.push(parser.parse_value(0)?);
    }
    Ok(values)
}

pub(crate) fn quote_json_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let code = c as u32;
                let _ = write!(out, "\\u{code:04x}");
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::{JsonVal, parse_json, parse_json_stream, quote_json_string};
    use std::collections::BTreeMap;

    #[test]
    fn parse_json_covers_all_types_escapes_surrogates_and_errors() -> Result<(), String> {
        let parsed = parse_json(
            r#"{"s":"a\nb\"\\\/\b\f\r\t\u0041é\uD83D\uDE80","n":42,"neg":-1,"b":true,"f":false,"z":null,"a":[1,2]}"#,
        )?;
        assert_eq!(
            parsed.get("s").and_then(JsonVal::as_str),
            Some("a\nb\"\\/\u{0008}\u{000C}\r\tAé🚀")
        );
        assert_eq!(parsed.get("n").and_then(JsonVal::as_u64), Some(42));
        assert_eq!(parsed.get("n").and_then(JsonVal::as_i64), Some(42));
        assert_eq!(parsed.get("neg").and_then(JsonVal::as_i64), Some(-1));
        assert_eq!(parsed.get("neg").and_then(JsonVal::as_u64), None);
        assert_eq!(parsed.get("b"), Some(&JsonVal::Bool(true)));
        assert_eq!(parsed.get("f"), Some(&JsonVal::Bool(false)));
        assert_eq!(parsed.get("z"), Some(&JsonVal::Null));
        assert_eq!(
            parsed.get("a").and_then(JsonVal::as_arr).map(<[_]>::len),
            Some(2)
        );
        assert_eq!(parse_json("[]")?.as_arr(), Some(&[][..]));
        assert_eq!(parse_json("{}")?.as_obj().map(BTreeMap::len), Some(0));

        let deep = format!("{}{}", "[".repeat(66), "]".repeat(66));
        for bad in [
            "",
            "{",
            "[1,]",
            r#"{"a" 1}"#,
            r#"{"a":1} extra"#,
            r#""\x""#,
            r#""\u12""#,
            r#""\uZZZZ""#,
            r#""\uD83D""#,
            r#""\uD83D\u0041""#,
            r#""\uDE80""#,
            r#""\uD83Dx""#,
            "tru",
            "1..2",
            "\"unterminated",
            deep.as_str(),
        ] {
            assert!(parse_json(bad).is_err(), "expected JSON error for `{bad}`");
        }
        Ok(())
    }

    #[test]
    fn parse_json_stream_and_quote_roundtrip() -> Result<(), String> {
        let pages = parse_json_stream("[{\"a\":1}]\n[{\"a\":2}]")?;
        assert_eq!(pages.len(), 2);
        assert!(parse_json_stream("").is_ok_and(|v| v.is_empty()));
        assert!(parse_json_stream("[1] trailing").is_err());

        let tricky = "line1\nline2\r\t\"q\"\\b\u{0007}";
        let quoted = quote_json_string(tricky);
        assert_eq!(parse_json(&quoted)?.as_str(), Some(tricky));
        Ok(())
    }
}
