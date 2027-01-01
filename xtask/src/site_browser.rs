// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency headless Chrome / CDP smoke gate for built static site output:
//! 1. Responsive reflow (`scrollWidth <= clientWidth` across `320px..=1440px`).
//! 2. Zero-JS workflow panel visibility (`height > 40px`, non-hidden).
//! 3. Live rendered SVG `<text>` bounding-box non-overlap.

use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REFLOW_WIDTHS: &[u32] = &[320, 360, 768, 1024, 1280, 1440];
const REFLOW_PAGES: &[&str] = &[
    "/",
    "/404.html",
    "/docs/",
    "/docs/404.html",
    "/docs/reference/cli.html",
    "/docs/explanation/benchmarks-and-comparison.html",
    "/docs/security/assurance-case.html",
];
const INLINE_SVG_PAGES: &[&str] = &[
    "/",
    "/docs/explanation/benchmarks-and-comparison.html",
    "/docs/explanation/motivation-and-architecture.html",
    "/docs/explanation/appsec-concepts-and-glossary.html",
    "/docs/tutorials/quickstart.html",
    "/docs/tutorials/reading-and-fixing-findings.html",
    "/docs/how-to/sbom-openvex-and-sca-triage.html",
    "/docs/how-to/ai-agents-and-ci.html",
    "/docs/reference/rules.html",
    "/docs/security/assurance-case.html",
];
const LIGHTBOX_PAGE: &str = "/docs/explanation/benchmarks-and-comparison.html";
const LIGHTBOX_VIEWPORTS: &[(u32, u32)] = &[(1920, 1080), (1280, 720)];
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const MAX_CDP_MESSAGES: usize = 256;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_WS_FRAME_BYTES: usize = 16 * 1024 * 1024;
const REFLOW_EXPR: &str = "new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(document.documentElement.scrollWidth + '|' + document.documentElement.clientWidth))))";
const ZERO_JS_EXPR: &str = r#"Array.from(document.querySelectorAll('.tabs [role="tabpanel"]')).map(el => { const r = el.getBoundingClientRect(); const cs = getComputedStyle(el); return el.id + '|' + r.height + '|' + cs.contentVisibility + '|' + cs.display; }).join('\n')"#;
const SVG_EXPR: &str = r#"new Promise(async resolve => {
  if (document.fonts && document.fonts.ready) { try { await document.fonts.ready; } catch {} }
  for (let i = 0; i < 30; i++) {
    if (document.querySelectorAll('.uirapia-chart-trigger img[src$=".svg"]').length === 0) break;
    await new Promise(r => requestAnimationFrame(r));
  }
  const lines = [];
  let svgCount = 0, textCount = 0;
  for (const svg of document.querySelectorAll('svg')) {
    svgCount++;
    const texts = Array.from(svg.querySelectorAll('text')).filter(t => {
      const r = t.getBoundingClientRect();
      return r.width > 0 && r.height > 0 && (t.textContent || '').trim().length > 0;
    });
    textCount += texts.length;
    for (let i = 0; i < texts.length; i++) {
      const a = texts[i].getBoundingClientRect();
      for (let j = i + 1; j < texts.length; j++) {
        const b = texts[j].getBoundingClientRect();
        const ow = Math.min(a.right, b.right) - Math.max(a.left, b.left);
        const oh = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (ow > 1.5 && oh > 1.5) {
          lines.push('OVERLAP|' + Math.round(ow * 10) / 10 + 'x' + Math.round(oh * 10) / 10 + '|' + texts[i].textContent.trim() + '|' + texts[j].textContent.trim());
        }
      }
    }
  }
  lines.unshift('SUMMARY|' + svgCount + '|' + textCount);
  resolve(lines.join('\n'));
})"#;
const LIGHTBOX_OPEN_EXPR: &str = r"new Promise(async resolve => {
  for (let i = 0; i < 30; i++) {
    if (document.querySelector('.uirapia-chart-trigger svg')) break;
    await new Promise(r => requestAnimationFrame(r));
  }
  const trigger = document.querySelector('.uirapia-chart-trigger');
  const dlg = document.querySelector('.uirapia-zoom-dialog');
  const stage = dlg ? dlg.querySelector('.uirapia-zoom-stage') : null;
  if (!trigger || !dlg || !stage) {
    resolve('LIGHTBOX_OPEN|missing');
    return;
  }
  if (dlg.open) dlg.close();
  trigger.click();
  await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
  const dr = dlg.getBoundingClientRect();
  resolve('LIGHTBOX_OPEN|' + dlg.open + '|' + Math.round(dr.width) + '|' + Math.round(dr.height) + '|' + window.innerWidth + '|' + window.innerHeight + '|' + stage.scrollHeight + '|' + stage.clientHeight + '|' + stage.scrollWidth + '|' + stage.clientWidth);
})";
const LIGHTBOX_SHORTCUTS_EXPR: &str = r"new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => {
  const dlg = document.querySelector('.uirapia-zoom-dialog');
  const search = document.getElementById('mdbook-search-wrapper');
  const searchHidden = search ? search.classList.contains('hidden') : true;
  resolve('LIGHTBOX_KEYS|' + Boolean(dlg && dlg.open) + '|' + searchHidden + '|' + location.pathname);
})))";
const LIGHTBOX_STATE_EXPR: &str =
    r"'LIGHTBOX_STATE|' + Boolean(document.querySelector('.uirapia-zoom-dialog')?.open)";
const LIGHTBOX_CLICK_CLOSE_EXPR: &str = r"(() => {
  const btn = document.querySelector('.uirapia-zoom-close-form button');
  if (btn) btn.click();
  return 'LIGHTBOX_STATE|' + Boolean(document.querySelector('.uirapia-zoom-dialog')?.open);
})()";
const BROKEN_IMG_EXPR: &str = r#"new Promise(async resolve => {
  for (let i = 0; i < 30; i++) {
    if (document.querySelectorAll('.uirapia-chart-trigger img[src$=".svg"]').length === 0) break;
    await new Promise(r => requestAnimationFrame(r));
  }
  const broken = Array.from(document.querySelectorAll('img')).filter(img => {
    const rawSrc = (img.getAttribute('src') || '').trim();
    return rawSrc === '' || !img.complete || img.naturalWidth === 0;
  }).length;
  const dlg = document.querySelector('.uirapia-zoom-dialog');
  const closedStageImgs = dlg && !dlg.open ? document.querySelectorAll('.uirapia-zoom-stage img').length : 0;
  resolve('IMG_AUDIT|' + broken + '|' + closedStageImgs);
})"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BrowserCheckMode {
    Skip,
    Optional,
    Required,
}

pub(crate) fn run_browser_smoke(out_dir: &Path, mode: BrowserCheckMode) -> Result<(), String> {
    if mode == BrowserCheckMode::Skip {
        return Ok(());
    }
    let Some(chrome_bin) = discover_chrome_binary() else {
        if mode == BrowserCheckMode::Required {
            return Err(
                "headless Chrome/Chromium not found (set `CHROME_BIN` or install `google-chrome`/`chromium`)"
                    .to_string(),
            );
        }
        let _ = writeln!(
            io::stdout(),
            "xtask: note: headless Chrome/Chromium not found; skipping live CDP smoke checks (pass `--require-browser` to fail closed)."
        );
        return Ok(());
    };

    let server = StaticSiteServer::start(out_dir)?;
    let chrome = ChromeProcess::spawn(&chrome_bin)?;
    let svg_assets = discover_svg_asset_paths(out_dir)?;
    run_cdp_audit(chrome.cdp_port, &server.base_url(), &svg_assets)?;
    let _ = writeln!(
        io::stdout(),
        "xtask: browser smoke PASSED ({} pages x {} viewports, zero-JS panels, {} SVG assets + {} inline pages, diagram lightbox fullscreen/Esc/Close/shortcuts).",
        REFLOW_PAGES.len(),
        REFLOW_WIDTHS.len(),
        svg_assets.len(),
        INLINE_SVG_PAGES.len()
    );
    Ok(())
}

fn discover_chrome_binary() -> Option<String> {
    if let Ok(explicit) = env::var("CHROME_BIN") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() && probe_version(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    for candidate in [
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
    ] {
        if probe_version(candidate) {
            return Some(candidate.to_string());
        }
    }
    None
}

fn probe_version(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn discover_svg_asset_paths(out_dir: &Path) -> Result<Vec<String>, String> {
    let assets_dir = out_dir.join("docs/assets");
    if !assets_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut urls = Vec::new();
    let entries = fs::read_dir(&assets_dir)
        .map_err(|err| format!("failed reading {}: {err}", assets_dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|err| err.to_string())?.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("svg"))
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
        {
            urls.push(format!("/docs/assets/{name}"));
        }
    }
    urls.sort();
    Ok(urls)
}

struct ChromeProcess {
    child: Child,
    cdp_port: u16,
    profile_dir: PathBuf,
}

impl Drop for ChromeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.profile_dir);
    }
}

impl ChromeProcess {
    fn spawn(chrome_bin: &str) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let profile_dir =
            env::temp_dir().join(format!("uirapia-cdp-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&profile_dir)
            .map_err(|err| format!("failed creating {}: {err}", profile_dir.display()))?;

        let user_data_arg = format!("--user-data-dir={}", profile_dir.display());
        let mut child = Command::new(chrome_bin)
            .args([
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--remote-debugging-port=0",
                &user_data_arg,
                "about:blank",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| format!("failed spawning `{chrome_bin}`: {err}"))?;

        let Some(stderr) = child.stderr.take() else {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_dir_all(&profile_dir);
            return Err("failed capturing Chrome stderr for DevTools port".to_string());
        };

        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let reader = BufReader::new(stderr);
            let mut reported = false;
            for line_res in reader.lines() {
                let Ok(line) = line_res else {
                    break;
                };
                if !reported && let Some(port) = parse_devtools_port_from_stderr(&line) {
                    reported = true;
                    let _ = sender.send(port);
                }
            }
        });

        let cdp_port = match receiver.recv_timeout(Duration::from_secs(15)) {
            Ok(port) => port,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_dir_all(&profile_dir);
                return Err(format!("timed out waiting for Chrome DevTools port: {err}"));
            }
        };

        Ok(Self {
            child,
            cdp_port,
            profile_dir,
        })
    }
}

fn parse_devtools_port_from_stderr(line: &str) -> Option<u16> {
    let (_, ws_url) = line.split_once("DevTools listening on ws://")?;
    let host_port = ws_url.split('/').next()?;
    let (_, port_str) = host_port.rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

struct StaticSiteServer {
    port: u16,
    shutdown: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for StaticSiteServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl StaticSiteServer {
    fn start(out_dir: &Path) -> Result<Self, String> {
        let root = fs::canonicalize(out_dir)
            .map_err(|err| format!("failed canonicalizing {}: {err}", out_dir.display()))?;
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|err| format!("failed binding loopback HTTP server: {err}"))?;
        let port = listener.local_addr().map_err(|err| err.to_string())?.port();
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&shutdown);

        let worker = thread::spawn(move || {
            for stream_res in listener.incoming() {
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                if let Ok(stream) = stream_res {
                    let _ = handle_http_request(stream, &root);
                }
            }
        });

        Ok(Self {
            port,
            shutdown,
            worker: Some(worker),
        })
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

fn content_type_for(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        "svg" => "image/svg+xml; charset=utf-8",
        "woff2" => "font/woff2",
        "json" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        "png" => "image/png",
        _ => "application/octet-stream",
    }
}

fn resolve_http_file(canonical_root: &Path, request_target: &str) -> Result<Option<PathBuf>, ()> {
    let without_frag = request_target
        .split_once('#')
        .map_or(request_target, |(left, _)| left);
    let without_query = without_frag
        .split_once('?')
        .map_or(without_frag, |(left, _)| left);
    let decoded = crate::site_check::percent_decode(without_query);
    let mapped = if decoded == "/uirapia" || decoded == "/uirapia/" {
        "/"
    } else if let Some(rest) = decoded.strip_prefix("/uirapia/") {
        rest
    } else {
        decoded.trim_start_matches('/')
    };

    let mut candidate = canonical_root.to_path_buf();
    for comp in Path::new(mapped.trim_start_matches('/')).components() {
        match comp {
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => return Err(()),
            Component::Normal(seg) => candidate.push(seg),
        }
    }
    if candidate.is_dir() {
        candidate.push("index.html");
    }
    if !candidate.is_file() {
        return Ok(None);
    }
    let resolved = fs::canonicalize(&candidate).map_err(|_| ())?;
    if !resolved.starts_with(canonical_root) {
        return Err(());
    }
    Ok(Some(resolved))
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    send_body: bool,
) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    if send_body {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn read_http_header_block(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while buf.len() < MAX_HTTP_HEADER_BYTES {
        let count = stream.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        buf.extend_from_slice(chunk.get(..count).unwrap_or(&[]));
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    Ok(buf)
}

fn serve_static_file(stream: &mut TcpStream, file_path: &Path, send_body: bool) -> io::Result<()> {
    match fs::read(file_path) {
        Ok(data) => write_http_response(
            stream,
            "200 OK",
            content_type_for(file_path),
            &data,
            send_body,
        ),
        Err(_) => write_http_response(
            stream,
            "500 Internal Server Error",
            "text/plain; charset=utf-8",
            b"internal server error",
            send_body,
        ),
    }
}

fn handle_http_request(mut stream: TcpStream, canonical_root: &Path) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let raw = read_http_header_block(&mut stream)?;
    let req_text = String::from_utf8_lossy(&raw);
    let first_line = req_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");
    if method != "GET" && method != "HEAD" {
        return write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            b"method not allowed",
            method != "HEAD",
        );
    }
    let send_body = method == "GET";
    match resolve_http_file(canonical_root, target) {
        Ok(Some(file_path)) => serve_static_file(&mut stream, &file_path, send_body),
        Ok(None) => write_http_response(
            &mut stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"not found",
            send_body,
        ),
        Err(()) => write_http_response(
            &mut stream,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            b"forbidden",
            send_body,
        ),
    }
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut pos = 0usize;
    while let Some(block) = padded.get(pos..pos + 64) {
        pos += 64;
        let mut words = [0u32; 80];
        for idx in 0..16 {
            let off = idx * 4;
            let bytes = [
                block.get(off).copied().unwrap_or(0),
                block.get(off + 1).copied().unwrap_or(0),
                block.get(off + 2).copied().unwrap_or(0),
                block.get(off + 3).copied().unwrap_or(0),
            ];
            if let Some(slot) = words.get_mut(idx) {
                *slot = u32::from_be_bytes(bytes);
            }
        }
        for idx in 16..80 {
            let combined = words.get(idx - 3).copied().unwrap_or(0)
                ^ words.get(idx - 8).copied().unwrap_or(0)
                ^ words.get(idx - 14).copied().unwrap_or(0)
                ^ words.get(idx - 16).copied().unwrap_or(0);
            if let Some(slot) = words.get_mut(idx) {
                *slot = combined.rotate_left(1);
            }
        }
        compress_sha1_block(&mut state, &words);
    }

    let mut digest = [0u8; 20];
    for (idx, word) in state.iter().enumerate() {
        let bytes = word.to_be_bytes();
        if let Some(dst) = digest.get_mut(idx * 4..idx * 4 + 4) {
            dst.copy_from_slice(&bytes);
        }
    }
    digest
}

fn compress_sha1_block(state: &mut [u32; 5], words: &[u32; 80]) {
    let mut w0 = state[0];
    let mut w1 = state[1];
    let mut w2 = state[2];
    let mut w3 = state[3];
    let mut w4 = state[4];
    for (idx, &word) in words.iter().enumerate() {
        let (mix, kconst) = match idx {
            0..=19 => ((w1 & w2) | ((!w1) & w3), 0x5a82_7999),
            20..=39 => (w1 ^ w2 ^ w3, 0x6ed9_eba1),
            40..=59 => ((w1 & w2) | (w1 & w3) | (w2 & w3), 0x8f1b_bcdc),
            _ => (w1 ^ w2 ^ w3, 0xca62_c1d6),
        };
        let next = w0
            .rotate_left(5)
            .wrapping_add(mix)
            .wrapping_add(w4)
            .wrapping_add(kconst)
            .wrapping_add(word);
        w4 = w3;
        w3 = w2;
        w2 = w1.rotate_left(30);
        w1 = w0;
        w0 = next;
    }
    state[0] = state[0].wrapping_add(w0);
    state[1] = state[1].wrapping_add(w1);
    state[2] = state[2].wrapping_add(w2);
    state[3] = state[3].wrapping_add(w3);
    state[4] = state[4].wrapping_add(w4);
}

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut pos = 0usize;
    while pos < input.len() {
        let b0 = input.get(pos).copied().unwrap_or(0);
        let b1 = input.get(pos + 1).copied();
        let b2 = input.get(pos + 2).copied();
        let combined =
            (u32::from(b0) << 16) | (u32::from(b1.unwrap_or(0)) << 8) | u32::from(b2.unwrap_or(0));
        let indices = [
            ((combined >> 18) & 0x3f) as usize,
            ((combined >> 12) & 0x3f) as usize,
            ((combined >> 6) & 0x3f) as usize,
            (combined & 0x3f) as usize,
        ];
        out.push(char::from(
            BASE64_TABLE.get(indices[0]).copied().unwrap_or(b'='),
        ));
        out.push(char::from(
            BASE64_TABLE.get(indices[1]).copied().unwrap_or(b'='),
        ));
        if b1.is_some() {
            out.push(char::from(
                BASE64_TABLE.get(indices[2]).copied().unwrap_or(b'='),
            ));
        } else {
            out.push('=');
        }
        if b2.is_some() {
            out.push(char::from(
                BASE64_TABLE.get(indices[3]).copied().unwrap_or(b'='),
            ));
        } else {
            out.push('=');
        }
        pos += 3;
    }
    out
}

fn ws_accept_key(client_key: &str) -> String {
    let combined = format!("{client_key}{WS_GUID}");
    base64_encode(&sha1_digest(combined.as_bytes()))
}

fn encode_ws_client_frame(opcode: u8, payload: &[u8], mask_key: [u8; 4]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        let len_byte = u8::try_from(payload.len()).unwrap_or(0);
        frame.push(0x80 | len_byte);
    } else if let Ok(len_u16) = u16::try_from(payload.len()) {
        frame.push(0x80 | 0x7e);
        frame.extend_from_slice(&len_u16.to_be_bytes());
    } else {
        frame.push(0x80 | 0x7f);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(&mask_key);
    for (idx, &byte) in payload.iter().enumerate() {
        frame.push(byte ^ mask_key.get(idx % 4).copied().unwrap_or(0));
    }
    frame
}

fn parse_json_escaped_string(bytes: &[u8], start_quote: usize) -> Option<(String, usize)> {
    if bytes.get(start_quote) != Some(&b'"') {
        return None;
    }
    let mut pos = start_quote + 1;
    let mut out = String::new();
    while let Some(&byte) = bytes.get(pos) {
        match byte {
            b'"' => return Some((out, pos + 1)),
            b'\\' => {
                let esc = bytes.get(pos + 1).copied()?;
                pos += 2;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(bytes.get(pos..pos + 4)?).ok()?;
                        let code = u32::from_str_radix(hex, 16).ok()?;
                        pos += 4;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if bytes.get(pos..pos + 2) != Some(b"\\u") {
                                return None;
                            }
                            let low_hex = std::str::from_utf8(bytes.get(pos + 2..pos + 6)?).ok()?;
                            let low = u32::from_str_radix(low_hex, 16).ok()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return None;
                            }
                            pos += 6;
                            let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                            out.push(char::from_u32(combined)?);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return None;
                        } else {
                            out.push(char::from_u32(code)?);
                        }
                    }
                    _ => return None,
                }
            }
            _ => {
                let slice = std::str::from_utf8(bytes.get(pos..)?).ok()?;
                let ch = slice.chars().next()?;
                out.push(ch);
                pos += ch.len_utf8();
            }
        }
    }
    None
}

fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let bytes = json.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = json.get(search..).and_then(|s| s.find(&needle)) {
        let mut pos = search + rel + needle.len();
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        if bytes.get(pos) == Some(&b':') {
            pos += 1;
            while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
                pos += 1;
            }
            if let Some((val, _)) = parse_json_escaped_string(bytes, pos) {
                return Some(val);
            }
        }
        search += rel + needle.len();
    }
    None
}

fn extract_json_id_field(json: &str) -> Option<u64> {
    let needle = "\"id\"";
    let bytes = json.as_bytes();
    let mut search = 0usize;
    while let Some(rel) = json.get(search..).and_then(|s| s.find(needle)) {
        let mut pos = search + rel + needle.len();
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        if bytes.get(pos) == Some(&b':') {
            pos += 1;
            while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
                pos += 1;
            }
            let num_start = pos;
            while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
                pos += 1;
            }
            if pos > num_start {
                return std::str::from_utf8(bytes.get(num_start..pos)?)
                    .ok()
                    .and_then(|s| s.parse::<u64>().ok());
            }
        }
        search += rel + needle.len();
    }
    None
}

fn parse_cdp_page_ws_url(json_list: &str) -> Result<String, String> {
    let bytes = json_list.as_bytes();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut obj_start = None;
    for (idx, &byte) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_str = false;
            }
            continue;
        }
        match byte {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    obj_start = Some(idx);
                }
                depth += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0
                    && let Some(start) = obj_start.take()
                    && let Some(obj) = json_list.get(start..=idx)
                    && extract_json_string_field(obj, "type").as_deref() == Some("page")
                    && let Some(ws_url) = extract_json_string_field(obj, "webSocketDebuggerUrl")
                {
                    return Ok(ws_url);
                }
            }
            _ => {}
        }
    }
    Err("CDP `/json/list` did not return a page target with `webSocketDebuggerUrl`".to_string())
}

fn split_ws_url(ws_url: &str) -> Result<(u16, String), String> {
    let rest = ws_url
        .strip_prefix("ws://")
        .ok_or_else(|| format!("unsupported CDP WebSocket URL `{ws_url}`"))?;
    let (host_port, path) = rest
        .split_once('/')
        .ok_or_else(|| format!("CDP WebSocket URL missing path: `{ws_url}`"))?;
    let (_, port_str) = host_port
        .rsplit_once(':')
        .ok_or_else(|| format!("CDP WebSocket URL missing port: `{ws_url}`"))?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("invalid port in CDP WebSocket URL `{ws_url}`"))?;
    Ok((port, format!("/{path}")))
}

fn parse_content_length(header_text: &str) -> Option<usize> {
    header_text.lines().find_map(|line| {
        let (key, val) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| val.trim().parse::<usize>().ok())
            .flatten()
    })
}

fn http_get_localhost(port: u16, path: &str) -> Result<String, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|err| format!("failed connecting to CDP HTTP port {port}: {err}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|err| format!("failed writing CDP HTTP request: {err}"))?;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut expected_total: Option<usize> = None;
    loop {
        if let Some(total) = expected_total
            && resp.len() >= total
        {
            break;
        }
        if resp.len() >= MAX_WS_FRAME_BYTES {
            return Err("CDP HTTP response exceeded 16 MiB cap".to_string());
        }
        let read_n = stream
            .read(&mut chunk)
            .map_err(|err| format!("failed reading CDP HTTP response: {err}"))?;
        if read_n == 0 {
            break;
        }
        resp.extend_from_slice(chunk.get(..read_n).unwrap_or(&[]));
        if expected_total.is_none()
            && let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let header_end = pos + 4;
            let header_text = String::from_utf8_lossy(resp.get(..pos).unwrap_or(&[]));
            if let Some(cl) = parse_content_length(&header_text) {
                expected_total = Some(header_end.saturating_add(cl));
            }
        }
    }
    let text = String::from_utf8_lossy(&resp);
    let (_, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed CDP HTTP response".to_string())?;
    Ok(body.to_string())
}

struct CdpClient {
    stream: TcpStream,
    leftover: Vec<u8>,
    next_id: u64,
}

impl CdpClient {
    fn connect(ws_url: &str) -> Result<Self, String> {
        let (port, path) = split_ws_url(ws_url)?;
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .map_err(|err| format!("failed connecting to CDP WebSocket port {port}: {err}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos());
        let nonce_bytes = seed.to_be_bytes();
        let client_key = base64_encode(&nonce_bytes);
        let expected_accept = ws_accept_key(&client_key);

        let upgrade = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {client_key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream
            .write_all(upgrade.as_bytes())
            .map_err(|err| format!("failed sending WebSocket handshake: {err}"))?;

        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let split_at = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() >= MAX_HTTP_HEADER_BYTES {
                return Err("WebSocket handshake header exceeded cap".to_string());
            }
            let read_n = stream
                .read(&mut chunk)
                .map_err(|err| format!("failed reading WebSocket handshake: {err}"))?;
            if read_n == 0 {
                return Err("unexpected EOF during WebSocket handshake".to_string());
            }
            buf.extend_from_slice(chunk.get(..read_n).unwrap_or(&[]));
        };

        let header = String::from_utf8_lossy(buf.get(..split_at).unwrap_or(&[]));
        if !header.starts_with("HTTP/1.1 101") {
            return Err(format!("WebSocket upgrade rejected: {header}"));
        }
        let accept_ok = header.lines().any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("sec-websocket-accept") && v.trim() == expected_accept
            })
        });
        if !accept_ok {
            return Err("WebSocket handshake missing valid `Sec-WebSocket-Accept`".to_string());
        }
        let leftover = buf.get(split_at..).unwrap_or(&[]).to_vec();
        Ok(Self {
            stream,
            leftover,
            next_id: 1,
        })
    }

    fn read_exact_buffered(&mut self, needed: usize) -> Result<Vec<u8>, String> {
        let mut chunk = [0u8; 8192];
        while self.leftover.len() < needed {
            let read_n = self
                .stream
                .read(&mut chunk)
                .map_err(|err| format!("failed reading WebSocket frame: {err}"))?;
            if read_n == 0 {
                return Err("unexpected EOF while reading WebSocket frame".to_string());
            }
            self.leftover
                .extend_from_slice(chunk.get(..read_n).unwrap_or(&[]));
        }
        let taken = self.leftover.drain(..needed).collect();
        Ok(taken)
    }

    fn read_text_message(&mut self) -> Result<String, String> {
        let mut payload_acc = Vec::new();
        loop {
            let hdr = self.read_exact_buffered(2)?;
            let b0 = hdr.first().copied().unwrap_or(0);
            let b1 = hdr.get(1).copied().unwrap_or(0);
            let fin = (b0 & 0x80) != 0;
            let opcode = b0 & 0x0f;
            let masked = (b1 & 0x80) != 0;
            let short_len = u64::from(b1 & 0x7f);
            let frame_len = if short_len == 126 {
                let ext = self.read_exact_buffered(2)?;
                u64::from(u16::from_be_bytes([
                    ext.first().copied().unwrap_or(0),
                    ext.get(1).copied().unwrap_or(0),
                ]))
            } else if short_len == 127 {
                let ext = self.read_exact_buffered(8)?;
                u64::from_be_bytes([
                    ext.first().copied().unwrap_or(0),
                    ext.get(1).copied().unwrap_or(0),
                    ext.get(2).copied().unwrap_or(0),
                    ext.get(3).copied().unwrap_or(0),
                    ext.get(4).copied().unwrap_or(0),
                    ext.get(5).copied().unwrap_or(0),
                    ext.get(6).copied().unwrap_or(0),
                    ext.get(7).copied().unwrap_or(0),
                ])
            } else {
                short_len
            };
            let len_usize = usize::try_from(frame_len)
                .map_err(|_| "WebSocket frame length overflow".to_string())?;
            if len_usize > MAX_WS_FRAME_BYTES || payload_acc.len() + len_usize > MAX_WS_FRAME_BYTES
            {
                return Err("WebSocket frame exceeded 16 MiB cap".to_string());
            }
            let mask_key = if masked {
                let bytes = self.read_exact_buffered(4)?;
                [
                    bytes.first().copied().unwrap_or(0),
                    bytes.get(1).copied().unwrap_or(0),
                    bytes.get(2).copied().unwrap_or(0),
                    bytes.get(3).copied().unwrap_or(0),
                ]
            } else {
                [0; 4]
            };
            let mut body = self.read_exact_buffered(len_usize)?;
            if masked {
                for (idx, byte) in body.iter_mut().enumerate() {
                    *byte ^= mask_key.get(idx % 4).copied().unwrap_or(0);
                }
            }
            match opcode {
                0x8 => return Err("CDP WebSocket closed by peer".to_string()),
                0x9 => {
                    let pong = encode_ws_client_frame(0xA, &body, [0x13, 0x57, 0x24, 0x68]);
                    let _ = self.stream.write_all(&pong);
                }
                0x0..=0x2 => {
                    payload_acc.extend_from_slice(&body);
                    if fin {
                        return String::from_utf8(payload_acc)
                            .map_err(|_| "CDP WebSocket payload was invalid UTF-8".to_string());
                    }
                }
                _ => {}
            }
        }
    }

    fn call(&mut self, method: &str, params_json: &str) -> Result<String, String> {
        let req_id = self.next_id;
        self.next_id += 1;
        let payload = format!(r#"{{"id":{req_id},"method":"{method}","params":{params_json}}}"#);
        let [.., m0, m1, m2, m3] = req_id.to_be_bytes();
        let frame = encode_ws_client_frame(0x1, payload.as_bytes(), [m0, m1, m2, m3]);
        self.stream
            .write_all(&frame)
            .map_err(|err| format!("failed sending CDP command `{method}`: {err}"))?;
        self.stream
            .flush()
            .map_err(|err| format!("failed flushing CDP command `{method}`: {err}"))?;

        for _ in 0..MAX_CDP_MESSAGES {
            let msg = self.read_text_message()?;
            if extract_json_id_field(&msg) == Some(req_id) {
                if msg.contains("\"error\"") && !msg.contains("\"result\"") {
                    return Err(format!("CDP `{method}` failed: {msg}"));
                }
                return Ok(msg);
            }
        }
        Err(format!(
            "CDP `{method}` exceeded {MAX_CDP_MESSAGES} messages without response"
        ))
    }

    fn eval_string(&mut self, expression: &str, await_promise: bool) -> Result<String, String> {
        let escaped_expr = json_quote(expression);
        let params = format!(
            r#"{{"expression":{escaped_expr},"returnByValue":true,"awaitPromise":{await_promise}}}"#
        );
        let response = self.call("Runtime.evaluate", &params)?;
        if response.contains("\"exceptionDetails\"") {
            return Err(format!("JS evaluation threw exception: {response}"));
        }
        extract_json_string_field(&response, "value")
            .ok_or_else(|| format!("CDP evaluation missing string value: {response}"))
    }

    fn navigate_and_wait(&mut self, url: &str) -> Result<(), String> {
        let params = format!(r#"{{"url":{}}}"#, json_quote(url));
        let _ = self.call("Page.navigate", &params)?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(state) = self.eval_string("document.readyState", false)
                && state == "complete"
            {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(40));
        }
        Err(format!(
            "timed out waiting for `{url}` to reach readyState=complete"
        ))
    }
}

fn json_quote(input: &str) -> String {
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
                use std::fmt::Write as _;
                let code = c as u32;
                let _ = write!(out, "\\u{code:04x}");
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn evaluate_reflow_report(page: &str, width: u32, raw: &str) -> Result<(), String> {
    let (sw_str, cw_str) = raw
        .trim()
        .split_once('|')
        .ok_or_else(|| format!("invalid reflow report for `{page}`@{width}px: `{raw}`"))?;
    let scroll_width = sw_str
        .parse::<f64>()
        .map_err(|_| format!("invalid scrollWidth for `{page}`@{width}px: `{sw_str}`"))?;
    let client_width = cw_str
        .parse::<f64>()
        .map_err(|_| format!("invalid clientWidth for `{page}`@{width}px: `{cw_str}`"))?;
    if scroll_width > client_width {
        return Err(format!(
            "horizontal overflow on `{page}` at {width}px: scrollWidth={scroll_width} > clientWidth={client_width}"
        ));
    }
    Ok(())
}

fn evaluate_zero_js_panels_report(raw: &str) -> Result<(), String> {
    let mut count = 0usize;
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let mut cols = line.split('|');
        let panel_id = cols.next().unwrap_or("unknown");
        let height_str = cols.next().unwrap_or("0");
        let content_vis = cols.next().unwrap_or("");
        let display_val = cols.next().unwrap_or("");
        let height = height_str
            .parse::<f64>()
            .map_err(|_| format!("invalid height `{height_str}` for panel `{panel_id}`"))?;
        if height <= 40.0 || content_vis == "hidden" || display_val == "none" {
            return Err(format!(
                "zero-JS workflow panel `{panel_id}` collapsed (height={height}, content-visibility={content_vis}, display={display_val})"
            ));
        }
        count += 1;
    }
    if count < 4 {
        return Err(format!(
            "expected at least 4 zero-JS workflow panels under `.tabs [role=\"tabpanel\"]`, found {count}"
        ));
    }
    Ok(())
}

fn evaluate_svg_overlap_report(url: &str, raw: &str, require_text: bool) -> Result<(), String> {
    let mut svg_count = 0usize;
    let mut text_count = 0usize;
    let mut overlaps = Vec::new();
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        if let Some(rest) = line.strip_prefix("SUMMARY|") {
            let (s_str, t_str) = rest
                .split_once('|')
                .ok_or_else(|| format!("malformed SVG summary for `{url}`: `{line}`"))?;
            svg_count = s_str
                .parse::<usize>()
                .map_err(|_| format!("bad svg count `{s_str}`"))?;
            text_count = t_str
                .parse::<usize>()
                .map_err(|_| format!("bad text count `{t_str}`"))?;
        } else if let Some(rest) = line.strip_prefix("OVERLAP|") {
            overlaps.push(rest.to_string());
        }
    }
    if svg_count == 0 {
        return Err(format!(
            "expected rendered `<svg>` element(s) on `{url}`, found 0"
        ));
    }
    if require_text && text_count == 0 {
        return Err(format!(
            "expected rendered SVG `<text>` labels on `{url}`, found 0"
        ));
    }
    if !overlaps.is_empty() {
        return Err(format!(
            "SVG `<text>` bounding-box overlap on `{url}`:\n  - {}",
            overlaps.join("\n  - ")
        ));
    }
    Ok(())
}

fn dispatch_key(cdp: &mut CdpClient, key: &str, code: &str, vk: u32) -> Result<(), String> {
    let down = format!(
        r#"{{"type":"rawKeyDown","key":{},"code":{},"windowsVirtualKeyCode":{vk},"nativeVirtualKeyCode":{vk}}}"#,
        json_quote(key),
        json_quote(code)
    );
    let up = format!(
        r#"{{"type":"keyUp","key":{},"code":{},"windowsVirtualKeyCode":{vk},"nativeVirtualKeyCode":{vk}}}"#,
        json_quote(key),
        json_quote(code)
    );
    let _ = cdp.call("Input.dispatchKeyEvent", &down)?;
    let _ = cdp.call("Input.dispatchKeyEvent", &up)?;
    Ok(())
}

fn parse_lightbox_f64(raw: &str, field: &str, page: &str) -> Result<f64, String> {
    raw.parse::<f64>()
        .map_err(|_| format!("invalid lightbox `{field}` value `{raw}` on `{page}`"))
}

fn evaluate_lightbox_open_report(
    page: &str,
    width: u32,
    height: u32,
    raw: &str,
) -> Result<(), String> {
    let Some(rest) = raw.trim().strip_prefix("LIGHTBOX_OPEN|") else {
        return Err(format!(
            "invalid lightbox open report on `{page}`@{width}x{height}: `{raw}`"
        ));
    };
    let mut cols = rest.split('|');
    let open = cols.next().unwrap_or("");
    if open != "true" {
        return Err(format!(
            "diagram lightbox failed to open on `{page}`@{width}x{height}: `{raw}`"
        ));
    }
    let dlg_w = parse_lightbox_f64(cols.next().unwrap_or(""), "dlgW", page)?;
    let dlg_h = parse_lightbox_f64(cols.next().unwrap_or(""), "dlgH", page)?;
    let vp_w = parse_lightbox_f64(cols.next().unwrap_or(""), "vpW", page)?;
    let vp_h = parse_lightbox_f64(cols.next().unwrap_or(""), "vpH", page)?;
    let scroll_height = parse_lightbox_f64(cols.next().unwrap_or(""), "stageSH", page)?;
    let client_height = parse_lightbox_f64(cols.next().unwrap_or(""), "stageCH", page)?;
    let scroll_width = parse_lightbox_f64(cols.next().unwrap_or(""), "stageSW", page)?;
    let client_width = parse_lightbox_f64(cols.next().unwrap_or(""), "stageCW", page)?;

    if dlg_w < vp_w - 2.0 || dlg_h < vp_h - 2.0 {
        return Err(format!(
            "diagram lightbox is not fullscreen on `{page}`@{width}x{height}: dialog={dlg_w}x{dlg_h} < viewport={vp_w}x{vp_h}"
        ));
    }
    if scroll_height > client_height + 1.0 || scroll_width > client_width + 1.0 {
        return Err(format!(
            "diagram lightbox overflows in 100% Fit mode on `{page}`@{width}x{height}: scroll={scroll_width}x{scroll_height} > client={client_width}x{client_height}"
        ));
    }
    Ok(())
}

fn evaluate_lightbox_shortcuts_report(page: &str, raw: &str) -> Result<(), String> {
    let Some(rest) = raw.trim().strip_prefix("LIGHTBOX_KEYS|") else {
        return Err(format!(
            "invalid lightbox shortcuts report on `{page}`: `{raw}`"
        ));
    };
    let mut cols = rest.split('|');
    let open = cols.next().unwrap_or("");
    let search_hidden = cols.next().unwrap_or("");
    let pathname = cols.next().unwrap_or("");
    if open != "true" {
        return Err(format!(
            "diagram lightbox closed unexpectedly during shortcut check on `{page}`: `{raw}`"
        ));
    }
    if search_hidden != "true" {
        return Err(format!(
            "mdBook search shortcut `/` leaked while diagram lightbox was open on `{page}`"
        ));
    }
    if pathname != page {
        return Err(format!(
            "mdBook navigation shortcut `ArrowRight` leaked while diagram lightbox was open: expected `{page}`, got `{pathname}`"
        ));
    }
    Ok(())
}

fn evaluate_lightbox_closed_report(action: &str, raw: &str) -> Result<(), String> {
    let Some(open) = raw.trim().strip_prefix("LIGHTBOX_STATE|") else {
        return Err(format!(
            "invalid lightbox close report after `{action}`: `{raw}`"
        ));
    };
    if open != "false" {
        return Err(format!(
            "diagram lightbox remained open after `{action}`: `{raw}`"
        ));
    }
    Ok(())
}

fn evaluate_broken_img_report(page: &str, raw: &str) -> Result<(), String> {
    let Some(rest) = raw.trim().strip_prefix("IMG_AUDIT|") else {
        return Err(format!("invalid image audit report on `{page}`: `{raw}`"));
    };
    let (broken_str, stage_str) = rest
        .split_once('|')
        .ok_or_else(|| format!("malformed image audit report on `{page}`: `{raw}`"))?;
    let broken = broken_str
        .parse::<usize>()
        .map_err(|_| format!("invalid broken img count `{broken_str}` on `{page}`"))?;
    let stage_imgs = stage_str
        .parse::<usize>()
        .map_err(|_| format!("invalid closed stage img count `{stage_str}` on `{page}`"))?;
    if broken > 0 {
        return Err(format!(
            "found {broken} broken or empty-src `<img>` element(s) on `{page}`"
        ));
    }
    if stage_imgs > 0 {
        return Err(format!(
            "found {stage_imgs} `<img>` element(s) mounted inside closed `.uirapia-zoom-stage` on `{page}`"
        ));
    }
    Ok(())
}

fn run_cdp_audit(cdp_port: u16, base_url: &str, svg_assets: &[String]) -> Result<(), String> {
    let targets_json = http_get_localhost(cdp_port, "/json/list")?;
    let ws_url = parse_cdp_page_ws_url(&targets_json)?;
    let mut cdp = CdpClient::connect(&ws_url)?;
    let _ = cdp.call("Page.enable", "{}")?;
    let _ = cdp.call("Runtime.enable", "{}")?;

    // 1. Responsive reflow (320..=1440px)
    for page in REFLOW_PAGES {
        let _ = cdp.call(
            "Emulation.setDeviceMetricsOverride",
            r#"{"width":320,"height":900,"deviceScaleFactor":1,"mobile":true}"#,
        )?;
        cdp.navigate_and_wait(&format!("{base_url}{page}"))?;
        for &width in REFLOW_WIDTHS {
            let mobile = width < 768;
            let params = format!(
                r#"{{"width":{width},"height":900,"deviceScaleFactor":1,"mobile":{mobile}}}"#
            );
            let _ = cdp.call("Emulation.setDeviceMetricsOverride", &params)?;
            let raw = cdp.eval_string(REFLOW_EXPR, true)?;
            evaluate_reflow_report(page, width, &raw)?;
        }
    }

    // 2. Zero-JS workflow panel visibility
    let _ = cdp.call(
        "Emulation.setDeviceMetricsOverride",
        r#"{"width":1280,"height":900,"deviceScaleFactor":1,"mobile":false}"#,
    )?;
    let _ = cdp.call("Emulation.setScriptExecutionDisabled", r#"{"value":true}"#)?;
    let panel_check = (|| -> Result<(), String> {
        cdp.navigate_and_wait(&format!("{base_url}/"))?;
        let raw = cdp.eval_string(ZERO_JS_EXPR, false)?;
        evaluate_zero_js_panels_report(&raw)
    })();
    let _ = cdp.call("Emulation.setScriptExecutionDisabled", r#"{"value":false}"#);
    panel_check?;

    // 3. Rendered SVG <text> bounding-box non-overlap
    let mut svg_targets: Vec<(&str, bool)> =
        svg_assets.iter().map(|u| (u.as_str(), true)).collect();
    for page in INLINE_SVG_PAGES {
        svg_targets.push((page, true));
    }
    for (path, require_text) in svg_targets {
        cdp.navigate_and_wait(&format!("{base_url}{path}"))?;
        let raw = cdp.eval_string(SVG_EXPR, true)?;
        evaluate_svg_overlap_report(path, &raw, require_text)?;
        if INLINE_SVG_PAGES.contains(&path) {
            let img_raw = cdp.eval_string(BROKEN_IMG_EXPR, true)?;
            evaluate_broken_img_report(path, &img_raw)?;
        }
    }

    // 4. mdBook diagram lightbox fullscreen, shortcut isolation, Escape, and Close button
    for &(width, height) in LIGHTBOX_VIEWPORTS {
        let params = format!(
            r#"{{"width":{width},"height":{height},"deviceScaleFactor":1,"mobile":false}}"#
        );
        let _ = cdp.call("Emulation.setDeviceMetricsOverride", &params)?;
        cdp.navigate_and_wait(&format!("{base_url}{LIGHTBOX_PAGE}"))?;
        let open_raw = cdp.eval_string(LIGHTBOX_OPEN_EXPR, true)?;
        evaluate_lightbox_open_report(LIGHTBOX_PAGE, width, height, &open_raw)?;

        if (width, height) == (1920, 1080) {
            dispatch_key(&mut cdp, "/", "Slash", 191)?;
            dispatch_key(&mut cdp, "ArrowRight", "ArrowRight", 39)?;
            let keys_raw = cdp.eval_string(LIGHTBOX_SHORTCUTS_EXPR, true)?;
            evaluate_lightbox_shortcuts_report(LIGHTBOX_PAGE, &keys_raw)?;

            dispatch_key(&mut cdp, "Escape", "Escape", 27)?;
            let esc_raw = cdp.eval_string(LIGHTBOX_STATE_EXPR, false)?;
            evaluate_lightbox_closed_report("Escape", &esc_raw)?;

            let reopen_raw = cdp.eval_string(LIGHTBOX_OPEN_EXPR, true)?;
            evaluate_lightbox_open_report(LIGHTBOX_PAGE, width, height, &reopen_raw)?;

            let btn_raw = cdp.eval_string(LIGHTBOX_CLICK_CLOSE_EXPR, false)?;
            evaluate_lightbox_closed_report("Close button", &btn_raw)?;

            let after_close_raw = cdp.eval_string(BROKEN_IMG_EXPR, true)?;
            evaluate_broken_img_report(LIGHTBOX_PAGE, &after_close_raw)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        LIGHTBOX_PAGE, StaticSiteServer, base64_encode, encode_ws_client_frame,
        evaluate_broken_img_report, evaluate_lightbox_closed_report, evaluate_lightbox_open_report,
        evaluate_lightbox_shortcuts_report, evaluate_reflow_report, evaluate_svg_overlap_report,
        evaluate_zero_js_panels_report, extract_json_id_field, extract_json_string_field,
        http_get_localhost, parse_cdp_page_ws_url, parse_devtools_port_from_stderr, run_cdp_audit,
        ws_accept_key,
    };
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempCleanup(PathBuf);
    impl Drop for TempCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mk_tmp(prefix: &str) -> Result<PathBuf, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        Ok(dir)
    }

    fn encode_ws_server_text(payload: &str) -> Vec<u8> {
        let bytes = payload.as_bytes();
        let mut frame = vec![0x81];
        if bytes.len() < 126 {
            frame.push(u8::try_from(bytes.len()).unwrap_or(0));
        } else {
            frame.push(126);
            frame.extend_from_slice(&(u16::try_from(bytes.len()).unwrap_or(0)).to_be_bytes());
        }
        frame.extend_from_slice(bytes);
        frame
    }

    fn read_masked_client_frame(stream: &mut TcpStream) -> Option<String> {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).ok()?;
        let short_len = usize::from(hdr[1] & 0x7f);
        let len = if short_len == 126 {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).ok()?;
            usize::from(u16::from_be_bytes(ext))
        } else {
            short_len
        };
        let mut mask = [0u8; 4];
        stream.read_exact(&mut mask).ok()?;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).ok()?;
        for (idx, byte) in body.iter_mut().enumerate() {
            *byte ^= mask.get(idx % 4).copied().unwrap_or(0);
        }
        String::from_utf8(body).ok()
    }

    fn spawn_mock_cdp_server(overflow_once: bool) -> Result<(u16, thread::JoinHandle<()>), String> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let handle = thread::spawn(move || {
            for idx in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let Ok(read_n) = stream.read(&mut buf) else {
                    return;
                };
                let req = String::from_utf8_lossy(buf.get(..read_n).unwrap_or(&[]));
                if idx == 0 {
                    let body = format!(
                        r#"[{{"type":"page","webSocketDebuggerUrl":"ws://127.0.0.1:{port}/devtools/page/1"}}]"#
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                } else {
                    let key = req
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("sec-websocket-key")
                                .then(|| v.trim())
                        })
                        .unwrap_or("");
                    let accept = ws_accept_key(key);
                    let upgrade = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    let _ = stream.write_all(upgrade.as_bytes());
                    while let Some(msg) = read_masked_client_frame(&mut stream) {
                        let Some(req_id) = extract_json_id_field(&msg) else {
                            continue;
                        };
                        let value = if msg.contains("document.readyState") {
                            "complete"
                        } else if msg.contains("LIGHTBOX_OPEN|") {
                            "LIGHTBOX_OPEN|true|1920|1080|1920|1080|990|990|1888|1888"
                        } else if msg.contains("LIGHTBOX_KEYS|") {
                            "LIGHTBOX_KEYS|true|true|/docs/explanation/benchmarks-and-comparison.html"
                        } else if msg.contains("LIGHTBOX_STATE|") {
                            "LIGHTBOX_STATE|false"
                        } else if msg.contains("scrollWidth") {
                            if overflow_once { "362|320" } else { "320|320" }
                        } else if msg.contains("tabpanel") {
                            "p1|200|visible|block\np2|200|visible|block\np3|200|visible|block\np4|200|visible|block"
                        } else if msg.contains("OVERLAP|") {
                            "SUMMARY|2|8"
                        } else if msg.contains("IMG_AUDIT|") {
                            "IMG_AUDIT|0|0"
                        } else {
                            "ok"
                        };
                        let val_json = super::json_quote(value);
                        let reply = format!(
                            r#"{{"id":{req_id},"result":{{"result":{{"value":{val_json}}}}}}}"#
                        );
                        let _ = stream.write_all(&encode_ws_server_text(&reply));
                    }
                }
            }
        });
        Ok((port, handle))
    }

    #[test]
    fn rfc6455_accept_key_and_frame_encoding_match_spec() {
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let small = encode_ws_client_frame(0x1, b"hi", [1, 2, 3, 4]);
        assert_eq!(small.first().copied(), Some(0x81));
        assert_eq!(small.get(1).copied(), Some(0x82));
        let medium = encode_ws_client_frame(0x1, &[b'a'; 200], [0; 4]);
        assert_eq!(medium.get(1).copied(), Some(0x80 | 0x7e));
    }

    #[test]
    fn json_and_report_evaluators_handle_pass_and_failure_cases() -> Result<(), String> {
        assert_eq!(
            parse_devtools_port_from_stderr(
                "DevTools listening on ws://127.0.0.1:41234/devtools/browser/abc"
            ),
            Some(41234)
        );
        assert_eq!(
            extract_json_string_field(r#"{"value":"a\n\"b\"\\c\u003c"}"#, "value").as_deref(),
            Some("a\n\"b\"\\c<")
        );
        assert_eq!(
            parse_cdp_page_ws_url(
                r#"[{"type":"iframe","webSocketDebuggerUrl":"ws://127.0.0.1:1/i"},{"type":"page","webSocketDebuggerUrl":"ws://127.0.0.1:2/p"}]"#
            )?,
            "ws://127.0.0.1:2/p"
        );
        assert!(parse_cdp_page_ws_url(r#"[{"type":"worker"}]"#).is_err());

        evaluate_reflow_report("/", 320, "320|320")?;
        assert!(evaluate_reflow_report("/", 320, "362|320").is_err());
        evaluate_zero_js_panels_report(
            "a|120|visible|block\nb|120|visible|block\nc|120|visible|block\nd|120|visible|block",
        )?;
        assert!(
            evaluate_zero_js_panels_report(
                "a|1|hidden|block\nb|120|visible|block\nc|120|visible|block\nd|120|visible|block"
            )
            .is_err()
        );
        assert!(evaluate_zero_js_panels_report("a|120|visible|block").is_err());
        evaluate_svg_overlap_report("/chart.svg", "SUMMARY|1|12", true)?;
        assert!(evaluate_svg_overlap_report("/chart.svg", "SUMMARY|0|0", true).is_err());
        assert!(evaluate_svg_overlap_report("/chart.svg", "SUMMARY|1|0", true).is_err());
        assert!(
            evaluate_svg_overlap_report(
                "/chart.svg",
                "SUMMARY|1|2\nOVERLAP|20x8|1 GB|1.25 GB",
                true
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn lightbox_report_evaluators_handle_pass_and_failure_cases() -> Result<(), String> {
        evaluate_lightbox_open_report(
            LIGHTBOX_PAGE,
            1920,
            1080,
            "LIGHTBOX_OPEN|true|1920|1080|1920|1080|990|990|1888|1888",
        )?;
        assert!(
            evaluate_lightbox_open_report(LIGHTBOX_PAGE, 1920, 1080, "LIGHTBOX_OPEN|missing")
                .is_err()
        );
        assert!(
            evaluate_lightbox_open_report(
                LIGHTBOX_PAGE,
                1920,
                1080,
                "LIGHTBOX_OPEN|false|1920|1080|1920|1080|990|990|1888|1888"
            )
            .is_err()
        );
        assert!(
            evaluate_lightbox_open_report(
                LIGHTBOX_PAGE,
                1920,
                1080,
                "LIGHTBOX_OPEN|true|1122|711|1920|1080|628|628|1120|1120"
            )
            .err()
            .is_some_and(|e| e.contains("not fullscreen"))
        );
        assert!(
            evaluate_lightbox_open_report(
                LIGHTBOX_PAGE,
                1280,
                720,
                "LIGHTBOX_OPEN|true|1280|720|1280|720|620|581|1280|1280"
            )
            .err()
            .is_some_and(|e| e.contains("overflows in 100% Fit"))
        );
        assert!(
            evaluate_lightbox_open_report(
                LIGHTBOX_PAGE,
                1280,
                720,
                "LIGHTBOX_OPEN|true|1280|720|1280|720|581|581|1300|1280"
            )
            .err()
            .is_some_and(|e| e.contains("overflows in 100% Fit"))
        );

        evaluate_lightbox_shortcuts_report(
            LIGHTBOX_PAGE,
            &format!("LIGHTBOX_KEYS|true|true|{LIGHTBOX_PAGE}"),
        )?;
        assert!(
            evaluate_lightbox_shortcuts_report(
                LIGHTBOX_PAGE,
                &format!("LIGHTBOX_KEYS|false|true|{LIGHTBOX_PAGE}")
            )
            .is_err()
        );
        assert!(
            evaluate_lightbox_shortcuts_report(
                LIGHTBOX_PAGE,
                &format!("LIGHTBOX_KEYS|true|false|{LIGHTBOX_PAGE}")
            )
            .err()
            .is_some_and(|e| e.contains("search shortcut"))
        );
        assert!(
            evaluate_lightbox_shortcuts_report(
                LIGHTBOX_PAGE,
                "LIGHTBOX_KEYS|true|true|/docs/other.html"
            )
            .err()
            .is_some_and(|e| e.contains("ArrowRight"))
        );

        evaluate_lightbox_closed_report("Escape", "LIGHTBOX_STATE|false")?;
        assert!(
            evaluate_lightbox_closed_report("Escape", "LIGHTBOX_STATE|true")
                .err()
                .is_some_and(|e| e.contains("Escape"))
        );
        assert!(
            evaluate_lightbox_closed_report("Close button", "LIGHTBOX_STATE|true")
                .err()
                .is_some_and(|e| e.contains("Close button"))
        );
        evaluate_broken_img_report(LIGHTBOX_PAGE, "IMG_AUDIT|0|0")?;
        assert!(
            evaluate_broken_img_report(LIGHTBOX_PAGE, "IMG_AUDIT|1|0")
                .err()
                .is_some_and(|e| e.contains("broken or empty-src"))
        );
        assert!(
            evaluate_broken_img_report(LIGHTBOX_PAGE, "IMG_AUDIT|0|1")
                .err()
                .is_some_and(|e| e.contains("closed `.uirapia-zoom-stage`"))
        );
        assert!(evaluate_broken_img_report(LIGHTBOX_PAGE, "BAD").is_err());
        Ok(())
    }

    #[test]
    fn static_site_server_serves_files_uirapia_prefix_and_blocks_traversal() -> Result<(), String> {
        let dir = mk_tmp("uirapia-site-srv")?;
        let _cleanup = TempCleanup(dir.clone());
        fs::create_dir_all(dir.join("styles")).map_err(|e| e.to_string())?;
        fs::write(dir.join("index.html"), "<h1>Home</h1>").map_err(|e| e.to_string())?;
        fs::write(dir.join("styles/main.css"), "body{}").map_err(|e| e.to_string())?;
        let srv = StaticSiteServer::start(&dir)?;
        assert!(http_get_localhost(srv.port, "/")?.contains("Home"));
        assert!(http_get_localhost(srv.port, "/uirapia/styles/main.css")?.contains("body{}"));
        assert!(http_get_localhost(srv.port, "/missing.html")?.contains("not found"));
        assert!(http_get_localhost(srv.port, "/../etc/passwd")?.contains("forbidden"));
        Ok(())
    }

    #[test]
    fn run_cdp_audit_exercises_mock_cdp_pass_and_overflow_failure() -> Result<(), String> {
        let (ok_port, ok_handle) = spawn_mock_cdp_server(false)?;
        run_cdp_audit(
            ok_port,
            "http://127.0.0.1:9999",
            &["/docs/assets/a.svg".to_string()],
        )?;
        let _ = ok_handle.join();

        let (bad_port, bad_handle) = spawn_mock_cdp_server(true)?;
        assert!(
            run_cdp_audit(bad_port, "http://127.0.0.1:9999", &[])
                .err()
                .is_some_and(|e| e.contains("horizontal overflow"))
        );
        let _ = bad_handle.join();
        Ok(())
    }

    #[test]
    fn serve_static_file_returns_500_on_read_error_and_parse_json_handles_surrogates()
    -> Result<(), String> {
        let dir = mk_tmp("uirapia-site-srv-500")?;
        let _cleanup = TempCleanup(dir.clone());
        let ok_file = dir.join("ok.txt");
        fs::write(&ok_file, b"hello").map_err(|e| e.to_string())?;
        let unreadable_dir = dir.join("is-a-dir");
        fs::create_dir_all(&unreadable_dir).map_err(|e| e.to_string())?;

        let capture = |path: &std::path::Path, send_body: bool| -> Result<String, String> {
            let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| e.to_string())?;
            let addr = listener.local_addr().map_err(|e| e.to_string())?;
            let mut client = TcpStream::connect(addr).map_err(|e| e.to_string())?;
            let (mut server, _) = listener.accept().map_err(|e| e.to_string())?;
            super::serve_static_file(&mut server, path, send_body).map_err(|e| e.to_string())?;
            drop(server);
            let mut raw = String::new();
            client.read_to_string(&mut raw).map_err(|e| e.to_string())?;
            Ok(raw)
        };

        let ok_resp = capture(&ok_file, true)?;
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK\r\n") && ok_resp.ends_with("hello"));
        let err_get = capture(&unreadable_dir, true)?;
        assert!(
            err_get.starts_with("HTTP/1.1 500 Internal Server Error\r\n")
                && err_get.ends_with("internal server error")
        );
        let err_head = capture(&unreadable_dir, false)?;
        assert!(
            err_head.starts_with("HTTP/1.1 500 Internal Server Error\r\n")
                && err_head.ends_with("\r\n\r\n")
        );

        assert_eq!(
            super::parse_json_escaped_string(br#""\uD83D\uDE80""#, 0).map(|(s, _)| s),
            Some("🚀".to_string())
        );
        assert_eq!(
            super::parse_json_escaped_string(br#""\u00E9""#, 0).map(|(s, _)| s),
            Some("é".to_string())
        );
        for bad in [
            br#""\uD83D""#.as_slice(),
            br#""\uD83D\u0041""#.as_slice(),
            br#""\uDE80""#.as_slice(),
            br#""\uD83Dx""#.as_slice(),
        ] {
            assert_eq!(super::parse_json_escaped_string(bad, 0), None);
        }
        Ok(())
    }
}
