// SPDX-License-Identifier: Apache-2.0

#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use uirapia_sarif::{
    parse_cyclonedx_json, parse_openvex_json, parse_sarif_json, sarif_to_findings,
};

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 * 1024 {
        return;
    }
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(log) = parse_sarif_json(raw) {
        let _ = sarif_to_findings(&log);
    }
    let _ = parse_cyclonedx_json(raw);
    let _ = parse_openvex_json(raw);
});
