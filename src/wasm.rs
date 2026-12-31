// SPDX-FileCopyrightText: 2026 Lx8 Labs (Alexei Ferreira)
// SPDX-License-Identifier: AGPL-3.0-or-later
// Minimal zero-dependency WebAssembly C-ABI bridge (compiled only for wasm32-unknown-unknown).
// Core scanner, sanitizer, rule engine, SARIF emitter, and Mayo self-test remain 100% #![forbid(unsafe_code)].

use std::cell::RefCell;

use crate::rules::Finding;
use crate::sanitize::{render_sanitize_json, sanitize_text};
use crate::sarif::{render_json, render_rules_json, render_sarif};
use crate::scanner::{scan_text_with_opts, sort_findings, ScanOptions, ScanReport};
use crate::self_test::{render_self_test_json, run_self_test};

thread_local! {
    static INPUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUTPUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[no_mangle]
pub extern "C" fn zt_alloc_input(len: usize) -> *mut u8 {
    let clamped = len.min(2 * 1024 * 1024);
    INPUT_BUF.with(|b| {
        let mut v = b.borrow_mut();
        v.resize(clamped, 0);
        v.as_mut_ptr()
    })
}

#[no_mangle]
pub extern "C" fn zt_output_ptr() -> *const u8 {
    OUTPUT_BUF.with(|b| b.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn zt_output_len() -> usize {
    OUTPUT_BUF.with(|b| b.borrow().len())
}

fn write_output(s: String) -> usize {
    OUTPUT_BUF.with(|b| {
        let mut v = b.borrow_mut();
        *v = s.into_bytes();
        v.len()
    })
}

#[no_mangle]
pub extern "C" fn zt_scan(input_len: usize, mode: u32, respect_ignore: u32) -> usize {
    let raw = INPUT_BUF.with(|b| {
        let v = b.borrow();
        let n = input_len.min(v.len());
        String::from_utf8_lossy(&v[..n]).into_owned()
    });
    let (fname, body) = match raw.split_once('\n') {
        Some((f, b)) => (f.trim(), b),
        None => ("SKILL.md", raw.as_str()),
    };
    let name = if fname.is_empty() { "SKILL.md" } else { fname };
    let mut findings = Vec::<Finding>::new();
    let suppressed_count = scan_text_with_opts(
        name,
        body,
        ScanOptions {
            respect_ignore: respect_ignore != 0,
        },
        &mut findings,
    );
    sort_findings(&mut findings);
    let rep = ScanReport {
        target: name.to_string(),
        files_scanned: 1,
        files_skipped: 0,
        suppressed_count,
        elapsed_ms: 0.0,
        findings,
    };
    let out = if mode == 1 {
        render_sarif(&rep)
    } else {
        render_json(&rep)
    };
    write_output(out)
}

#[no_mangle]
pub extern "C" fn zt_sanitize(input_len: usize) -> usize {
    let raw = INPUT_BUF.with(|b| {
        let v = b.borrow();
        let n = input_len.min(v.len());
        String::from_utf8_lossy(&v[..n]).into_owned()
    });
    let rep = sanitize_text(&raw);
    write_output(render_sanitize_json(&rep))
}

#[no_mangle]
pub extern "C" fn zt_self_test() -> usize {
    let rep = run_self_test();
    write_output(render_self_test_json(&rep))
}

#[no_mangle]
pub extern "C" fn zt_rules() -> usize {
    write_output(render_rules_json())
}
