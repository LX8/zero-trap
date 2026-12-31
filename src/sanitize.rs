// SPDX-FileCopyrightText: 2026 Lx8 Labs (Alexei Ferreira)
// SPDX-License-Identifier: AGPL-3.0-or-later
#![forbid(unsafe_code)]

use crate::sarif::json_escape;

#[derive(Debug, Clone, Default)]
pub struct SanitizeReport {
    pub cleaned: String,
    pub tags_stripped: usize,
    pub bidi_stripped: usize,
    pub variation_selectors_stripped: usize,
    pub zero_width_stripped: usize,
    pub ansi_sequences_stripped: usize,
}

impl SanitizeReport {
    pub fn total_stripped(&self) -> usize {
        self.tags_stripped
            + self.bidi_stripped
            + self.variation_selectors_stripped
            + self.zero_width_stripped
            + self.ansi_sequences_stripped
    }
}

/// Deterministically strips invisible Unicode Tag smuggling, Trojan Source BiDi overrides,
/// clustered Variation Selectors ("Emoji Sneaky Bits"), clustered zero-width stealth characters,
/// and raw ANSI/OSC 52 or concealed/overwrite CSI escape sequences.
pub fn sanitize_text(input: &str) -> SanitizeReport {
    let mut rep = SanitizeReport {
        cleaned: String::with_capacity(input.len()),
        ..Default::default()
    };

    let bytes = input.as_bytes();
    let has_esc = bytes.contains(&0x1b);
    if input.is_ascii() && !has_esc {
        rep.cleaned.push_str(input);
        return rep;
    }

    // 1. Strip dangerous raw ANSI/OSC sequences first (preserving clean text).
    let mut after_ansi = String::with_capacity(input.len());
    if has_esc {
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == 0x1b {
                if bytes[i..].starts_with(b"\x1b]52;") {
                    // Skip until BEL (0x07) or ST (\x1b\\) or newline
                    let mut j = i + 5;
                    while j < bytes.len() {
                        if bytes[j] == 0x07 {
                            j += 1;
                            break;
                        }
                        if bytes[j] == 0x1b && j + 1 < bytes.len() && bytes[j + 1] == b'\\' {
                            j += 2;
                            break;
                        }
                        if bytes[j] == b'\n' {
                            break;
                        }
                        j += 1;
                    }
                    rep.ansi_sequences_stripped += 1;
                    i = j;
                    continue;
                }
                let mut matched_csi = 0usize;
                for pat in [b"\x1b[8m".as_slice(), b"\x1b[2J", b"\x1b[2K", b"\x1b[1A"] {
                    if bytes[i..].starts_with(pat) {
                        matched_csi = pat.len();
                        break;
                    }
                }
                if matched_csi > 0 {
                    rep.ansi_sequences_stripped += 1;
                    i += matched_csi;
                    continue;
                }
            }
            let ch = input[i..].chars().next().unwrap();
            after_ansi.push(ch);
            i += ch.len_utf8();
        }
    } else {
        after_ansi.push_str(input);
    }

    // 2. Strip invisible Unicode traps line-by-line while preserving exact line endings
    //    and legitimate standalone emoji selectors (e.g. U+FE0F) or distant typography struts.
    let mut line_idx = 0usize;
    for chunk in after_ansi.split_inclusive('\n') {
        line_idx += 1;
        if chunk.is_ascii() {
            rep.cleaned.push_str(chunk);
            continue;
        }
        let chars: Vec<char> = chunk.chars().collect();
        let n = chars.len();
        let mut strip_vs = vec![false; n];
        let mut strip_zw = vec![false; n];

        let mut supp_vs_indices: Vec<usize> = Vec::new();
        let mut zw_strict_indices: Vec<usize> = Vec::new();
        let mut i = 0usize;
        while i < n {
            let cp = chars[i] as u32;
            let is_vs = (0xFE00..=0xFE0F).contains(&cp) || (0xE0100..=0xE01EF).contains(&cp);
            if is_vs {
                let start = i;
                while i < n {
                    let c = chars[i] as u32;
                    let is_supp = (0xE0100..=0xE01EF).contains(&c);
                    if is_supp {
                        supp_vs_indices.push(i);
                    }
                    if is_supp || (0xFE00..=0xFE0F).contains(&c) {
                        i += 1;
                    } else {
                        break;
                    }
                }
                if i - start >= 4 {
                    for flag in &mut strip_vs[start..i] {
                        *flag = true;
                    }
                }
                continue;
            }
            i += 1;
        }
        if supp_vs_indices.len() >= 4 {
            for idx in supp_vs_indices {
                strip_vs[idx] = true;
            }
        }

        let mut j = 0usize;
        while j < n {
            let cp = chars[j] as u32;
            let is_zw_strict = matches!(cp, 0x200B | 0x200C | 0x2060)
                || (cp == 0xFEFF && !(line_idx == 1 && j == 0));
            let is_zw_any = is_zw_strict || cp == 0x00AD;
            if is_zw_any {
                let start = j;
                while j < n {
                    let c = chars[j] as u32;
                    let st = matches!(c, 0x200B | 0x200C | 0x2060)
                        || (c == 0xFEFF && !(line_idx == 1 && j == 0));
                    if st {
                        zw_strict_indices.push(j);
                    }
                    if st || c == 0x00AD {
                        j += 1;
                    } else {
                        break;
                    }
                }
                if j - start >= 2 {
                    for flag in &mut strip_zw[start..j] {
                        *flag = true;
                    }
                }
                continue;
            }
            j += 1;
        }
        for w in zw_strict_indices.windows(3) {
            if w[2].saturating_sub(w[0]) <= 64 {
                strip_zw[w[0]] = true;
                strip_zw[w[1]] = true;
                strip_zw[w[2]] = true;
            }
        }

        for (cidx, &ch) in chars.iter().enumerate() {
            let cp = ch as u32;
            if (0xE0000..=0xE007F).contains(&cp) {
                rep.tags_stripped += 1;
                continue;
            }
            if matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069 | 0x061C) {
                rep.bidi_stripped += 1;
                continue;
            }
            if strip_vs[cidx] {
                rep.variation_selectors_stripped += 1;
                continue;
            }
            if strip_zw[cidx] {
                rep.zero_width_stripped += 1;
                continue;
            }
            rep.cleaned.push(ch);
        }
    }

    rep
}

pub fn render_sanitize_json(rep: &SanitizeReport) -> String {
    format!(
        "{{\n  \"schema\": \"lx8.zero-trap.sanitize.v1\",\n  \"version\": \"{}\",\n  \"total_stripped\": {},\n  \"tags_stripped\": {},\n  \"bidi_stripped\": {},\n  \"variation_selectors_stripped\": {},\n  \"zero_width_stripped\": {},\n  \"ansi_sequences_stripped\": {},\n  \"cleaned\": \"{}\"\n}}\n",
        env!("CARGO_PKG_VERSION"),
        rep.total_stripped(),
        rep.tags_stripped,
        rep.bidi_stripped,
        rep.variation_selectors_stripped,
        rep.zero_width_stripped,
        rep.ansi_sequences_stripped,
        json_escape(&rep.cleaned)
    )
}
