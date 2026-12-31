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

    // 2. Strip invisible Unicode traps line-by-line while preserving exact line endings.
    let mut line_idx = 0usize;
    for chunk in after_ansi.split_inclusive('\n') {
        line_idx += 1;
        let zw_on_line = chunk
            .chars()
            .enumerate()
            .filter(|&(cidx, ch)| {
                let cp = ch as u32;
                matches!(cp, 0x200B | 0x200C | 0x2060 | 0x00AD)
                    || (cp == 0xFEFF && !(line_idx == 1 && cidx == 0))
            })
            .count();
        let vs_on_line = chunk
            .chars()
            .filter(|&ch| {
                let cp = ch as u32;
                (0xFE00..=0xFE0F).contains(&cp) || (0xE0100..=0xE01EF).contains(&cp)
            })
            .count();

        let strip_zw = zw_on_line >= 3;
        let strip_vs = vs_on_line >= 4;

        for (cidx, ch) in chunk.chars().enumerate() {
            let cp = ch as u32;
            if (0xE0000..=0xE007F).contains(&cp) {
                rep.tags_stripped += 1;
                continue;
            }
            if matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069 | 0x061C) {
                rep.bidi_stripped += 1;
                continue;
            }
            if strip_vs && ((0xFE00..=0xFE0F).contains(&cp) || (0xE0100..=0xE01EF).contains(&cp)) {
                rep.variation_selectors_stripped += 1;
                continue;
            }
            if strip_zw
                && (matches!(cp, 0x200B | 0x200C | 0x2060 | 0x00AD)
                    || (cp == 0xFEFF && !(line_idx == 1 && cidx == 0)))
            {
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
