// SPDX-FileCopyrightText: 2026 Lx8 Labs (Alexei Ferreira)
// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]

pub mod bounded_rsi;
pub mod rules;
pub mod sanitize;
pub mod sarif;
pub mod scanner;
pub mod self_test;

#[cfg(target_arch = "wasm32")]
pub mod wasm;
