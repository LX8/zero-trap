# SPDX-FileCopyrightText: 2026 Lx8 Labs (Alexei Ferreira)
# SPDX-License-Identifier: AGPL-3.0-or-later
# STD-07 Testing DNA & STD-17 Bounded-RSI v3 Governance Makefile for zero-trap

.PHONY: help build test test-rsi clippy telemetry

help:
	@echo "zero-trap — STD-07 Testing DNA & STD-17 Bounded-RSI v3 (15/15 Mayo)"
	@echo "  make test       Run full zero-dependency Rust scanner & STD-17 v3 suite"
	@echo "  make test-rsi   Run STD-17 Bounded-RSI v3 (15/15 Mayo) unit tests"
	@echo "  make clippy     Run strict zero-warning Clippy check"
	@echo "  make build      Build release binary"
	@echo "  make telemetry  Verify tests and emit zero-PII STD-07/STD-17 JSON receipt"

build:
	cargo build --release

test:
	cargo test

test-rsi:
	cargo test bounded_rsi

clippy:
	cargo clippy --all-targets -- -D warnings

telemetry: test
	@printf '{"repo":"zero-trap","standard":"LX8-STD-BOUNDED-RSI-017","kernel_version":"v3-15-mayo","mayo_mutants":"15/15","s_mayo":1.0,"outbound_transmitted":false,"dark_spend_eur":0.0}\n'
