# Changelog

All notable changes to `net2rust` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and releases follow **GUAP Policy G10** (`YYYY.MM.DD-<h4 >` Git tags; Cargo SemVer `YYYY.M.D+<h4 >`).

## [Unreleased]

### Added & Changed
- **Compensating `guap/rollback`, Live Route Snapshots & `--rollback-dir <PATH>`**: Implemented `ActionCommand::rollback()` across **9 restorable** mutating actions (`osint.set-dns.apply`, `osint.net-profiles.connect`, `osint.net-profiles.disconnect`, `radio.wifi-profiles.set-order`, `radio.wifi-profiles.toggle-auto`, `radio.wifi-hosted.start`, `radio.wifi-hosted.stop`, `sockets.routes.add`, `sockets.routes.delete`), while the **4 irreversible** actions (`radio.wifi-profiles.delete`, `sockets.ports.close`, `lan.openfiles.close`, `lan.wol.send`) emit `restorable: false` snapshots. Added `--rollback-dir <PATH>` on `net2rust-mcp` (persisting `RollbackSnapshot` JSON receipts with `0700` permissions on Unix), live route pre-change snapshots, `capabilities.experimental.guapRollback = true`, and `-32003` policy precedence before `-32602` JSON Schema validation.
- **Automated Security Scanning & Policy G10 Releases**: Added `.github/workflows/codeql.yml` (CodeQL static analysis for Rust and GitHub Actions), enforced `cargo-deny` (`advisories bans licenses sources`), standardized workspace MSRV to Rust `1.89`, migrated `metadata.json` to unified v2 schema (`68` MCP tools), and aligned `.github/workflows/release.yml` to Policy G10 (`YYYY.MM.DD-<h4 >`) tags with protected `release-approval` environments.

## [0.1.0] - 2026-11-23

### Added
- **Modular 11-Crate Pure-Rust Workspace (Edition 2024, MSRV `1.89`, Apache-2.0)**: `net2rust-core`, `net2rust-sockets`, `net2rust-capture`, `net2rust-lan`, `net2rust-osint`, `net2rust-radio`, `net2rust-report`, `net2rust-mcp`, `net2rust-cli`, `net2rust-win32`, and `net2rust-iced`, built on `guap-kit`.
- **55 Network, Capture, LAN, OSINT & Radio Tools**: Coverage across `-sockets` (13), `-capture` (11), `-lan` (11), `-osint` (10), and `-radio` (10) with deterministic `--offline` fixture/file testing and graceful non-privileged/missing-hardware diagnostics.
- **R4 Safety & Redaction Enforcement**: Zero credential sniffing, zero Wi-Fi plaintext key extraction (`WLAN_PROFILE_GET_PLAINTEXT_KEY` prohibited), zero DLL injection/hooking, and zero retired legacy utilities.
- **Dual Pure-Rust GUIs, CLI, Merkle Reports & Policy-Gated MCP**: `net2rust`, `net2rust-win32` (`winsafe 0.0.29`), `net2rust-iced` (`iced 0.14`), and `net2rust-mcp` (`2024-11-05` JSON-RPC stdio with `PolicyMode` gates).
