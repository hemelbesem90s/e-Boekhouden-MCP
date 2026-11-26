# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- Full invoice line-item editing on `update_invoice` (`add_items`, `update_items`, `delete_item_ids`, `delete_item_codes`, `delete_item_indices`, or bulk `items` with `replace_items`) via `PUT /v1/api/factuur/model` + PDF regeneration, with automatic `EX`/`IN` VAT and total recalculation (`bedragExcl`, `btwLaag`, `btwHoog`, `btwHoog21`, `totaal`) and strict `list[int]` delete payload enforcement.
- `get_invoice_items` / `get_invoice_model` helpers and automatic `FactuurItem` ID enrichment (`web_items`) on `get_invoice` when the web session bridge is enabled.
- Persistent domain-aware trusted-device cookie storage (`web_session_cookies` in OS Keyring / `EBOEKHOUDEN_MCP_WEB_SESSION_COOKIES`), persisting `DG`, `LG`, `ISLOGINX`, `L*`, `SVTK`, `EBSRV`, and host-scoped `SRVRID` across logins, whitelists, CLI commands, and server restarts while stripping ephemeral `auth-token` and `ASPSESSIONID*`.
- Biometric Batch Approval Window (TTL session cache via `EBOEKHOUDEN_MCP_BIOMETRIC_TTL_SECONDS`, default 300s) enabling a single Touch ID / Windows Hello prompt for accounting write batches while retaining `confirm=true` validation on every call.
- Async concurrency serialization lock (`mcp_server.biometric_lock`) preventing overlapping biometric prompts when MCP clients dispatch parallel tool calls.
- Autonomous IMAP email polling & IP whitelisting bridge (`eboekhouden_mcp/web_session/email_whitelist.py`) using read-only `BODY.PEEK` to resolve new-IP challenges automatically during headless web session login.
- Host OS User-Agent alignment and optional HTTP/SOCKS5 egress proxy routing (`EBOEKHOUDEN_MCP_WEB_PROXY`).
- CLI flags `--whitelist-ip`, `--auto-whitelist-ip`, and `--set-imap-credentials` in `eboekhouden-mcp`.
- Architecture Decision Record `docs/adr/ADR_0002_Web_Session_IP_Whitelist_Workaround.md`.
- Strict MCP input validation for pagination, invoice lines, and batch requests.
- Rate-limit metadata and one-time expired-session recovery.
- Coverage, type checking, security scanning, CodeQL, and release artifact checks.

### Fixed

- Repeated `"Login vanaf nieuw IP-adres"` confirmation emails in headless web sessions caused by stripped `Cookie` headers on login/whitelist `httpx` clients, missing cross-process Keyring cookie persistence, and host `SRVRID` collisions between `secure.e-boekhouden.nl` and `secure20.e-boekhouden.nl`.
- Async `async_whitelist_ip()` calling synchronous `_handle_whitelist_response`, plus clearing stale `auth_token` before post-whitelist auto-login retries.
- Reverse-charge VAT code detection (`_vat_rate_for_code` matching `VERL_*` as `0%` before numeric substring checks).
- Preserve explicitly supplied VAT amounts on mutation rows.
- Avoid mutable defaults on invoice and mutation response collections.

## 0.2.0 - 2026-07-21

### Added

- Standalone MCP distribution with its bundled e-Boekhouden API client.
- Read-only default tool surface and operator-controlled write tools.
- Explicit write confirmation, tool annotations, API host guarding, and archive
  path allowlisting.
- Setup instructions for common local MCP clients.
