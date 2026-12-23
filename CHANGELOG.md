# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 1.0.0 - 2026-12-23

First public release. The Worker code is unchanged from the version that has
been running in production since 2026-12-14; only its indentation changed.

### Added

- Proxy for the WKD advanced and direct methods (`hu/<hash>` and `policy`)
  to Proton Mail at `api.protonmail.ch`, keeping the query string and adding
  `Access-Control-Allow-Origin: *`.
- `openpgpkey.<domain>/<local-part>.asc`, which returns the key as an
  ASCII-armored block with a CRC-24 checksum, or 404 if there is no key.
- `DOMAINS` environment variable listing the domains to serve; anything
  else returns 404. Only `GET` and `HEAD` are allowed, other methods get 405.
- `wrangler.jsonc` with `workers.dev` and preview URLs disabled and
  `keep_vars` enabled, so routes and variables stay managed in the dashboard.
- Unit tests (Node's built-in test runner), a lint script, `.editorconfig`
  and documentation.

### Changed

- Source indentation converted from two spaces to tabs.

### Notes

- A version of this Worker was in use by 2026-12-10, but its code and history
  are not documented.
