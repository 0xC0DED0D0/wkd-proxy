# Changelog

All notable changes to the `wkd-proxy` Worker are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
from 1.0.0 onwards. Earlier iterations are numbered retroactively as drafts.

## [1.4.1] - 2026-12-25

### Added

- README section `Web Analytics`. It explains when the `openpgpkey` host
  can appear in Cloudflare Web Analytics and how to turn RUM off for
  that host with a Configuration Rule.

There are no code changes. No action is needed when upgrading.

## [1.4.0] - 2026-12-23

### Added

- When `LOG_LOOKUPS` is `true`, each lookup line also includes
  `user_agent`, approximate location (`geo`: country, region, city,
  timezone) and network details (`network`: ASN, organization, colo,
  HTTP protocol, TLS version). IP addresses are not logged.

### Removed

- The README section about connecting the repository to an existing
  Worker was removed.

### Upgrade

- If `LOG_LOOKUPS` is already `true`, upgrading starts logging the new
  fields. Turn it off first if you do not want that. Everyone else needs
  no action.

## [1.3.2] - 2026-12-23

### Fixed

- WKD responses now send only `Content-Type` when Proton sent one,
  `Access-Control-Allow-Origin: *`, `Cache-Control`, and `Retry-After`
  when Proton sent it. Previously the Worker forwarded every Proton
  response header, including `Strict-Transport-Security`,
  `Content-Security-Policy`, `Expect-CT`,
  `Public-Key-Pins-Report-Only`, `Referrer-Policy`, `X-PM-Date`,
  `Access`, `Content-Disposition` and other Proton headers. Proton also
  sends `Set-Cookie` to the Worker. Those cookies were not observed in
  responses from deployed copies.

### Changed

- The README now says that internationalized domains must be entered in
  `DOMAINS` in Punycode (`xn--`) form.

### Notes

- No action is needed when upgrading.

## [1.3.1] - 2026-12-23

### Changed

- The README section on logs is easier to read. No code changes.

## [1.3.0] - 2026-12-23

### Added

- Lookup lines now include `level` (`info`) and a short `message`, so they
  can be filtered in Workers Logs.

### Changed

- Lookup lines are written with `console.info` instead of `console.log`.
  Responses are unchanged.

### Fixed

- The README now separates what the Worker writes from the request method,
  URL, path and Ray ID that Cloudflare adds to a stored console line.

## [1.2.0] - 2026-12-23

### Added

- Optional `LOG_LOOKUPS` variable. When it is `true`, each WKD or `.asc`
  key lookup writes one structured `console.log` line. It is off unless
  set. `DOMAINS` is still required.

### Changed

- Per-request invocation logs and traces are now off by default.
  `observability.logs.invocation_logs` is `false` and
  `observability.traces.enabled` is `false`. Workers Logs, custom console
  lines, Issues and `redact_query_string` stay on. To turn invocation logs
  or traces back on, change those settings in `wrangler.jsonc` and deploy,
  or turn them on in the dashboard until the next deploy.
- Response status, headers and body are unchanged from 1.1.4.

### Notes

- No action is needed when upgrading.

## [1.1.4] - 2026-12-23

### Added

- Deploy to Cloudflare button in the README. Behaviour is unchanged.

### Removed

- The outdated upgrade note in the README.

## [1.1.3] - 2026-12-23

### Added

- SPDX license identifier in `src/index.js` and acknowledgements in the
  README. Behaviour is unchanged.

### Changed

- The licence is now 0BSD instead of CC0 1.0. Versions up to and including
  1.1.2 were released under CC0 1.0.

## [1.1.2] - 2026-12-23

### Changed

- On the WKD paths, only the first `l` parameter is forwarded, copied as
  received. Other query parameters are dropped. `policy` is requested with
  no query string. The path is lowercased before the upstream URL is built.
- On `.asc`, only an upstream 404 or an empty 200 returns "Key not found".
  Every other non-2xx status returns 502. A 200 whose body is not an
  OpenPGP public key also returns 502.
- Both upstream fetches time out after 10 seconds.
- Successful WKD answers are sent with `Cache-Control: public, max-age=3600`.
  WKD 404 answers are sent with `Cache-Control: public, max-age=300`.

### Added

- Each 502 that the Worker creates writes one log line with a short reason
  and, when present, the upstream status. Console messages never include
  the request URL, the upstream URL, the local part, `l` or the hash.

## [1.1.1] - 2026-12-23

### Changed

- The `.asc` route accepts ASCII RFC 5322 dot-atom local parts only.

### Removed

- Non-ASCII `.asc` local parts. Those requests return 404 and are not sent
  to Proton.

### Fixed

- Leading dots, trailing dots and consecutive dots in `.asc` local parts
  return 404.

## [1.1.0] - 2026-12-23

No action is needed when upgrading from 1.0.2.

### Added

- `observability.redact_query_string` in `wrangler.jsonc`, so `?l=` is not
  stored in logs and traces next to the visitor IP address.
- `Access-Control-Allow-Origin: *` on responses the Worker creates itself
  (404, 405, 502 and "Key not found").
- `.asc` accepts RFC 5322 `atext` plus `.`, and non-ASCII local parts.
  The path segment is percent-decoded once as UTF-8.

### Changed

- Upstream failures return 502 with `Cache-Control: no-store` instead of
  looking like a missing key: a thrown fetch, a failed `.asc` body read,
  Proton status 500 or higher, and for `.asc` also HTTP 429.
- The WKD hash lowercases only ASCII `A-Z`. Non-ASCII characters are left
  unchanged, matching the WKD draft.
- Successful upstream responses stay cached for 3600 seconds, 404 for 300
  seconds, and 429 or 5xx are not cached (`cf.cacheTtlByStatus` with
  `cacheEverything`).
- `engines.node` is `>=22.19.0`, matching Wrangler 4.177.0.

## [1.0.2] - 2026-12-23

### Fixed

- 405 responses now include `Allow: GET, HEAD`.
- An empty 200 from Proton on the `.asc` route returns 404 "Key not found"
  instead of 500.
- On the `.asc` route, the WKD hash is still computed from the lowercased
  local part, but `l` is sent as written in the URL, percent-encoded.

## [1.0.1] - 2026-12-23

### Added

- `observability` settings in `wrangler.jsonc`: logs, traces and Issues.

## [1.0.0] - 2026-12-23

First public release. The Worker code dates from 2026-11-25 and is unchanged
apart from its indentation.

### Added

- ASCII-armored public keys at `https://openpgpkey.<domain>/<local-part>.asc`,
  e.g. for the `Encryption:` field in `security.txt`.
  - Fetched from Proton's WKD and converted on request, so key changes are
    picked up automatically (cached for up to 1 hour at each caching layer).
  - Served as `text/plain`, with 64-character lines and a CRC-24 checksum
    for compatibility with older GnuPG versions.
  - Returns 404 if the key cannot be retrieved from Proton.
- Built-in WKD hash calculation (SHA-1, z-base-32) for `.asc` lookups.
- `wrangler.jsonc` with `workers_dev` and `preview_urls` off and `keep_vars` on.
  Routes and variables stay in the Cloudflare dashboard.
- Unit tests, a lint script, `.editorconfig` and documentation.

### Changed

- Source indentation converted from two spaces to tabs.

## [Draft 4] - 2026-11-25

### Added

- WKD direct method: `https://<domain>/.well-known/openpgpkey/...`.
  Requires the additional route `<domain>/.well-known/openpgpkey/*` and a
  proxied DNS record for `<domain>`.

### Changed

- Upstream URLs are now rebuilt in the advanced format, with the domain in the
  path, regardless of which method the client used.

## [Draft 3] - 2026-11-25

### Changed

- The domain allowlist is now read from the `DOMAINS` environment variable
  (comma-separated) instead of being hardcoded. Adding a domain no longer
  requires a code change.
- If `DOMAINS` is missing or empty, all GET and HEAD requests return 404.

## [Draft 2] - 2026-11-25

### Added

- Hardcoded domain allowlist. The hostname must be `openpgpkey.<domain>` and
  match the domain in the path.

### Security

- Only valid WKD paths (`hu/<32-character hash>` and `policy`) are forwarded.
  Together with the allowlist, this prevents use as an open proxy for looking
  up keys on other domains.

## [Draft 1] - 2026-11-25

### Added

- Initial version: proxies WKD advanced method requests from
  `openpgpkey.<domain>` to `api.protonmail.ch`, preserving the `?l=` query
  parameter.
- `Access-Control-Allow-Origin: *` header for web-based clients.
- Upstream caching for 1 hour.

### Security

- Only GET and HEAD are accepted; other methods return 405.
- Visitor headers, including IP address, are not forwarded to Proton.
