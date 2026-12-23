# wkd-proxy

A small Cloudflare Worker that publishes the OpenPGP keys of your Proton Mail
addresses on your own domain through the Web Key Directory (WKD).

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/0xC0DED0D0/wkd-proxy)

The button copies this repository to your own GitHub or GitLab account and
deploys the Worker to your Cloudflare account with Workers Builds. It does
not set `DOMAINS`, DNS or routes, so continue with step 2 under
[Setup](#setup).

## What WKD is, and why this proxy exists

[Web Key Directory](https://datatracker.ietf.org/doc/draft-koch-openpgp-webkey-service/)
lets mail clients find the public key for an address such as
`alice@example.com` automatically, by fetching it over HTTPS from the domain
in the address. GnuPG, Thunderbird, Proton Mail and many other clients use it.

Proton Mail already serves WKD for every address it hosts, including addresses
on custom domains, but only at `api.protonmail.ch`. A client looking up
`alice@example.com` asks `example.com` or `openpgpkey.example.com`, not
Proton. This Worker runs on your domain and forwards those requests to Proton,
so the keys Proton already has become discoverable under your own domain.

## How it works

The Worker answers three kinds of requests. It forwards them to
`https://api.protonmail.ch/.well-known/openpgpkey/<domain>/...`.

| Method | URL the client asks for |
| --- | --- |
| Advanced | `https://openpgpkey.example.com/.well-known/openpgpkey/example.com/hu/<hash>?l=<local-part>` |
| Direct | `https://example.com/.well-known/openpgpkey/hu/<hash>?l=<local-part>` |
| Armored key (extra) | `https://openpgpkey.example.com/<local-part>.asc` |

- `<hash>` is the WKD hash: ASCII `A-Z` in the local part (the bit before
  `@`) are mapped to lower case, non-ASCII characters are left unchanged,
  then the UTF-8 bytes are hashed with SHA-1 and encoded with z-base-32.
  It is always 32 characters. For `Joe.Doe@Example.ORG` it is
  `iy9q119eutrkn8s1mk4r39qejnbu3n5q`.
- Clients try the advanced method first and fall back to the direct method.
- The `policy` file is proxied for both methods as well:
  `/.well-known/openpgpkey/policy` (direct) and
  `/.well-known/openpgpkey/example.com/policy` (advanced).
- On `hu/<hash>` the Worker lowercases the path and forwards only the first
  `l` parameter, copied as received. A literal `+` stays a plus. Every
  other query parameter is dropped, so extra parameters do not create extra
  cache entries. The `policy` file is requested with no query string. If
  `l` is missing, Proton is asked with no query string and its answer
  (usually 400) is passed through.
- The `.asc` URL is a convenience for people. The Worker percent-decodes
  the path segment once as UTF-8, computes the hash, fetches the binary
  key from Proton with `l` set to the local part as written after decoding
  (percent-encoded), and returns it as an ASCII-armored block (with a
  CRC-24 checksum line, so older GnuPG versions accept it). The `.asc`
  route accepts ASCII local parts only: RFC 5322 `atext`, with single dots
  between them. Anything else gets 404. Non-ASCII local parts are valid in
  internationalized email addresses (SMTPUTF8, RFC 6531 and RFC 6532), but
  there is no known support for such addresses at Proton as of 2026-12-23,
  so they are not accepted here until there is. `+` is a literal plus; `/`
  must be written as `%2F`.
- On the WKD paths, a thrown fetch or an upstream status of 500 or higher
  returns 502. Every other upstream status, including 400, 401, 403, 404
  and 429, is passed through. The body is streamed as Proton sent it.
- On `.asc`, only an upstream 404, or an empty 200, means "Key not found"
  (404). Every other non-2xx status, including 400, 401, 403, 422, 429 and
  5xx, returns 502. After a non-empty 200, the Worker also returns 502
  unless the first byte is an OpenPGP public-key packet header (tag 6).
- Both upstream fetches time out after 10 seconds. A timeout returns 502
  when it happens before the Worker has started the client response. On
  the WKD paths the same timeout can also cut off a body that is already
  streaming; that cannot be turned into a 502.
- Every answer gets `Access-Control-Allow-Origin: *`, so web-based clients
  can fetch keys, including Worker-created 404, 405 and 502 responses.
- Successful WKD and `.asc` answers are cached at Cloudflare's edge for one
  hour and sent with `Cache-Control: public, max-age=3600`. Missing keys
  (404) are cached at the edge for five minutes. On the WKD paths a 404 is
  also sent with `Cache-Control: public, max-age=300`. 429 and 5xx
  responses are not cached. Other passed-through WKD statuses keep
  Proton's `Cache-Control`. After a key change, the edge cache plus the
  browser cache can keep the old key for up to about two hours. A newly
  added address can keep showing 404 for up to about ten minutes on the
  WKD paths.
- Only `GET` and `HEAD` are allowed. Other methods, including `OPTIONS`,
  get 405 with `Allow: GET, HEAD`. Any other path, or a domain that is not
  listed in `DOMAINS`, gets 404.

## Configuration: `DOMAINS` and optional `LOG_LOOKUPS`

The Worker only serves the domains listed in the `DOMAINS` environment
variable, separated by commas. Case and spaces do not matter. `DOMAINS` is
required.

```text
DOMAINS = example.com, example.co.uk
```

`LOG_LOOKUPS` is optional. Only the value `true` (spaces trimmed, case
ignored) turns lookup logging on. Missing, empty or any other value leaves
it off. See [Logs and traces](#logs-and-traces).

```text
LOG_LOOKUPS = true
```

These values are deliberately not in `wrangler.jsonc`. Set them in the
dashboard (**Workers & Pages** > your Worker > **Settings** > **Variables
and Secrets**). `wrangler.jsonc` sets `keep_vars: true`, so deploying from
this repository keeps the values you set there. This also means the same
repository can be deployed to several Cloudflare accounts, each with its
own domains.

## Setup

You need a Cloudflare account with your domain as an active zone, and the
addresses on that domain hosted at Proton Mail.

1. **Deploy the Worker.** Use the Deploy to Cloudflare button at the top of
   this README, connect this repository to a new Worker with Workers Builds
   (see below), or clone it and run:

   ```sh
   npm ci
   npx wrangler deploy
   ```

   The Worker must be called `wkd-proxy`, the `name` in `wrangler.jsonc`.
   On the button's setup page, keep the name `wkd-proxy`.
   `workers.dev` and preview URLs stay off; the Worker is only reachable
   through the routes you add.

2. **Set `DOMAINS`** in **Settings** > **Variables and Secrets**, for example
   `example.com`. Optionally set `LOG_LOOKUPS` to `true` if you want lookup
   lines; leave it unset to keep lookup logging off.

3. **Add DNS for the advanced method.** In the zone's **DNS** settings, add a
   proxied (orange cloud) record for `openpgpkey.example.com`. Routes only run
   on proxied hostnames, and the record must exist before the route works. If
   nothing else serves this name, an `AAAA` record pointing to `100::` is a
   common placeholder. The apex `example.com` normally already has a proxied
   record for your website.

4. **Add the routes.** Go to your Worker > **Settings** > **Domains & Routes**
   > **Add** > **Route**, select the zone and add:

   - `example.com/.well-known/openpgpkey/*` (direct method)
   - `openpgpkey.example.com/*` (advanced method and `.asc`)

   Repeat steps 2 to 4 for each extra domain.

## Verify

```sh
# The policy file, both methods. Expect HTTP 200.
curl -i https://openpgpkey.example.com/.well-known/openpgpkey/example.com/policy
curl -i https://example.com/.well-known/openpgpkey/policy

# Look up a key the way mail clients do.
gpg --auto-key-locate clear,nodefault,wkd --locate-keys alice@example.com

# Or show the WKD URLs GnuPG would use for an address.
gpg-wks-client --print-wkd-url alice@example.com

# The armored key.
curl https://openpgpkey.example.com/alice.asc
```

## Connecting this repository to an existing Worker

If the Worker already runs (for example, created in the dashboard), you can
connect it to this repository without recreating it:

1. **Compare the running code first.** The first build replaces the deployed
   code with `src/index.js` from this repository. Open the Worker's code in the
   dashboard and check that it matches, or that you are happy to replace it.
2. Go to **Workers & Pages** > your Worker > **Settings** > **Builds** >
   **Connect**, pick the repository and set the production branch. No build
   command is needed; the default deploy command `npx wrangler deploy` is
   right. The Worker name in the dashboard must match `name` in
   `wrangler.jsonc`, or the build fails.
3. Connecting alone does not build or deploy anything. The next push to the
   production branch does.
4. If you do not want builds for other branches and pull requests, turn off
   builds for non-production branches in the same **Builds** settings.

Routes, `DOMAINS` and optional `LOG_LOOKUPS` set in the dashboard survive
deploys from this repository, because `wrangler.jsonc` has no routes and
sets `keep_vars`.

## Logs and traces

By default the Worker writes no line for an ordinary lookup. Workers Logs
stay on so that 502 `console.error` lines and optional lookup lines can be
kept. Issues stay on. Invocation logs and traces are off, because they
store the full request path together with the visitor's IP address and
location. `redact_query_string` only removes the query string, so on
`/<local-part>.asc` the name would still be stored, and on the WKD paths
the hash would still be stored. Those settings are in `wrangler.jsonc` and
cannot be controlled by a runtime variable.

Each 502 that the Worker creates writes one `console.error` line with a
short reason and, when there is one, the upstream status code. The reasons
are a failed fetch, a timeout, a failed body read, an unexpected upstream
status, and a response that is not a public key. Caught errors are logged
by name and message, with any URL removed from the message. The text the
Worker itself writes on a 502 line has no request URL, upstream URL, local
part, `l` or hash.

Cloudflare then stores that console line with extra request details. On
stored 1.2.0 lookup lines, with this repository's settings, the stored
rows included the request method, the URL and path without the query
string, and the Ray ID. No IP address, location or User-Agent was seen on
those lines. A stored 502 line is therefore expected to be able to reveal
the name in the path of a `/<local-part>.asc` request, or the hash in the
path of a WKD request, even when `LOG_LOOKUPS` is off. `l` is in the query
string and is not in the stored URL. That consequence is inferred from the
lookup lines; a stored 502 line has not been observed.

To record who is being looked up, set the optional variable `LOG_LOOKUPS`
to `true` in **Settings** > **Variables and Secrets**. That change needs no
redeploy from this repository, and `keep_vars` keeps the value across later
deploys. Turning it on records the addresses being looked up, so turn it
on only when you need it. With it on, each valid `hu/<hash>` or `.asc`
request for a domain in `DOMAINS` writes exactly one `console.info` line,
for `GET` and `HEAD` alike, including 404, 502 and passed-through statuses.
Example:

```json
{"level":"info","message":"WKD lookup alice@example.com: 200","event":"lookup","route":"wkd","address":"alice@example.com","domain":"example.com","status":200}
```

The object has `level` (always `info`), `message`, `event`, `route`
(`wkd` or `asc`), `domain`, `status`, and either `address` or `hash`.
`message` is a short line such as `WKD lookup alice@example.com: 200`,
`ASC lookup alice@example.com: 200`, or, with no usable address,
`WKD lookup hash iy9q119eutrkn8s1mk4r39qejnbu3n5q at example.com: 404`.
`address` is `<local-part>@<domain>` as the client sent it. On `.asc` that
is the decoded local part. On WKD it comes from the first `l`,
percent-decoded once as UTF-8, with a literal `+` kept as plus. If `l` is
missing or empty, cannot be decoded, contains control characters, or is
longer than 64 UTF-8 bytes, the line has `hash` instead. `address` is not
checked against the hash. The object the Worker logs does not include the
IP address, location, User-Agent, other headers, the request URL or the
upstream URL. Cloudflare still adds the request method, the URL and path
without the query string, and the Ray ID to the stored line. Policy
requests, 405 answers, unknown paths, unlisted domains and invalid `.asc`
paths are not logged this way. Cloudflare's Issues docs say an occurrence
includes invocation and request details.

In the dashboard Query Builder you can filter lookup lines with
`$metadata.level` equals `info`, `$metadata.message` includes
`alice@example.com`, or the fields `event`, `route`, `address`, `domain`
and `status`.

Invocation logs and traces can be turned on temporarily in the dashboard
for deeper debugging. They do store IP addresses and paths. The next
deploy resets them to the values in `wrangler.jsonc`. To keep them on,
change `observability.logs.invocation_logs` and
`observability.traces.enabled` in `wrangler.jsonc` and deploy.
`redact_query_string` stays `true` so that query strings are still dropped
if those platform logs are turned back on.

Real-time logs (`wrangler tail` and the dashboard's Live view) are
separate from stored Workers Logs. Cloudflare's docs show that
`wrangler tail` output includes the request URL, method, headers and `cf`
object. Real-time logs do not store Workers Logs.

## Development

Wrangler 4.177.0 needs Node.js 22.19.0 or later.

```sh
npm ci          # install the pinned Wrangler
npm run lint    # syntax, tab indentation, trailing whitespace
npm test        # unit tests with Node's built-in test runner
npx wrangler deploy --dry-run   # check that the Worker bundles
```

To run locally, pass `DOMAINS` on the command line (or put it in a
`.dev.vars` file, which is git-ignored). Add `--var LOG_LOOKUPS:true` if
you want lookup lines. `wrangler dev` rewrites the request host to
`--local-upstream`, so choose the host you want to test:

```sh
npx wrangler dev --var DOMAINS:example.com --local-upstream openpgpkey.example.com
curl -i http://localhost:8787/.well-known/openpgpkey/example.com/policy
```

## Limitations

- **Proton only.** It only works for addresses on domains hosted at Proton
  Mail; every request is forwarded to `api.protonmail.ch`.
- **A key does not prove that an address exists.** In our tests (December
  2026), Proton answered 200 with a key for made-up addresses too. On one
  domain every made-up address got the same key, belonging to a real address
  there, as you would expect with a catch-all. On a second domain, each
  made-up address got its own key with that address as the user ID. The
  Worker passes on whatever Proton returns.
- **`DOMAINS` is required.** If it is empty or missing, every request returns
  404.
- **Wildcard routes and the apex.** A route such as `*.example.com/*` does not
  match `example.com` itself. Add the apex route explicitly.
- **No `X-Content-Type-Options` header.** The Worker does not set it. On
  Cloudflare it can come from the zone's HSTS setting (**SSL/TLS** > **Edge
  Certificates** > HSTS, "No-Sniff" option).
- **Quoted `.asc` local parts are not supported.** A path such as
  `"alice.doe".asc` returns 404. Use the unquoted local part.
- **`submission-address` is not proxied.** The Worker serves key lookup and
  the `policy` file only.

## Acknowledgements

- The proxy was inspired by a [script shared on r/ProtonMail](https://www.reddit.com/r/ProtonMail/comments/1ieh9ha/).
- The `DOMAINS` variable was inspired by the README of [MNPPI/wkd-proxy-worker](https://github.com/MNPPI/wkd-proxy-worker).

## License

[0BSD](LICENSE).
