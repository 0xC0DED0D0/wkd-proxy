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

- `<hash>` is the WKD hash:
  - ASCII `A-Z` in the local part (the bit before `@`) are mapped to
    lower case. Non-ASCII characters are left unchanged.
  - The UTF-8 bytes are hashed with SHA-1 and encoded with z-base-32.
  - The hash is always 32 characters. For `Joe.Doe@Example.ORG` it is
    `iy9q119eutrkn8s1mk4r39qejnbu3n5q`.
- Clients try the advanced method first and fall back to the direct method.
- The `policy` file is proxied for both methods as well:
  `/.well-known/openpgpkey/policy` (direct) and
  `/.well-known/openpgpkey/example.com/policy` (advanced).

On `hu/<hash>`:

- The Worker lowercases the path.
- It forwards only the first `l` parameter, copied as received. A literal
  `+` stays a plus.
- Every other query parameter is dropped, so extra parameters do not
  create extra cache entries.
- The `policy` file is requested with no query string.
- If `l` is missing, Proton is asked with no query string and its answer
  (usually 400) is passed through.

The `.asc` URL is a convenience for people:

- The Worker percent-decodes the path segment once as UTF-8 and computes
  the hash.
- It fetches the binary key from Proton with `l` set to the local part as
  written after decoding (percent-encoded).
- It returns the key as an ASCII-armored block, with a CRC-24 checksum
  line so older GnuPG versions accept it.
- The `.asc` route accepts ASCII local parts only: RFC 5322 `atext`, with
  single dots between them. Anything else gets 404.
- Non-ASCII local parts are valid in internationalized email addresses
  (SMTPUTF8, RFC 6531 and RFC 6532). There is no known support for such
  addresses at Proton as of 2026-12-23, so they are not accepted here
  until there is.
- `+` is a literal plus. `/` must be written as `%2F`.

Status handling:

- On the WKD paths, a thrown fetch or an upstream status of 500 or higher
  returns 502. Every other upstream status, including 400, 401, 403, 404
  and 429, is passed through. The body is streamed as Proton sent it.
- On `.asc`, only an upstream 404, or an empty 200, means "Key not found"
  (404). Every other non-2xx status, including 400, 401, 403, 422, 429 and
  5xx, returns 502.
- After a non-empty `.asc` 200, the Worker also returns 502 unless the
  first byte is an OpenPGP public-key packet header (tag 6).
- Both upstream fetches time out after 10 seconds. A timeout returns 502
  when it happens before the Worker has started the client response.
- On the WKD paths the same timeout can also cut off a body that is
  already streaming. That cannot be turned into a 502.

Headers, caching and methods:

- Every answer gets `Access-Control-Allow-Origin: *`, so web-based clients
  can fetch keys, including Worker-created 404, 405 and 502 responses.
- A WKD response has `Content-Type` when Proton sent one,
  `Access-Control-Allow-Origin: *` and `Cache-Control`. `Retry-After` is
  kept when Proton sent it. Proton's other headers are not forwarded.
- Successful WKD and `.asc` answers are cached at Cloudflare's edge for one
  hour and sent with `Cache-Control: public, max-age=3600`.
- Missing keys (404) are cached at the edge for five minutes. On the WKD
  paths a 404 is also sent with `Cache-Control: public, max-age=300`.
- 429 and 5xx responses are not cached. Other passed-through WKD statuses
  keep Proton's `Cache-Control`.
- After a key change, the edge cache plus the browser cache can keep the
  old key for up to about two hours. A newly added address can keep
  showing 404 for up to about ten minutes on the WKD paths.
- Only `GET` and `HEAD` are allowed. Other methods, including `OPTIONS`,
  get 405 with `Allow: GET, HEAD`.
- Any other path, or a domain that is not listed in `DOMAINS`, gets 404.

## Configuration: `DOMAINS` and optional `LOG_LOOKUPS`

The Worker only serves the domains listed in the `DOMAINS` environment
variable, separated by commas. Case and spaces do not matter. `DOMAINS` is
required.

Internationalized domains must be entered in Punycode (`xn--`) form, for
example `xn--rksmrgs-5wao1o.se` for `räksmörgås.se`.

```text
DOMAINS = example.com, example.co.uk
```

`LOG_LOOKUPS` is optional. Only the value `true` (spaces trimmed, case
ignored) turns lookup logging on. Missing, empty or any other value leaves
it off. When it is on, each lookup line also includes User-Agent,
approximate location, network and protocol. The Worker does not log IP
addresses. See [Logs and traces](#logs-and-traces).

```text
LOG_LOOKUPS = true
```

These values are deliberately not in `wrangler.jsonc`. Set them in the
dashboard (**Workers & Pages** > your Worker > **Settings** > **Variables
and Secrets**).

`wrangler.jsonc` sets `keep_vars: true`, so deploying from this repository
keeps the values you set there. It has no routes, so routes set in the
dashboard survive deploys too. The same repository can be deployed to
several Cloudflare accounts, each with its own domains.

## Setup

You need a Cloudflare account with your domain as an active zone, and the
addresses on that domain hosted at Proton Mail.

1. **Deploy the Worker.** Use the Deploy to Cloudflare button at the top of
   this README, connect this repository to a new Worker with Workers Builds,
   or clone it and run:

   ```sh
   npm ci
   npx wrangler deploy
   ```

   With Workers Builds, no build command is needed and the default deploy
   command `npx wrangler deploy` is right.

   The Worker must be called `wkd-proxy`, the `name` in `wrangler.jsonc`.
   On the button's setup page, keep the name `wkd-proxy`.
   `workers.dev` and preview URLs stay off. The Worker is only reachable
   through the routes you add.

2. **Set `DOMAINS`** in **Settings** > **Variables and Secrets**, for example
   `example.com`. Optionally set `LOG_LOOKUPS` to `true` if you want lookup
   lines. Leave it unset to keep lookup logging off. Those lines are not
   anonymous. See [Logs and traces](#logs-and-traces).

3. **Add DNS for the advanced method.** In the zone's **DNS** settings, add a
   proxied (orange cloud) record for `openpgpkey.example.com`. Routes only
   run on proxied hostnames, and the record must exist before the route
   works.

   If nothing else serves this name, an `AAAA` record pointing to `100::`
   is a common placeholder. The apex `example.com` normally already has a
   proxied record for your website.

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

## Logs and traces

By default the Worker does not log ordinary lookups. It only logs its own
errors. Set `LOG_LOOKUPS` to `true` if you also want to see who is being
looked up.

| Request | `LOG_LOOKUPS` off (default) | `LOG_LOOKUPS` on |
| --- | --- | --- |
| Key lookup, any status except a Worker 502 | Nothing | One `info` line |
| Key lookup where the Worker answers 502 | One `error` line | One `error` line and one `info` line |
| Policy file, any status except a Worker 502 | Nothing | Nothing |
| Policy file where the Worker answers 502 | One `error` line | One `error` line |
| 405, unknown path, unlisted domain, invalid `.asc` path | Nothing | Nothing |

Workers Logs and Issues stay on, so those lines can be stored. `GET` and
`HEAD` behave the same.

### Turn lookup logging on

1. In the dashboard, open your Worker > **Settings** > **Variables and
   Secrets**.
2. Add `LOG_LOOKUPS` with the value `true` and save that dashboard change.
   You do not need to deploy from this repository.
3. Look up a key, then open **Observability** > **Events**. The line
   usually shows up within a minute.

This stores the addresses people look up, so turn it on only when you need
it. Set it to `false` or remove it to turn it off again. Later deploys from
this repository keep the value.

**Privacy.** The Worker does not log IP addresses, but the lines are not
anonymous. They contain the email address that was looked up. Together
with User-Agent, city and network they may sometimes point to a person.
That can be personal data under laws such as the GDPR. The operator is
responsible for how it is used. Cloudflare's Workers Logs docs list a
maximum retention of 7 days.

When a mail service or key server does the lookup, the location and
network belong to that server, not the person. The location is
approximate.

### What a lookup line contains

```json
{
  "level": "info",
  "message": "WKD lookup alice@example.com: 200",
  "event": "lookup",
  "route": "wkd",
  "address": "alice@example.com",
  "domain": "example.com",
  "status": 200,
  "user_agent": "ExampleMail/1.0",
  "geo": {
    "country": "SE",
    "region": "Stockholm",
    "city": "Stockholm",
    "timezone": "Europe/Stockholm"
  },
  "network": {
    "asn": 64496,
    "as_organization": "Example Network",
    "colo": "ARN",
    "http_protocol": "HTTP/2",
    "tls_version": "TLSv1.3"
  }
}
```

| Field | Meaning |
| --- | --- |
| `level` | Always `info`, whatever the status |
| `message` | The same information as one readable line |
| `event` | Always `lookup` |
| `route` | `wkd` for a WKD lookup, `asc` for `/<local-part>.asc` |
| `address` | The address built from what the client sent |
| `hash` | The WKD hash, used instead of `address` when there is no usable address |
| `domain` | The domain that was looked up |
| `status` | The HTTP status the client got |
| `user_agent` | The `User-Agent` header, cut to 512 characters |
| `geo` | Approximate country, region, city and timezone |
| `network` | ASN, network name, Cloudflare colo, HTTP protocol and TLS version |

Missing values are left out. An empty `geo` or `network` group is left
out too. The Worker never writes an IP address, postal code, latitude,
longitude, Referer, Origin, Accept-Language, Cookie or Authorization.

On a WKD lookup the address comes from the first `l` parameter. The Worker
percent-decodes that value once as UTF-8 and keeps a literal `+` as plus.
On `.asc` the address is the decoded local part as written, plus `@` and
the domain.

The Worker does not check that `address` matches the hash, so a client can
put any name in `l`. The Worker does not log the request URL or the
upstream URL.

The line has `hash` instead of `address` when `l` is:

- missing or empty
- not valid percent-encoded UTF-8
- longer than 64 UTF-8 bytes
- or contains control characters

The message is then, for example,
`WKD lookup hash iy9q119eutrkn8s1mk4r39qejnbu3n5q at example.com: 404`.
An `.asc` lookup always has `address`, because an invalid `.asc` path is
not logged.

### Find lookup lines

In the Query Builder, filter on any of these:

| Find | Filter |
| --- | --- |
| All lookup lines | `event` equals `lookup` |
| One address | `$metadata.message` includes `alice@example.com` |
| Only `.asc` lookups | `route` equals `asc` |
| Lookups that found no key | `status` equals `404` |
| By level | `$metadata.level` equals `info` |

### Error lines

When the Worker answers 502 it writes one `error` line that says why:

- the request to Proton failed or timed out
- the response body could not be read
- Proton answered with an unexpected status
- the response was not a public key

When there is an upstream status or a caught error, that detail is included
too. Any URL is removed from a caught error message. The Worker leaves
addresses, hashes and URLs out of that text.

### What Cloudflare adds

Cloudflare stores some request details next to every stored console line.
That is separate from the fields the Worker writes.

| Cloudflare stores by itself | The Worker adds when `LOG_LOOKUPS` is true |
| --- | --- |
| Request method | User-Agent |
| URL and path, without the query string | Approximate location and network |
| Ray ID | The address or hash that was looked up |

Cloudflare did not add the IP address, location or User-Agent to the
stored lookup lines checked with this repository's settings. The Worker
still does not write the IP address.

**This matters even when `LOG_LOOKUPS` is off.** An error line for
`/alice.asc` is expected to reveal the name `alice` through the stored
path, and an error line for a WKD lookup the hash. The `l` parameter is in
the query string, so it is not stored this way.

We have not seen a stored error line. Cloudflare's Issues docs say an
occurrence includes invocation and request details.

### Invocation logs and traces

These are Cloudflare's own logs of every request. They are off in
`wrangler.jsonc`, because they store the full path together with the
visitor's IP address and location. Those settings cannot be controlled by
a runtime variable.

You can turn them on in the dashboard while you debug. The next deploy
turns them off again. To keep them on, change
`observability.logs.invocation_logs` and `observability.traces.enabled` in
`wrangler.jsonc`. `redact_query_string` removes only the query string, so
names in `.asc` paths and hashes in WKD paths would still be stored.

Real-time logs (`wrangler tail` and the Live view in the dashboard) are
separate. Cloudflare's docs show that `wrangler tail` output includes the
request URL, method, headers and `cf` object. Real-time logs are not
stored in Workers Logs.

## Web Analytics

If Cloudflare Web Analytics (also called Real User Monitoring, RUM) uses
automatic setup on the zone, the `openpgpkey` host can show up in its
statistics. This is separate from `LOG_LOOKUPS` and Workers Logs.

Lookups by mail clients do not cause this. Cloudflare injects its script
only into HTML, and a visit counts only if a browser runs that script.
Keys, `.asc` responses and the Worker's own error messages are not HTML.
WKD paths pass Proton's `Content-Type` through. Cloudflare's own HTML
pages on the same host, for example the 403 page from a WAF custom rule,
can get the script. Those pages are sent without the Worker running, so
the Worker cannot prevent it in code.

The fix is optional. In the zone, create a Configuration Rule
(**Rules** > **Configuration Rules**) with the expression below and the
setting [Disable Real User Monitoring (RUM)](https://developers.cloudflare.com/rules/configuration-rules/settings/):

```text
starts_with(http.host, "openpgpkey.")
```

Repeat this in each zone. It does not change key lookups. Do not match
the apex host as a whole. The direct method runs on `example.com`, the
same host as the website, so a rule for that host would turn off
analytics for the website too.

Configuration Rules are available on the Free plan. Web Analytics' own
rules, which can exclude host names, are not: the limit on Free is 0.
See [Web Analytics limits](https://developers.cloudflare.com/web-analytics/limits/).

This check is meaningful only if the host returns an HTML page there,
such as a WAF block page. It should print `0`:

```sh
curl -s -A "Mozilla/5.0" -H "Accept: text/html" https://openpgpkey.example.com/ | grep -c cloudflareinsights
```

## Development

Wrangler 4.177.0 needs Node.js 22.19.0 or later.

```sh
npm ci          # install the pinned Wrangler
npm run lint    # syntax, tab indentation, trailing whitespace
npm test        # unit tests with Node's built-in test runner
npx wrangler deploy --dry-run   # check that the Worker bundles
```

To run locally, pass `DOMAINS` on the command line, or put it in a
`.dev.vars` file, which is git-ignored. Add `--var LOG_LOOKUPS:true` if
you want lookup lines.

`wrangler dev` rewrites the request host to `--local-upstream`, so choose
the host you want to test:

```sh
npx wrangler dev --var DOMAINS:example.com --local-upstream openpgpkey.example.com
curl -i http://localhost:8787/.well-known/openpgpkey/example.com/policy
```

## Limitations

- **Proton only.** It only works for addresses on domains hosted at Proton
  Mail; every request is forwarded to `api.protonmail.ch`.
- **A key does not prove that an address exists.** In our tests (December
  2026), Proton answered 200 with a key for made-up addresses too.
  - On one domain every made-up address got the same key, belonging to a
    real address there, as you would expect with a catch-all.
  - On a second domain, each made-up address got its own key with that
    address as the user ID.
  - The Worker passes on whatever Proton returns.
- **`DOMAINS` is required.** If it is empty or missing, every request returns
  404.
- **Wildcard routes and the apex.** A route such as `*.example.com/*` does not
  match `example.com` itself. Add the apex route explicitly.
- **No `X-Content-Type-Options` header.** The Worker does not set it. On
  Cloudflare it can come from the zone's HSTS setting (**SSL/TLS** >
  **Edge Certificates** > HSTS, "No-Sniff" option).
- **Quoted `.asc` local parts are not supported.** A path such as
  `"alice.doe".asc` returns 404. Use the unquoted local part.
- **`submission-address` is not proxied.** The Worker serves key lookup and
  the `policy` file only.

## Acknowledgements

- The proxy was inspired by a [script shared on r/ProtonMail](https://www.reddit.com/r/ProtonMail/comments/1ieh9ha/).
- The `DOMAINS` variable was inspired by the README of [MNPPI/wkd-proxy-worker](https://github.com/MNPPI/wkd-proxy-worker).

## License

[0BSD](LICENSE).
