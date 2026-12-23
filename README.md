# wkd-proxy

A small Cloudflare Worker that publishes the OpenPGP keys of your Proton Mail
addresses on your own domain through the Web Key Directory (WKD).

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
`https://api.protonmail.ch/.well-known/openpgpkey/<domain>/...` and keeps the
query string.

| Method | URL the client asks for |
| --- | --- |
| Advanced | `https://openpgpkey.example.com/.well-known/openpgpkey/example.com/hu/<hash>?l=<local-part>` |
| Direct | `https://example.com/.well-known/openpgpkey/hu/<hash>?l=<local-part>` |
| Armored key (extra) | `https://openpgpkey.example.com/<local-part>.asc` |

- `<hash>` is the WKD hash: the local part (the bit before `@`) in lower
  case, hashed with SHA-1 and encoded with z-base-32. It is always 32
  characters. For `Joe.Doe@Example.ORG` it is
  `iy9q119eutrkn8s1mk4r39qejnbu3n5q`.
- Clients try the advanced method first and fall back to the direct method.
- The `policy` file is proxied for both methods as well:
  `/.well-known/openpgpkey/policy` (direct) and
  `/.well-known/openpgpkey/example.com/policy` (advanced).
- The `.asc` URL is a convenience for people. The Worker computes the hash
  from the lowercased local part, fetches the binary key from Proton with `l`
  set to the local part as written in the URL (percent-encoded), and returns
  it as an ASCII-armored block (with a CRC-24 checksum line, so older GnuPG
  versions accept it). If Proton answers with an error or an empty body, it
  returns 404.
- Every proxied answer gets `Access-Control-Allow-Origin: *`, so web-based
  clients can fetch keys. Upstream status codes are passed through, and answers
  are cached at Cloudflare's edge for one hour.
- Only `GET` and `HEAD` are allowed. Other methods get 405 with
  `Allow: GET, HEAD`. Any other path, or a domain that is not listed in
  `DOMAINS`, gets 404.

## Configuration: the `DOMAINS` variable

The Worker only serves the domains listed in the `DOMAINS` environment
variable, separated by commas. Case and spaces do not matter.

```text
DOMAINS = example.com, example.net
```

The value is deliberately not in `wrangler.jsonc`. Set it in the dashboard
(**Workers & Pages** > your Worker > **Settings** > **Variables and Secrets**).
`wrangler.jsonc` sets `keep_vars: true`, so deploying from this repository
keeps the value you set there. This also means the same repository can be
deployed to several Cloudflare accounts, each with its own domains.

## Setup

You need a Cloudflare account with your domain as an active zone, and the
addresses on that domain hosted at Proton Mail.

1. **Deploy the Worker.** Either connect this repository to a new Worker with
   Workers Builds (see below), or clone it and run:

   ```sh
   npm ci
   npx wrangler deploy
   ```

   The Worker must be called `wkd-proxy`, the `name` in `wrangler.jsonc`.
   `workers.dev` and preview URLs stay off; the Worker is only reachable
   through the routes you add.

2. **Set `DOMAINS`** in **Settings** > **Variables and Secrets**, for example
   `example.com`.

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

Routes and `DOMAINS` set in the dashboard survive deploys from this
repository, because `wrangler.jsonc` has no routes and sets `keep_vars`.

## Logs and traces

`wrangler.jsonc` turns on Workers Logs, traces and Issues for all requests.
The logs contain request URLs, and here those can include the local part of
the address that someone looks up. Change the `observability` block if you
want less logging; settings changed only in the dashboard are replaced at the
next deploy.

## Development

```sh
npm ci          # install the pinned Wrangler
npm run lint    # syntax, tab indentation, trailing whitespace
npm test        # unit tests with Node's built-in test runner
npx wrangler deploy --dry-run   # check that the Worker bundles
```

To run locally, pass `DOMAINS` on the command line (or put it in a
`.dev.vars` file, which is git-ignored). `wrangler dev` rewrites the request
host to `--local-upstream`, so choose the host you want to test:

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
  there, as you would expect with a catch-all. On another domain, and on
  `proton.me` itself, each made-up address got its own key with that address
  as the user ID. The Worker passes on whatever Proton returns.
- **`DOMAINS` is required.** If it is empty or missing, every request returns
  404.
- **Wildcard routes and the apex.** A route such as `*.example.com/*` does not
  match `example.com` itself. Add the apex route explicitly.
- **No `X-Content-Type-Options` header.** The Worker does not set it. On
  Cloudflare it can come from the zone's HSTS setting (**SSL/TLS** > **Edge
  Certificates** > HSTS, "No-Sniff" option).

## License

[CC0 1.0](LICENSE).
