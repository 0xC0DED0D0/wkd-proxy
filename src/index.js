// SPDX-License-Identifier: 0BSD
// Inspired by a WKD proxy script shared on r/ProtonMail:
// https://www.reddit.com/r/ProtonMail/comments/1ieh9ha/

const CORS = { "Access-Control-Allow-Origin": "*" };
const CF_CACHE = {
	// cacheTtl implied Cache Everything; cacheTtlByStatus does not.
	// WKD URLs have no static file extension, so this flag is required.
	cacheEverything: true,
	cacheTtlByStatus: { "200-299": 3600, 404: 300, 429: -1, "500-599": -1 },
};
const UPSTREAM_TIMEOUT_MS = 10_000;
// RFC 5322 dot-atom: atext runs separated by single dots.
const DOT_ATOM = /^[A-Za-z0-9!#$%&'*+\/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+\/=?^_`{|}~-]+)*$/;

export default {
	async fetch(request, env) {
		const DOMAINS = (env.DOMAINS ?? "")
			.split(",").map(d => d.trim().toLowerCase()).filter(Boolean);

		if (request.method !== "GET" && request.method !== "HEAD") {
			return new Response(null, {
				status: 405,
				headers: { Allow: "GET, HEAD", ...CORS },
			});
		}
		const url = new URL(request.url);
		const host = url.hostname.toLowerCase();

		// ASCII-armored key: openpgpkey.<domain>/<local-part>.asc
		if (host.startsWith("openpgpkey.") && /\.asc$/i.test(url.pathname)) {
			const domain = host.slice("openpgpkey.".length);
			if (!DOMAINS.includes(domain)) return notFound();
			const local = ascLocalPart(url.pathname);
			if (local === null) return notFound();
			const res = await armoredKey(local, domain, request.method);
			logLookup(env, request, {
				route: "asc",
				address: `${local}@${domain}`,
				domain,
				status: res.status,
			});
			return res;
		}

		let domain, rest, m;
		// Advanced: openpgpkey.<domain>/.well-known/openpgpkey/<domain>/(hu/<hash>|policy)
		m = url.pathname.match(/^\/\.well-known\/openpgpkey\/([^/]+)\/(hu\/[a-z0-9]{32}|policy)$/i);
		if (m && host === `openpgpkey.${m[1].toLowerCase()}`) {
			domain = m[1].toLowerCase(); rest = m[2];
		} else {
			// Direct: <domain>/.well-known/openpgpkey/(hu/<hash>|policy)
			m = url.pathname.match(/^\/\.well-known\/openpgpkey\/(hu\/[a-z0-9]{32}|policy)$/i);
			if (m) { domain = host; rest = m[1]; }
		}
		if (!domain || !DOMAINS.includes(domain)) return notFound();

		rest = rest.toLowerCase();
		let search = "";
		if (rest.startsWith("hu/")) {
			// Keep l raw: searchParams would turn a literal + into a space.
			const l = url.search.match(/[?&](l=[^&]*)/)?.[1];
			if (l) search = `?${l}`;
		}
		const upstream = `https://api.protonmail.ch/.well-known/openpgpkey/${domain}/${rest}${search}`;
		let resp;
		try {
			// On the WKD paths the timeout can also cut off a body that is
			// already streaming, which then cannot become a 502.
			resp = await fetch(upstream, {
				method: request.method,
				headers: { Accept: "application/octet-stream" },
				cf: CF_CACHE,
				signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
			});
		} catch (err) {
			const out = badGateway(request.method, fetchFailure(err), safeError(err));
			logWkd(env, request, rest, url.search, domain, out.status);
			return out;
		}
		if (resp.status >= 500) {
			const out = badGateway(request.method, "unexpected upstream status", resp.status);
			logWkd(env, request, rest, url.search, domain, out.status);
			return out;
		}
		const out = wkdResponse(resp);
		logWkd(env, request, rest, url.search, domain, out.status);
		return out;
	},
};

// Allowlist only. Never copy the upstream Headers object.
function wkdResponse(resp) {
	const headers = new Headers();
	const type = resp.headers.get("Content-Type");
	if (type) headers.set("Content-Type", type);
	headers.set("Access-Control-Allow-Origin", "*");
	if (resp.status >= 200 && resp.status < 300) {
		headers.set("Cache-Control", "public, max-age=3600");
	} else if (resp.status === 404) {
		headers.set("Cache-Control", "public, max-age=300");
	} else {
		const cache = resp.headers.get("Cache-Control");
		if (cache) headers.set("Cache-Control", cache);
	}
	const retry = resp.headers.get("Retry-After");
	if (retry) headers.set("Retry-After", retry);
	return new Response(resp.body, { status: resp.status, headers });
}

function notFound() {
	return new Response("Not found", { status: 404, headers: CORS });
}

function keyNotFound() {
	return new Response("Key not found\n", { status: 404, headers: CORS });
}

function badGateway(method, reason, detail) {
	if (detail === undefined) console.error(reason);
	else console.error(reason, detail);
	return new Response(method === "HEAD" ? null : "Bad gateway\n", {
		status: 502,
		headers: { ...CORS, "Cache-Control": "no-store" },
	});
}

function fetchFailure(err) {
	return err?.name === "TimeoutError" || err?.name === "AbortError"
		? "upstream timeout"
		: "upstream fetch failed";
}

function safeError(err) {
	const name = err?.name ?? "Error";
	const message = String(err?.message ?? err).replace(/https?:\/\/\S+/gi, "[url]");
	return `${name}: ${message}`;
}

function lookupsOn(env) {
	return String(env.LOG_LOOKUPS ?? "").trim().toLowerCase() === "true";
}

function logLookup(env, request, fields) {
	if (!lookupsOn(env)) return;
	try {
		const kind = fields.route === "asc" ? "ASC" : "WKD";
		const who = fields.address ?? `hash ${fields.hash} at ${fields.domain}`;
		const line = {
			level: "info",
			message: `${kind} lookup ${who}: ${fields.status}`,
			event: "lookup",
			route: fields.route,
		};
		if (fields.address) line.address = fields.address;
		else line.hash = fields.hash;
		line.domain = fields.domain;
		line.status = fields.status;
		addLookupMeta(line, request);
		console.info(line);
	} catch {
		// A log failure must not change the response.
	}
}

function logWkd(env, request, rest, search, domain, status) {
	if (!rest.startsWith("hu/")) return;
	const hash = rest.slice(3);
	const address = wkdAddress(search, domain);
	logLookup(env, request, address
		? { route: "wkd", address, domain, status }
		: { route: "wkd", hash, domain, status });
}

// Allowlist only. Never read IP headers or dump cf.
function addLookupMeta(line, request) {
	const ua = request.headers.get("User-Agent");
	if (ua) line.user_agent = ua.length > 512 ? ua.slice(0, 512) : ua;
	const cf = request.cf;
	if (!cf) return;
	const geo = {};
	putText(geo, "country", cf.country);
	putText(geo, "region", cf.region);
	putText(geo, "city", cf.city);
	putText(geo, "timezone", cf.timezone);
	if (Object.keys(geo).length) line.geo = geo;
	const network = {};
	if (typeof cf.asn === "number") network.asn = cf.asn;
	putText(network, "as_organization", cf.asOrganization);
	putText(network, "colo", cf.colo);
	putText(network, "http_protocol", cf.httpProtocol);
	putText(network, "tls_version", cf.tlsVersion);
	if (Object.keys(network).length) line.network = network;
}

function putText(obj, key, value) {
	if (value) obj[key] = value;
}

// Decode l for the log only. The upstream URL keeps the raw query value.
function wkdAddress(search, domain) {
	const raw = search.match(/[?&]l=([^&]*)/)?.[1];
	if (!raw) return null;
	let local;
	try {
		local = decodeURIComponent(raw);
	} catch {
		return null;
	}
	if (!local || /[\u0000-\u001F\u007F]/.test(local)) return null;
	if (new TextEncoder().encode(local).length > 64) return null;
	return `${local}@${domain}`;
}

function isPublicKey(bytes) {
	const b = bytes[0];
	return (b & 0x80) !== 0 && (((b & 0x40) ? b & 0x3f : (b >> 2) & 0x0f) === 6);
}

// Path segment is percent-decoded exactly once as UTF-8. "/" is allowed only as %2F.
function ascLocalPart(pathname) {
	const m = pathname.match(/^\/([^/]+)\.asc$/i);
	if (!m) return null;
	let local;
	try {
		local = decodeURIComponent(m[1]);
	} catch {
		return null;
	}
	return DOT_ATOM.test(local) ? local : null;
}

async function armoredKey(local, domain, method) {
	// Hash ASCII-lowercased local part; send l as written after decoding (WKD draft).
	const mapped = local.replace(/[A-Z]/g, (c) => c.toLowerCase());
	const digest = new Uint8Array(
		await crypto.subtle.digest("SHA-1", new TextEncoder().encode(mapped))
	);
	const upstream = `https://api.protonmail.ch/.well-known/openpgpkey/${domain}/hu/` +
		`${zbase32(digest)}?l=${encodeURIComponent(local)}`;
	let resp;
	try {
		resp = await fetch(upstream, {
			headers: { Accept: "application/octet-stream" },
			cf: CF_CACHE,
			signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
		});
	} catch (err) {
		return badGateway(method, fetchFailure(err), safeError(err));
	}
	if (resp.status === 404) return keyNotFound();
	if (resp.status < 200 || resp.status >= 300) {
		return badGateway(method, "unexpected upstream status", resp.status);
	}
	let bytes;
	try {
		bytes = new Uint8Array(await resp.arrayBuffer());
	} catch (err) {
		const reason = err?.name === "TimeoutError" || err?.name === "AbortError"
			? "upstream timeout"
			: "failed body read";
		return badGateway(method, reason, safeError(err));
	}
	if (bytes.length === 0) return keyNotFound();
	if (!isPublicKey(bytes)) return badGateway(method, "response is not a public key");
	const text = armor(bytes);
	return new Response(method === "HEAD" ? null : text, {
		headers: {
			"Content-Type": "text/plain; charset=utf-8",
			"Access-Control-Allow-Origin": "*",
			"Cache-Control": "public, max-age=3600",
		},
	});
}

function zbase32(bytes) {
	const A = "ybndrfg8ejkmcpqxot1uwisza345h769";
	let bits = 0, value = 0, out = "";
	for (const b of bytes) {
		value = (value << 8) | b; bits += 8;
		while (bits >= 5) { out += A[(value >>> (bits - 5)) & 31]; bits -= 5; }
	}
	if (bits > 0) out += A[(value << (5 - bits)) & 31];
	return out;
}

function armor(bytes) {
	let bin = "";
	for (const b of bytes) bin += String.fromCharCode(b);
	const b64 = btoa(bin).match(/.{1,64}/g).join("\n");
	// CRC-24 checksum line, so older GnuPG versions accept the armored key
	let crc = 0xB704CE;
	for (const b of bytes) {
		crc ^= b << 16;
		for (let i = 0; i < 8; i++) { crc <<= 1; if (crc & 0x1000000) crc ^= 0x1864CFB; }
	}
	crc &= 0xFFFFFF;
	const sum = btoa(String.fromCharCode(crc >> 16, (crc >> 8) & 255, crc & 255));
	return `-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n${b64}\n=${sum}\n-----END PGP PUBLIC KEY BLOCK-----\n`;
}
