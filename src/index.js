const CORS = { "Access-Control-Allow-Origin": "*" };
const CF_CACHE = {
	// cacheTtl implied Cache Everything; cacheTtlByStatus does not.
	// WKD URLs have no static file extension, so this flag is required.
	cacheEverything: true,
	cacheTtlByStatus: { "200-299": 3600, 404: 300, 429: -1, "500-599": -1 },
};
// RFC 5322 atext plus ".". Non-ASCII is allowed separately (RFC 6531).
const ATEXT = /^[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~.]$/;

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
			return armoredKey(local, domain, request.method);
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

		const upstream = new URL(
			`/.well-known/openpgpkey/${domain}/${rest}${url.search}`,
			"https://api.protonmail.ch"
		);
		let resp;
		try {
			resp = await fetch(upstream, {
				method: request.method,
				headers: { Accept: "application/octet-stream" },
				cf: CF_CACHE,
			});
		} catch {
			return badGateway(request.method);
		}
		if (resp.status >= 500) return badGateway(request.method);
		const out = new Response(resp.body, resp);
		out.headers.set("Access-Control-Allow-Origin", "*");
		return out;
	},
};

function notFound() {
	return new Response("Not found", { status: 404, headers: CORS });
}

function keyNotFound() {
	return new Response("Key not found\n", { status: 404, headers: CORS });
}

function badGateway(method) {
	return new Response(method === "HEAD" ? null : "Bad gateway\n", {
		status: 502,
		headers: { ...CORS, "Cache-Control": "no-store" },
	});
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
	return validLocal(local) ? local : null;
}

function validLocal(local) {
	if (!local) return false;
	for (const ch of local) {
		const cp = ch.codePointAt(0);
		if (cp < 128) {
			if (!ATEXT.test(ch)) return false;
		} else if (cp <= 0x9F || /\s/u.test(ch) || /\p{C}/u.test(ch)) {
			return false;
		}
	}
	return true;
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
		});
	} catch {
		return badGateway(method);
	}
	if (resp.status >= 500 || resp.status === 429) return badGateway(method);
	if (!resp.ok) return keyNotFound();
	let bytes;
	try {
		bytes = new Uint8Array(await resp.arrayBuffer());
	} catch {
		return badGateway(method);
	}
	if (bytes.length === 0) return keyNotFound();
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
