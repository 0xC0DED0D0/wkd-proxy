export default {
	async fetch(request, env) {
		const DOMAINS = (env.DOMAINS ?? "")
			.split(",").map(d => d.trim().toLowerCase()).filter(Boolean);

		if (request.method !== "GET" && request.method !== "HEAD") {
			return new Response(null, { status: 405, headers: { Allow: "GET, HEAD" } });
		}
		const url = new URL(request.url);
		const host = url.hostname.toLowerCase();

		// ASCII-armored key: openpgpkey.<domain>/<local-part>.asc
		const asc = url.pathname.match(/^\/([a-z0-9._+-]+)\.asc$/i);
		if (asc && host.startsWith("openpgpkey.")) {
			const domain = host.slice("openpgpkey.".length);
			if (!DOMAINS.includes(domain)) return new Response("Not found", { status: 404 });
			return armoredKey(asc[1], domain, request.method);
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
		if (!domain || !DOMAINS.includes(domain)) {
			return new Response("Not found", { status: 404 });
		}
		const upstream = new URL(
			`/.well-known/openpgpkey/${domain}/${rest}${url.search}`,
			"https://api.protonmail.ch"
		);
		const resp = await fetch(upstream, {
			method: request.method,
			headers: { Accept: "application/octet-stream" },
			cf: { cacheTtl: 3600 },
		});
		const out = new Response(resp.body, resp);
		out.headers.set("Access-Control-Allow-Origin", "*");
		return out;
	},
};

async function armoredKey(local, domain, method) {
	// Hash the lowercased local part; send l as written in the URL (WKD draft).
	const digest = new Uint8Array(
		await crypto.subtle.digest("SHA-1", new TextEncoder().encode(local.toLowerCase()))
	);
	const upstream = `https://api.protonmail.ch/.well-known/openpgpkey/${domain}/hu/` +
		`${zbase32(digest)}?l=${encodeURIComponent(local)}`;
	const resp = await fetch(upstream, {
		headers: { Accept: "application/octet-stream" },
		cf: { cacheTtl: 3600 },
	});
	if (!resp.ok) return new Response("Key not found\n", { status: 404 });
	const bytes = new Uint8Array(await resp.arrayBuffer());
	if (bytes.length === 0) return new Response("Key not found\n", { status: 404 });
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
