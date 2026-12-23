import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";

const ENV = { DOMAINS: "example.org, Example.NET" };
const HASH = "iy9q119eutrkn8s1mk4r39qejnbu3n5q";
// New-format OpenPGP public-key packet header (tag 6) plus a short body.
const KEY = Uint8Array.from([0xc6, 0x09, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39]);
// Independently computed with Python (base64 + CRC-24/OPENPGP) and confirmed with `gpg --enarmor`.
const KEY_B64 = "xgkxMjM0NTY3ODk=";
const KEY_CRC = "=fy6Z";
const BIG_CRC = "=/xW5";
const BIG_B64_PREFIX = "xiVKb5S53gMoTXKXvOEGK1B1mr/kCS5TeJ3C5wwxVnugxeoPNFl+o8jtEjdcgabL";

let calls;
let upstream;
let logs;
const realFetch = globalThis.fetch;
const realError = console.error;

beforeEach(() => {
	calls = [];
	logs = [];
	upstream = () => new Response(KEY, { status: 200, headers: { "Content-Type": "application/octet-stream" } });
	globalThis.fetch = async (input, init = {}) => {
		calls.push({ url: String(input), init });
		return upstream(String(input), init);
	};
	console.error = (...args) => { logs.push(args); };
});

afterEach(() => {
	globalThis.fetch = realFetch;
	console.error = realError;
});

function req(url, method = "GET") {
	return new Request(url, { method, redirect: "manual" });
}

function assertNoRedirect(res) {
	assert.ok(res.status < 300 || res.status >= 400, `unexpected redirect status ${res.status}`);
	assert.equal(res.headers.get("Location"), null);
}

function logText() {
	return logs.map((args) => args.map(String).join(" ")).join("\n");
}

function assertNoSecrets(text, extras = []) {
	for (const secret of [
		"https://", "http://", "api.protonmail.ch", HASH, "Joe.Doe", "joe.doe",
		"example.org", "l=", ...extras,
	]) {
		assert.equal(text.includes(secret), false, `log contains ${secret}: ${text}`);
	}
}

test("direct method: policy is proxied to Proton", async () => {
	const res = await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy"), ENV);
	assert.equal(res.status, 200);
	assert.equal(calls.length, 1);
	assert.equal(calls[0].url, "https://api.protonmail.ch/.well-known/openpgpkey/example.org/policy");
	assert.equal(calls[0].init.method, "GET");
	assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
	assertNoRedirect(res);
});

test("direct method: hu/<hash> keeps the query string", async () => {
	const res = await worker.fetch(req(`https://example.org/.well-known/openpgpkey/hu/${HASH}?l=Joe.Doe`), ENV);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/example.org/hu/${HASH}?l=Joe.Doe`);
	assert.equal(calls[0].init.headers.Accept, "application/octet-stream");
	assert.deepEqual(new Uint8Array(await res.arrayBuffer()), KEY);
	assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
});

test("advanced method: policy and hu/<hash> on openpgpkey.<domain>", async () => {
	let res = await worker.fetch(req("https://openpgpkey.example.org/.well-known/openpgpkey/example.org/policy"), ENV);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, "https://api.protonmail.ch/.well-known/openpgpkey/example.org/policy");
	res = await worker.fetch(req(`https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/${HASH}?l=joe.doe`), ENV);
	assert.equal(res.status, 200);
	assert.equal(calls[1].url, `https://api.protonmail.ch/.well-known/openpgpkey/example.org/hu/${HASH}?l=joe.doe`);
	assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
	assertNoRedirect(res);
});

test("DOMAINS is trimmed and case-insensitive", async () => {
	const res = await worker.fetch(req("https://example.net/.well-known/openpgpkey/policy"), ENV);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, "https://api.protonmail.ch/.well-known/openpgpkey/example.net/policy");
});

test("upstream status is passed through (no key gives 404)", async () => {
	upstream = () => new Response("not found", { status: 404 });
	const res = await worker.fetch(req(`https://example.org/.well-known/openpgpkey/hu/${HASH}`), ENV);
	assert.equal(res.status, 404);
	assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
});

test("upstream is always api.protonmail.ch, never the request host (no loop)", async () => {
	await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy"), ENV);
	await worker.fetch(req("https://openpgpkey.example.org/.well-known/openpgpkey/example.org/policy"), ENV);
	await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV);
	for (const c of calls) assert.equal(new URL(c.url).host, "api.protonmail.ch");
});

test("unknown domain returns 404 without calling upstream", async () => {
	for (const url of [
		"https://example.com/.well-known/openpgpkey/policy",
		"https://openpgpkey.example.com/.well-known/openpgpkey/example.com/policy",
		"https://openpgpkey.example.com/joe.asc",
	]) {
		const res = await worker.fetch(req(url), ENV);
		assert.equal(res.status, 404, url);
	}
	assert.equal(calls.length, 0);
});

test("advanced method with mismatched host returns 404", async () => {
	for (const url of [
		"https://openpgpkey.example.net/.well-known/openpgpkey/example.org/policy",
		"https://example.org/.well-known/openpgpkey/example.org/policy",
	]) {
		const res = await worker.fetch(req(url), ENV);
		assert.equal(res.status, 404, url);
	}
	assert.equal(calls.length, 0);
});

test("malformed paths return 404", async () => {
	for (const url of [
		"https://example.org/",
		"https://example.org/.well-known/openpgpkey/hu/short",
		"https://example.org/.well-known/openpgpkey/submission-address",
		"https://example.org/joe.asc",
	]) {
		const res = await worker.fetch(req(url), ENV);
		assert.equal(res.status, 404, url);
	}
	assert.equal(calls.length, 0);
});

test("methods other than GET and HEAD return 405", async () => {
	for (const method of ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"]) {
		const res = await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy", method), ENV);
		assert.equal(res.status, 405, method);
		assert.equal(res.headers.get("Allow"), "GET, HEAD", method);
		assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*", method);
	}
	assert.equal(calls.length, 0);
});

test("Worker-created 404 responses include CORS", async () => {
	for (const url of [
		"https://example.com/.well-known/openpgpkey/policy",
		"https://example.org/",
		"https://example.org/.well-known/openpgpkey/submission-address",
	]) {
		const res = await worker.fetch(req(url), ENV);
		assert.equal(res.status, 404, url);
		assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*", url);
	}
	assert.equal(calls.length, 0);
});

test("HEAD is forwarded as HEAD", async () => {
	upstream = () => new Response(null, { status: 200 });
	const res = await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy", "HEAD"), ENV);
	assert.equal(res.status, 200);
	assert.equal(calls[0].init.method, "HEAD");
	assert.equal(res.headers.get("Cache-Control"), "public, max-age=3600");
});

test("empty or missing DOMAINS returns 404 everywhere", async () => {
	for (const env of [{}, { DOMAINS: "" }, { DOMAINS: " , " }]) {
		const res = await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy"), env);
		assert.equal(res.status, 404);
	}
	assert.equal(calls.length, 0);
});

test(".asc: WKD draft test vector hashes the lowercased local part", async () => {
	const res = await worker.fetch(req("https://openpgpkey.example.org/Joe.Doe.asc"), ENV);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/example.org/hu/${HASH}?l=Joe.Doe`);
	assert.equal(res.headers.get("Content-Type"), "text/plain; charset=utf-8");
	assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
	assert.equal(res.headers.get("Cache-Control"), "public, max-age=3600");
});

test(".asc: mixed-case local part hashes lowercase and sends l unchanged", async () => {
	const res = await worker.fetch(req("https://openpgpkey.example.org/Joe.Doe.asc"), ENV);
	assert.equal(res.status, 200);
	const upstream = new URL(calls[0].url);
	assert.equal(upstream.pathname, `/.well-known/openpgpkey/example.org/hu/${HASH}`);
	assert.equal(upstream.searchParams.get("l"), "Joe.Doe");
	assert.equal(upstream.search, "?l=Joe.Doe");
});

test(".asc: l is percent-encoded from the local part as written", async () => {
	const res = await worker.fetch(req("https://openpgpkey.example.org/Joe+Doe.asc"), ENV);
	assert.equal(res.status, 200);
	assert.equal(
		calls[0].url,
		"https://api.protonmail.ch/.well-known/openpgpkey/example.org/hu/n5nts8ng5epjfeu8njygcod9oq4x3ymx?l=Joe%2BDoe"
	);
	assert.equal(new URL(calls[0].url).searchParams.get("l"), "Joe+Doe");
});

test(".asc: valid armor with correct CRC-24", async () => {
	const res = await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV);
	const text = await res.text();
	const lines = text.trimEnd().split("\n");
	assert.equal(lines[0], "-----BEGIN PGP PUBLIC KEY BLOCK-----");
	assert.equal(lines[1], "");
	assert.equal(lines.at(-1), "-----END PGP PUBLIC KEY BLOCK-----");
	const body = lines.slice(2, -2);
	for (const l of body) assert.ok(l.length <= 64);
	assert.equal(body.join(""), KEY_B64);
	const bytes = Uint8Array.from(atob(body.join("")), (c) => c.charCodeAt(0));
	assert.deepEqual(bytes, KEY);
	// CRC-24 and base64 were computed independently; see the 1.1.2 pull request.
	assert.equal(lines.at(-2), KEY_CRC);
});

test(".asc: long key is wrapped at 64 characters and round-trips", async () => {
	const big = Uint8Array.from({ length: 1000 }, (_, i) => (i * 37) & 255);
	big[0] = 0xc6;
	upstream = () => new Response(big, { status: 200 });
	const text = await (await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV)).text();
	const lines = text.trimEnd().split("\n");
	const body = lines.slice(2, -2);
	assert.ok(body.length > 1);
	for (const l of body) assert.ok(l.length <= 64);
	assert.equal(body[0], BIG_B64_PREFIX);
	const bytes = Uint8Array.from(atob(body.join("")), (c) => c.charCodeAt(0));
	assert.deepEqual(bytes, big);
	assert.equal(lines.at(-2), BIG_CRC);
});

test(".asc: 404 when upstream has no key", async () => {
	upstream = () => new Response("not found", { status: 404 });
	const res = await worker.fetch(req("https://openpgpkey.example.org/nobody.asc"), ENV);
	assert.equal(res.status, 404);
	assert.equal(await res.text(), "Key not found\n");
	assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
});

test(".asc: empty 200 from upstream returns 404 Key not found", async () => {
	upstream = () => new Response(null, { status: 200 });
	const res = await worker.fetch(req("https://openpgpkey.example.org/nobody.asc"), ENV);
	assert.equal(res.status, 404);
	assert.equal(await res.text(), "Key not found\n");
});

test(".asc: HEAD with empty upstream body returns 404", async () => {
	upstream = () => new Response(null, { status: 200 });
	const res = await worker.fetch(req("https://openpgpkey.example.org/nobody.asc", "HEAD"), ENV);
	assert.equal(res.status, 404);
});

test(".asc: HEAD returns headers without a body", async () => {
	const res = await worker.fetch(req("https://openpgpkey.example.org/joe.asc", "HEAD"), ENV);
	assert.equal(res.status, 200);
	assert.equal(res.headers.get("Content-Type"), "text/plain; charset=utf-8");
	assert.equal(await res.text(), "");
});

const CF_CACHE = {
	cacheEverything: true,
	cacheTtlByStatus: { "200-299": 3600, 404: 300, 429: -1, "500-599": -1 },
};

function assertBadGateway(res) {
	assert.equal(res.status, 502);
	assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
	assert.equal(res.headers.get("Cache-Control"), "no-store");
}

test("cf cache options are sent on both upstream fetches", async () => {
	await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy"), ENV);
	await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV);
	assert.equal(calls.length, 2);
	for (const c of calls) {
		assert.deepEqual(c.init.cf, CF_CACHE);
		assert.equal(c.init.cf.cacheTtl, undefined);
	}
});

test("WKD: thrown fetch returns 502", async () => {
	upstream = () => { throw new Error("network"); };
	const res = await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy"), ENV);
	assertBadGateway(res);
});

test("WKD: upstream 500, 522 and 530 return 502", async () => {
	for (const status of [500, 522, 530]) {
		upstream = () => new Response("error", { status });
		const res = await worker.fetch(req(`https://example.org/.well-known/openpgpkey/hu/${HASH}`), ENV);
		assertBadGateway(res);
	}
});

test("WKD: upstream 429 and 404 are passed through", async () => {
	upstream = () => new Response("slow down", { status: 429 });
	let res = await worker.fetch(req(`https://example.org/.well-known/openpgpkey/hu/${HASH}`), ENV);
	assert.equal(res.status, 429);
	assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
	upstream = () => new Response("not found", { status: 404 });
	res = await worker.fetch(req(`https://example.org/.well-known/openpgpkey/hu/${HASH}`), ENV);
	assert.equal(res.status, 404);
	assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
});

test(".asc: thrown fetch returns 502", async () => {
	upstream = () => { throw new Error("network"); };
	assertBadGateway(await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV));
});

test(".asc: failed body read returns 502", async () => {
	upstream = () => ({
		ok: true,
		status: 200,
		arrayBuffer: async () => { throw new Error("read failed"); },
	});
	assertBadGateway(await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV));
});

test(".asc: upstream 500, 522, 530 and 429 return 502", async () => {
	for (const status of [500, 522, 530, 429]) {
		upstream = () => new Response("error", { status });
		assertBadGateway(await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV));
	}
});

test(".asc: empty 200 still returns 404", async () => {
	upstream = () => new Response(null, { status: 200 });
	const res = await worker.fetch(req("https://openpgpkey.example.org/nobody.asc"), ENV);
	assert.equal(res.status, 404);
	assert.equal(await res.text(), "Key not found\n");
	assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
});

test(".asc: RFC 5322 atext, plus, and %2F are accepted", async () => {
	const locals = ["a!b", "a#b", "a$b", "a%b", "a&b", "a'b", "a*b", "a+b", "a-b", "a/b", "a=b", "a?b", "a^b", "a_b", "a`b", "a{b", "a|b", "a}b", "a~b", "a.b"];
	for (const local of locals) {
		calls = [];
		const path = "/" + encodeURIComponent(local) + ".asc";
		const res = await worker.fetch(req("https://openpgpkey.example.org" + path), ENV);
		assert.equal(res.status, 200, local);
		assert.equal(new URL(calls[0].url).searchParams.get("l"), local, local);
	}
});

test(".asc: percent-encoding is decoded once", async () => {
	let res = await worker.fetch(req("https://openpgpkey.example.org/Joe%2EDoe.asc"), ENV);
	assert.equal(res.status, 200);
	assert.equal(new URL(calls[0].url).pathname.endsWith(`/hu/${HASH}`), true);
	assert.equal(new URL(calls[0].url).searchParams.get("l"), "Joe.Doe");

	calls = [];
	res = await worker.fetch(req("https://openpgpkey.example.org/alice%252Fbob.asc"), ENV);
	assert.equal(res.status, 200);
	assert.equal(new URL(calls[0].url).searchParams.get("l"), "alice%2Fbob");
});

test(".asc: %2F is a slash in the local part", async () => {
	const res = await worker.fetch(req("https://openpgpkey.example.org/alice%2Fbob.asc"), ENV);
	assert.equal(res.status, 200);
	assert.equal(
		new URL(calls[0].url).pathname,
		"/.well-known/openpgpkey/example.org/hu/zz1ukgw58si4wmp6664yhhuxdmuaifqg"
	);
	assert.equal(new URL(calls[0].url).search, "?l=alice%2Fbob");
});

test(".asc: unencoded slash, invalid encoding, controls and whitespace return 404", async () => {
	for (const url of [
		"https://openpgpkey.example.org/alice/bob.asc",
		"https://openpgpkey.example.org/%ZZ.asc",
		"https://openpgpkey.example.org/%C3.asc",
		"https://openpgpkey.example.org/%00.asc",
		"https://openpgpkey.example.org/a%20b.asc",
		"https://openpgpkey.example.org/a%09b.asc",
		"https://openpgpkey.example.org/%22alice%22.asc",
		"https://openpgpkey.example.org/alice@example.asc",
	]) {
		const res = await worker.fetch(req(url), ENV);
		assert.equal(res.status, 404, url);
		assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*", url);
	}
	assert.equal(calls.length, 0);
});

test(".asc: non-ASCII, misplaced dots, controls and invalid bytes return 404", async () => {
	for (const path of [
		"/%C3%A5sa.asc",
		"/%C3%84.asc",
		"/%D0%B0.asc",
		"/%F0%9F%98%80.asc",
		"/.a.asc",
		"/a..asc",
		"/a..b.asc",
		"/a%0A.asc",
		"/%00a.asc",
		"/a%20b.asc",
		"/%FF.asc",
	]) {
		const res = await worker.fetch(req("https://openpgpkey.example.org" + path), ENV);
		assert.equal(res.status, 404, path);
		assert.equal(await res.text(), "Not found", path);
		assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*", path);
	}
	assert.equal(calls.length, 0);
});

test(".asc: dot-atom, plus, %2F, atext and mixed case are accepted", async () => {
	const locals = [
		"a.b", "a+b", "a/b",
		"a!b", "a#b", "a$b", "a%b", "a&b", "a'b", "a*b", "a-b", "a=b", "a?b",
		"a^b", "a_b", "a`b", "a{b", "a|b", "a}b", "a~b",
		"Joe.Doe",
	];
	for (const local of locals) {
		calls = [];
		const path = "/" + encodeURIComponent(local) + ".asc";
		const res = await worker.fetch(req("https://openpgpkey.example.org" + path), ENV);
		assert.equal(res.status, 200, local);
		assert.equal(calls.length, 1, local);
		assert.equal(new URL(calls[0].url).searchParams.get("l"), local, local);
	}
	calls = [];
	const mixed = await worker.fetch(req("https://openpgpkey.example.org/Joe.Doe.asc"), ENV);
	assert.equal(mixed.status, 200);
	assert.equal(new URL(calls[0].url).pathname, `/.well-known/openpgpkey/example.org/hu/${HASH}`);
	assert.equal(new URL(calls[0].url).searchParams.get("l"), "Joe.Doe");
});

test("WKD: extra parameters before and after l are dropped", async () => {
	const res = await worker.fetch(
		req(`https://example.org/.well-known/openpgpkey/hu/${HASH}?x=1&l=Joe.Doe&y=2`),
		ENV
	);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/example.org/hu/${HASH}?l=Joe.Doe`);
});

test("WKD: literal + and %2B in l are forwarded raw", async () => {
	let res = await worker.fetch(
		req(`https://example.org/.well-known/openpgpkey/hu/${HASH}?l=Joe+Doe`),
		ENV
	);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/example.org/hu/${HASH}?l=Joe+Doe`);
	calls = [];
	res = await worker.fetch(
		req(`https://example.org/.well-known/openpgpkey/hu/${HASH}?l=Joe%2BDoe`),
		ENV
	);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/example.org/hu/${HASH}?l=Joe%2BDoe`);
});

test("WKD: xl= is not treated as l", async () => {
	upstream = () => new Response("bad request", { status: 400 });
	const res = await worker.fetch(
		req(`https://example.org/.well-known/openpgpkey/hu/${HASH}?xl=Joe.Doe`),
		ENV
	);
	assert.equal(res.status, 400);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/example.org/hu/${HASH}`);
});

test("WKD: missing l sends no query string and passes Proton 400 through", async () => {
	upstream = () => new Response("missing l", { status: 400 });
	const res = await worker.fetch(req(`https://example.org/.well-known/openpgpkey/hu/${HASH}`), ENV);
	assert.equal(res.status, 400);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/example.org/hu/${HASH}`);
});

test("WKD: policy is sent with no query string", async () => {
	const res = await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy?x=1"), ENV);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, "https://api.protonmail.ch/.well-known/openpgpkey/example.org/policy");
});

test("WKD: uppercase hash and path are lowercased before the upstream URL", async () => {
	const res = await worker.fetch(
		req(`https://example.org/.well-known/openpgpkey/HU/${HASH.toUpperCase()}?l=Joe.Doe`),
		ENV
	);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/example.org/hu/${HASH}?l=Joe.Doe`);
});

test(".asc: old-format 0x98 and 0x99 and new-format 0xc6 public keys are accepted", async () => {
	for (const header of [0x98, 0x99, 0xc6]) {
		const body = Uint8Array.from([header, 0x01, 0x02]);
		upstream = () => new Response(body, { status: 200 });
		const res = await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV);
		assert.equal(res.status, 200, header.toString(16));
		assert.match(await res.text(), /BEGIN PGP PUBLIC KEY BLOCK/);
	}
});

test(".asc: HTML, JSON, ASCII armor and secret keys return 502", async () => {
	const bodies = [
		new TextEncoder().encode("<html>nope</html>"),
		new TextEncoder().encode("{\"error\":true}"),
		new TextEncoder().encode("-----BEGIN PGP PUBLIC KEY BLOCK-----\n"),
		Uint8Array.from([0x95, 0x01, 0x02]),
		Uint8Array.from([0xc5, 0x01, 0x02]),
	];
	for (const body of bodies) {
		logs = [];
		upstream = () => new Response(body, { status: 200 });
		assertBadGateway(await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV));
		assert.equal(logs.length, 1);
		assert.match(logText(), /not a public key/);
	}
});

test(".asc: 400, 401, 403, 422, 429 and 500 return 502; 404 stays 404", async () => {
	for (const status of [400, 401, 403, 422, 429, 500]) {
		logs = [];
		upstream = () => new Response("error", { status });
		assertBadGateway(await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV));
		assert.equal(logs.length, 1, String(status));
		assert.match(logText(), /unexpected upstream status/);
		assert.match(logText(), new RegExp(String(status)));
	}
	logs = [];
	upstream = () => new Response("not found", { status: 404 });
	const res = await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV);
	assert.equal(res.status, 404);
	assert.equal(await res.text(), "Key not found\n");
	assert.equal(logs.length, 0);
});

test("WKD: 400, 401, 403, 404 and 429 are passed through", async () => {
	for (const status of [400, 401, 403, 404, 429]) {
		upstream = () => new Response("upstream", {
			status,
			headers: { "Cache-Control": "no-store", Expires: "0", Pragma: "no-cache" },
		});
		const res = await worker.fetch(req(`https://example.org/.well-known/openpgpkey/hu/${HASH}?l=Joe.Doe`), ENV);
		assert.equal(res.status, status, String(status));
		assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
		if (status === 404) {
			assert.equal(res.headers.get("Cache-Control"), "public, max-age=300");
			assert.equal(res.headers.get("Expires"), null);
			assert.equal(res.headers.get("Pragma"), null);
		} else {
			assert.equal(res.headers.get("Cache-Control"), "no-store", String(status));
		}
	}
});

test("both upstream fetches receive an AbortSignal created per request", async () => {
	await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy"), ENV);
	await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV);
	assert.equal(calls.length, 2);
	assert.ok(calls[0].init.signal instanceof AbortSignal);
	assert.ok(calls[1].init.signal instanceof AbortSignal);
	assert.notEqual(calls[0].init.signal, calls[1].init.signal);
});

test("TimeoutError from upstream fetch returns 502", async () => {
	const err = new Error("The operation was aborted due to timeout");
	err.name = "TimeoutError";
	upstream = () => { throw err; };
	assertBadGateway(await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy"), ENV));
	assert.equal(logs.length, 1);
	assert.match(logText(), /upstream timeout/);
	logs = [];
	assertBadGateway(await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV));
	assert.equal(logs.length, 1);
	assert.match(logText(), /upstream timeout/);
});

test("each Worker 502 logs exactly one line for its reason", async () => {
	const cases = [
		{
			run: async () => {
				upstream = () => { throw new Error("network"); };
				return worker.fetch(req("https://example.org/.well-known/openpgpkey/policy"), ENV);
			},
			reason: /upstream fetch failed/,
		},
		{
			run: async () => {
				const err = new Error("timed out");
				err.name = "TimeoutError";
				upstream = () => { throw err; };
				return worker.fetch(req("https://example.org/.well-known/openpgpkey/policy"), ENV);
			},
			reason: /upstream timeout/,
		},
		{
			run: async () => {
				upstream = () => ({
					ok: true,
					status: 200,
					arrayBuffer: async () => { throw new Error("read failed"); },
				});
				return worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV);
			},
			reason: /failed body read/,
		},
		{
			run: async () => {
				upstream = () => new Response("error", { status: 503 });
				return worker.fetch(req("https://example.org/.well-known/openpgpkey/policy"), ENV);
			},
			reason: /unexpected upstream status/,
		},
		{
			run: async () => {
				upstream = () => new Response("<html></html>", { status: 200 });
				return worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV);
			},
			reason: /not a public key/,
		},
	];
	for (const c of cases) {
		logs = [];
		assertBadGateway(await c.run());
		assert.equal(logs.length, 1, c.reason);
		assert.match(logText(), c.reason);
	}
});

test("200 and 404 responses do not log", async () => {
	await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy"), ENV);
	await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV);
	upstream = () => new Response("not found", { status: 404 });
	await worker.fetch(req(`https://example.org/.well-known/openpgpkey/hu/${HASH}?l=Joe.Doe`), ENV);
	await worker.fetch(req("https://openpgpkey.example.org/nobody.asc"), ENV);
	assert.equal(logs.length, 0);
});

test("502 logs never contain the local part, l, hash or a URL", async () => {
	upstream = () => {
		throw new Error(
			`connect failed https://api.protonmail.ch/.well-known/openpgpkey/example.org/hu/${HASH}?l=Joe.Doe`
		);
	};
	assertBadGateway(await worker.fetch(
		req(`https://example.org/.well-known/openpgpkey/hu/${HASH}?l=Joe.Doe`),
		ENV
	));
	assert.equal(logs.length, 1);
	assertNoSecrets(logText());
	assert.match(logText(), /\[url\]/);

	logs = [];
	upstream = () => new Response("error", { status: 500 });
	assertBadGateway(await worker.fetch(req("https://openpgpkey.example.org/Joe.Doe.asc"), ENV));
	assert.equal(logs.length, 1);
	assertNoSecrets(logText());
});

test("WKD Cache-Control is set for 200, policy and 404, and left for other statuses", async () => {
	upstream = () => new Response(KEY, {
		status: 200,
		headers: { "Cache-Control": "no-store", Expires: "0", Pragma: "no-cache" },
	});
	let res = await worker.fetch(req(`https://example.org/.well-known/openpgpkey/hu/${HASH}?l=Joe.Doe`), ENV);
	assert.equal(res.status, 200);
	assert.equal(res.headers.get("Cache-Control"), "public, max-age=3600");
	assert.equal(res.headers.get("Expires"), null);
	assert.equal(res.headers.get("Pragma"), null);

	res = await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy"), ENV);
	assert.equal(res.status, 200);
	assert.equal(res.headers.get("Cache-Control"), "public, max-age=3600");
	assert.equal(res.headers.get("Expires"), null);
	assert.equal(res.headers.get("Pragma"), null);

	upstream = () => new Response("not found", {
		status: 404,
		headers: { "Cache-Control": "no-store", Expires: "0", Pragma: "no-cache" },
	});
	res = await worker.fetch(req(`https://example.org/.well-known/openpgpkey/hu/${HASH}?l=Joe.Doe`), ENV);
	assert.equal(res.status, 404);
	assert.equal(res.headers.get("Cache-Control"), "public, max-age=300");
	assert.equal(res.headers.get("Expires"), null);
	assert.equal(res.headers.get("Pragma"), null);

	upstream = () => new Response("slow down", {
		status: 429,
		headers: { "Cache-Control": "no-store", Expires: "0", Pragma: "no-cache" },
	});
	res = await worker.fetch(req(`https://example.org/.well-known/openpgpkey/hu/${HASH}?l=Joe.Doe`), ENV);
	assert.equal(res.status, 429);
	assert.equal(res.headers.get("Cache-Control"), "no-store");
	assert.equal(res.headers.get("Expires"), "0");
	assert.equal(res.headers.get("Pragma"), "no-cache");
});

test("HEAD WKD 200 and .asc 502 keep the same cache and CORS headers", async () => {
	upstream = () => new Response(null, {
		status: 200,
		headers: { "Cache-Control": "no-store" },
	});
	let res = await worker.fetch(req("https://example.org/.well-known/openpgpkey/policy", "HEAD"), ENV);
	assert.equal(res.status, 200);
	assert.equal(res.headers.get("Cache-Control"), "public, max-age=3600");
	assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
	assert.equal(await res.text(), "");

	upstream = () => new Response("error", { status: 500 });
	res = await worker.fetch(req("https://openpgpkey.example.org/joe.asc", "HEAD"), ENV);
	assertBadGateway(res);
	assert.equal(await res.text(), "");
	assert.equal(logs.length, 1);
});
