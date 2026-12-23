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
let outs;
let printed;
const realFetch = globalThis.fetch;
const realError = console.error;
const realLog = console.log;
const realInfo = console.info;

beforeEach(() => {
	calls = [];
	logs = [];
	outs = [];
	printed = [];
	upstream = () => new Response(KEY, { status: 200, headers: { "Content-Type": "application/octet-stream" } });
	globalThis.fetch = async (input, init = {}) => {
		calls.push({ url: String(input), init });
		return upstream(String(input), init);
	};
	console.error = (...args) => { logs.push(args); };
	console.info = (...args) => { outs.push(args); };
	console.log = (...args) => { printed.push(args); };
});

afterEach(() => {
	globalThis.fetch = realFetch;
	console.error = realError;
	console.log = realLog;
	console.info = realInfo;
});

function req(url, method = "GET", headers) {
	return new Request(url, { method, headers, redirect: "manual" });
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
	assert.equal(res.headers.get("Expires"), null);
	assert.equal(res.headers.get("Pragma"), null);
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

const LOG_ENV = { ...ENV, LOG_LOOKUPS: "true" };
const WKD = `https://example.org/.well-known/openpgpkey/hu/${HASH}`;

function lookupLines() {
	assert.equal(printed.length, 0, "lookup lines must use console.info, not console.log");
	return outs.map((args) => {
		assert.equal(args.length, 1);
		assert.equal(typeof args[0], "object");
		assert.equal(args[0].level, "info");
		return args[0];
	});
}

function lookupObject(fields) {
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
	return line;
}

function outText() {
	return [...outs, ...logs].map((args) => args.map((a) => (
		typeof a === "object" ? JSON.stringify(a) : String(a)
	)).join(" ")).join("\n");
}

async function snapshot(res) {
	return {
		status: res.status,
		headers: [...res.headers.entries()],
		body: Buffer.from(await res.arrayBuffer()),
	};
}

test("LOG_LOOKUPS is off by default and only true turns it on", async () => {
	const url = `${WKD}?l=Joe.Doe`;
	for (const env of [
		ENV,
		{ ...ENV, LOG_LOOKUPS: "false" },
		{ ...ENV, LOG_LOOKUPS: "1" },
		{ ...ENV, LOG_LOOKUPS: "" },
		{ ...ENV, LOG_LOOKUPS: "yes" },
	]) {
		outs = [];
		printed = [];
		const res = await worker.fetch(req(url), env);
		assert.equal(res.status, 200);
		assert.equal(outs.length, 0, JSON.stringify(env));
		assert.equal(printed.length, 0, JSON.stringify(env));
	}
	for (const value of ["true", " TRUE ", "True"]) {
		outs = [];
		const res = await worker.fetch(req(url), { ...ENV, LOG_LOOKUPS: value });
		assert.equal(res.status, 200);
		assert.deepEqual(lookupLines(), [lookupObject({
			route: "wkd",
			address: "Joe.Doe@example.org",
			domain: "example.org",
			status: 200,
		})]);
		assert.deepEqual(Object.keys(lookupLines()[0]), [
			"level", "message", "event", "route", "address", "domain", "status",
		]);
	}
});

test("WKD lookup logs address or hash from the first l", async () => {
	const cases = [
		{ search: "?l=Joe.Doe", address: "Joe.Doe@example.org" },
		{ search: "", hash: HASH },
		{ search: "?l=", hash: HASH },
		{ search: "?l=a+b", address: "a+b@example.org" },
		{ search: "?l=Joe%2EDoe", address: "Joe.Doe@example.org" },
		{ search: "?l=%ZZ", hash: HASH },
		{ search: "?l=a%0Db", hash: HASH },
		{ search: "?l=a%0Ab", hash: HASH },
		{ search: `?l=${"a".repeat(65)}`, hash: HASH },
		{ search: "?l=first&l=second", address: "first@example.org" },
	];
	for (const c of cases) {
		outs = [];
		calls = [];
		const res = await worker.fetch(req(`${WKD}${c.search}`), LOG_ENV);
		assert.equal(res.status, 200, c.search);
		const line = lookupLines()[0];
		assert.equal(lookupLines().length, 1, c.search);
		assert.deepEqual(line, lookupObject({
			route: "wkd",
			domain: "example.org",
			status: 200,
			...(c.address ? { address: c.address } : { hash: c.hash }),
		}), c.search);
		assert.deepEqual(Object.keys(line), c.address
			? ["level", "message", "event", "route", "address", "domain", "status"]
			: ["level", "message", "event", "route", "hash", "domain", "status"], c.search);
		const l = c.search.match(/[?&](l=[^&]*)/)?.[1];
		const expected = `https://api.protonmail.ch/.well-known/openpgpkey/example.org/hu/${HASH}${l ? `?${l}` : ""}`;
		assert.equal(calls[0].url, expected, c.search);
	}
});

test(".asc lookup logs the decoded local part", async () => {
	const res = await worker.fetch(req("https://openpgpkey.example.org/Joe.Doe.asc"), LOG_ENV);
	assert.equal(res.status, 200);
	assert.deepEqual(lookupLines(), [lookupObject({
		route: "asc",
		address: "Joe.Doe@example.org",
		domain: "example.org",
		status: 200,
	})]);
});

test("lookup logs statuses 200, 404, 400, 429 and 502, including HEAD", async () => {
	for (const status of [200, 404, 400, 429]) {
		outs = [];
		upstream = () => new Response(status === 200 ? KEY : "upstream", { status });
		const res = await worker.fetch(req(`${WKD}?l=Joe.Doe`), LOG_ENV);
		assert.equal(res.status, status);
		assert.deepEqual(lookupLines(), [lookupObject({
			route: "wkd",
			address: "Joe.Doe@example.org",
			domain: "example.org",
			status,
		})]);
	}
	outs = [];
	logs = [];
	printed = [];
	upstream = () => new Response("error", { status: 500 });
	assertBadGateway(await worker.fetch(req(`${WKD}?l=Joe.Doe`), LOG_ENV));
	assert.equal(logs.length, 1);
	assert.deepEqual(lookupLines(), [lookupObject({
		route: "wkd",
		address: "Joe.Doe@example.org",
		domain: "example.org",
		status: 502,
	})]);
	assertNoSecrets(logText());

	outs = [];
	printed = [];
	upstream = () => new Response("not found", { status: 404 });
	let res = await worker.fetch(req(`${WKD}`), LOG_ENV);
	assert.equal(res.status, 404);
	assert.deepEqual(lookupLines(), [lookupObject({
		route: "wkd",
		hash: HASH,
		domain: "example.org",
		status: 404,
	})]);

	outs = [];
	printed = [];
	upstream = () => new Response(KEY, { status: 200 });
	res = await worker.fetch(req(`${WKD}?l=Joe.Doe`, "HEAD"), LOG_ENV);
	assert.equal(res.status, 200);
	assert.deepEqual(lookupLines(), [lookupObject({
		route: "wkd",
		address: "Joe.Doe@example.org",
		domain: "example.org",
		status: 200,
	})]);

	outs = [];
	printed = [];
	res = await worker.fetch(req("https://openpgpkey.example.org/joe.asc", "HEAD"), LOG_ENV);
	assert.equal(res.status, 200);
	assert.deepEqual(lookupLines(), [lookupObject({
		route: "asc",
		address: "joe@example.org",
		domain: "example.org",
		status: 200,
	})]);
});

test("policy, 405, unlisted domains and invalid paths write no lookup line", async () => {
	const urls = [
		["https://example.org/.well-known/openpgpkey/policy", "GET"],
		["https://example.org/.well-known/openpgpkey/policy", "POST"],
		[`${WKD}?l=Joe.Doe`, "POST"],
		["https://other.test/.well-known/openpgpkey/hu/" + HASH + "?l=Joe.Doe", "GET"],
		["https://openpgpkey.other.test/joe.asc", "GET"],
		["https://openpgpkey.example.org/not a local.asc", "GET"],
		["https://example.org/not-a-wkd-path", "GET"],
	];
	for (const [url, method] of urls) {
		outs = [];
		await worker.fetch(req(url, method), LOG_ENV);
		assert.equal(outs.length, 0, `${method} ${url}`);
	}
});

test("lookup logs never contain IP addresses or request URLs", async () => {
	const headers = {
		"cf-connecting-ip": "203.0.113.9",
		"x-real-ip": "198.51.100.7",
		"user-agent": "LookupProbe/1.0",
	};
	await worker.fetch(req(`${WKD}?l=Joe.Doe`, "GET", headers), LOG_ENV);
	await worker.fetch(req("https://openpgpkey.example.org/joe.asc", "GET", headers), LOG_ENV);
	upstream = () => new Response("error", { status: 500 });
	await worker.fetch(req(`${WKD}?l=Joe.Doe`, "GET", headers), LOG_ENV);
	const text = outText();
	for (const secret of ["203.0.113.9", "198.51.100.7", "cf-connecting-ip", "x-real-ip"]) {
		assert.equal(text.includes(secret), false, secret);
	}
	assert.equal(text.includes("LookupProbe/1.0"), true);
	assert.equal(text.includes("https://"), false);
});

test("LOG_LOOKUPS on and off leave responses and upstream URLs unchanged", async () => {
	const requests = [
		req(`${WKD}?l=Joe.Doe`),
		req(`${WKD}?l=a+b&foo=1`),
		req(`${WKD}`),
		req("https://openpgpkey.example.org/joe.asc"),
		req("https://example.org/.well-known/openpgpkey/policy"),
		req("https://example.org/.well-known/openpgpkey/policy", "POST"),
		req("https://openpgpkey.example.org/joe.asc", "HEAD"),
	];
	for (const status of [200, 404, 400, 429, 500]) {
		upstream = () => new Response(status === 200 ? KEY : "upstream", {
			status,
			headers: { "Cache-Control": "no-store", Expires: "0", Pragma: "no-cache" },
		});
		for (const request of requests) {
			calls = [];
			outs = [];
			logs = [];
			const off = await snapshot(await worker.fetch(request.clone(), ENV));
			const offCalls = calls.map((c) => c.url);
			const offLogs = logs.length;
			calls = [];
			outs = [];
			logs = [];
			const on = await snapshot(await worker.fetch(request.clone(), LOG_ENV));
			assert.deepEqual(on, off, `${request.method} ${request.url} ${status}`);
			assert.deepEqual(calls.map((c) => c.url), offCalls);
			assert.equal(logs.length, offLogs);
		}
	}
});

const FULL_CF = {
	country: "SE",
	region: "Stockholm",
	city: "Stockholm",
	timezone: "Europe/Stockholm",
	asn: 64496,
	asOrganization: "Example Network",
	colo: "ARN",
	httpProtocol: "HTTP/2",
	tlsVersion: "TLSv1.3",
	postalCode: "11122",
	latitude: "59.32930",
	longitude: "18.06860",
	tlsCipher: "AEAD-AES128-GCM-SHA256",
	continent: "EU",
};

const FULL_META_HEADERS = {
	"user-agent": "ExampleMail/1.0",
	"cf-connecting-ip": "203.0.113.9",
	"cf-connecting-ipv6": "2001:db8::9",
	"true-client-ip": "198.51.100.7",
	"x-forwarded-for": "192.0.2.8",
	"x-real-ip": "192.0.2.9",
	forwarded: "for=192.0.2.10",
	referer: "https://mail.example.net/inbox",
	origin: "https://mail.example.net",
	"accept-language": "sv-SE,sv;q=0.9",
	cookie: "session=secret-cookie",
	authorization: "Bearer secret-token",
};

function withCf(request, cf) {
	Object.defineProperty(request, "cf", { value: cf, configurable: true });
	return request;
}

function expectedMeta(line) {
	return {
		...line,
		user_agent: "ExampleMail/1.0",
		geo: {
			country: "SE",
			region: "Stockholm",
			city: "Stockholm",
			timezone: "Europe/Stockholm",
		},
		network: {
			asn: 64496,
			as_organization: "Example Network",
			colo: "ARN",
			http_protocol: "HTTP/2",
			tls_version: "TLSv1.3",
		},
	};
}

function assertNoNeverLog(text) {
	for (const secret of [
		"203.0.113.9", "2001:db8::9", "198.51.100.7", "192.0.2.8", "192.0.2.9",
		"192.0.2.10", "11122", "59.32930", "18.06860",
		"https://mail.example.net/inbox", "https://mail.example.net",
		"sv-SE,sv;q=0.9", "session=secret-cookie", "Bearer secret-token",
		"AEAD-AES128-GCM-SHA256", "cf-connecting-ip", "true-client-ip",
		"x-forwarded-for", "authorization", "cookie",
	]) {
		assert.equal(text.includes(secret), false, secret);
	}
}

test("WKD and .asc lookup lines include the metadata allowlist", async () => {
	let res = await worker.fetch(
		withCf(req(`${WKD}?l=Joe.Doe`, "GET", FULL_META_HEADERS), FULL_CF),
		LOG_ENV
	);
	assert.equal(res.status, 200);
	assert.deepEqual(lookupLines(), [expectedMeta(lookupObject({
		route: "wkd",
		address: "Joe.Doe@example.org",
		domain: "example.org",
		status: 200,
	}))]);
	assert.deepEqual(Object.keys(lookupLines()[0]), [
		"level", "message", "event", "route", "address", "domain", "status",
		"user_agent", "geo", "network",
	]);
	assert.equal(typeof lookupLines()[0].network.asn, "number");
	assertNoNeverLog(JSON.stringify(lookupLines()[0]));

	outs = [];
	res = await worker.fetch(
		withCf(req("https://openpgpkey.example.org/joe.asc", "GET", FULL_META_HEADERS), FULL_CF),
		LOG_ENV
	);
	assert.equal(res.status, 200);
	assert.deepEqual(lookupLines(), [expectedMeta(lookupObject({
		route: "asc",
		address: "joe@example.org",
		domain: "example.org",
		status: 200,
	}))]);
	assertNoNeverLog(JSON.stringify(lookupLines()[0]));
});

test("lookup metadata omits missing cf fields and headers", async () => {
	const res = await worker.fetch(
		withCf(req(`${WKD}?l=Joe.Doe`, "GET", { "user-agent": "ExampleMail/1.0" }), {
			country: "SE",
			city: "",
			asn: 64496,
			colo: "ARN",
		}),
		LOG_ENV
	);
	assert.equal(res.status, 200);
	assert.deepEqual(lookupLines()[0], {
		...lookupObject({
			route: "wkd",
			address: "Joe.Doe@example.org",
			domain: "example.org",
			status: 200,
		}),
		user_agent: "ExampleMail/1.0",
		geo: { country: "SE" },
		network: { asn: 64496, colo: "ARN" },
	});
});

test("lookup metadata is omitted when request.cf is undefined", async () => {
	const res = await worker.fetch(req(`${WKD}?l=Joe.Doe`), LOG_ENV);
	assert.equal(res.status, 200);
	assert.deepEqual(lookupLines(), [lookupObject({
		route: "wkd",
		address: "Joe.Doe@example.org",
		domain: "example.org",
		status: 200,
	})]);
	assert.equal(lookupLines()[0].geo, undefined);
	assert.equal(lookupLines()[0].network, undefined);
	assert.equal(lookupLines()[0].user_agent, undefined);
});

test("user_agent is capped at 512 characters", async () => {
	const ua = "A".repeat(600);
	await worker.fetch(req(`${WKD}?l=Joe.Doe`, "GET", { "user-agent": ua }), LOG_ENV);
	assert.equal(lookupLines()[0].user_agent, "A".repeat(512));
	assert.equal(lookupLines()[0].user_agent.length, 512);
});

test("never-log request data does not appear when lookup logging is on", async () => {
	await worker.fetch(
		withCf(req(`${WKD}?l=Joe.Doe`, "GET", FULL_META_HEADERS), FULL_CF),
		LOG_ENV
	);
	assertNoNeverLog(outText());
});

test("lookup metadata is not read or logged when LOG_LOOKUPS is off", async () => {
	const request = req(`${WKD}?l=Joe.Doe`, "GET", FULL_META_HEADERS);
	Object.defineProperty(request, "cf", {
		configurable: true,
		get() { throw new Error("cf should not be read"); },
	});
	request.headers.get = () => { throw new Error("headers should not be read"); };
	const res = await worker.fetch(request, ENV);
	assert.equal(res.status, 200);
	assert.equal(outs.length, 0);
	assert.equal(printed.length, 0);
	assert.equal(outText().includes("ExampleMail/1.0"), false);
	assertNoNeverLog(outText());
});

test("lookup metadata never reaches the upstream fetch", async () => {
	await worker.fetch(
		withCf(req(`${WKD}?l=Joe.Doe`, "GET", FULL_META_HEADERS), FULL_CF),
		LOG_ENV
	);
	await worker.fetch(
		withCf(req("https://openpgpkey.example.org/joe.asc", "GET", FULL_META_HEADERS), FULL_CF),
		LOG_ENV
	);
	assert.equal(calls.length, 2);
	for (const c of calls) {
		assert.deepEqual(c.init.headers, { Accept: "application/octet-stream" });
		assert.equal(JSON.stringify(c.init).includes("ExampleMail/1.0"), false);
		assert.equal(JSON.stringify(c.init).includes("203.0.113.9"), false);
		assert.equal(JSON.stringify(c.init).includes("Example Network"), false);
	}
});

test("responses stay the same with lookup metadata on and off", async () => {
	const make = () => withCf(
		req(`${WKD}?l=Joe.Doe`, "GET", FULL_META_HEADERS),
		FULL_CF
	);
	const off = await snapshot(await worker.fetch(make(), ENV));
	assert.equal(outs.length, 0);
	const on = await snapshot(await worker.fetch(make(), LOG_ENV));
	assert.deepEqual(on, off);
	assert.equal(on.status, 200);
	assert.equal(lookupLines().length, 1);
});

test("responses stay the same when reading cf or headers throws", async () => {
	const make = () => {
		const request = req(`${WKD}?l=Joe.Doe`, "GET", FULL_META_HEADERS);
		Object.defineProperty(request, "cf", {
			configurable: true,
			get() { throw new Error("cf failed"); },
		});
		const headers = request.headers;
		request.headers.get = () => { throw new Error("headers failed"); };
		void headers;
		return request;
	};
	const off = await snapshot(await worker.fetch(make(), ENV));
	assert.equal(outs.length, 0);
	const on = await snapshot(await worker.fetch(make(), LOG_ENV));
	assert.deepEqual(on, off);
	assert.equal(on.status, 200);
});

test("502 lookup info lines include metadata and error lines do not", async () => {
	upstream = () => new Response("error", { status: 500 });
	assertBadGateway(await worker.fetch(
		withCf(req(`${WKD}?l=Joe.Doe`, "GET", FULL_META_HEADERS), FULL_CF),
		LOG_ENV
	));
	assert.equal(logs.length, 1);
	assert.deepEqual(lookupLines(), [expectedMeta(lookupObject({
		route: "wkd",
		address: "Joe.Doe@example.org",
		domain: "example.org",
		status: 502,
	}))]);
	assertNoNeverLog(JSON.stringify(lookupLines()[0]));
	const errorText = logText();
	assert.equal(errorText.includes("ExampleMail/1.0"), false);
	assert.equal(errorText.includes("Stockholm"), false);
	assert.equal(errorText.includes("Example Network"), false);
	assertNoNeverLog(errorText);
	assertNoSecrets(errorText);
});

const LEAK_HEADERS = [
	["Set-Cookie", "session=one; Path=/"],
	["Set-Cookie", "tag=two; Path=/"],
	["Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"],
	["Content-Security-Policy", "default-src 'none'"],
	["Expect-CT", "max-age=0"],
	["Referrer-Policy", "no-referrer"],
	["Content-Disposition", "attachment; filename=\"pubkey.pgp\""],
	["X-Unknown-Test", "leak"],
];

function leakyUpstream(status, extra = {}) {
	const headers = new Headers({
		"Content-Type": status === 404 ? "text/plain; charset=UTF-8" : "application/octet-stream",
		...extra,
	});
	for (const [name, value] of LEAK_HEADERS) headers.append(name, value);
	return new Response(status === 200 ? KEY : "upstream", { status, headers });
}

function headerNames(res) {
	return [...res.headers.keys()].map((name) => name.toLowerCase()).sort();
}

function assertAllowlist(res, expected) {
	assert.deepEqual(headerNames(res), [...expected].map((name) => name.toLowerCase()).sort());
	assert.equal(res.headers.get("Set-Cookie"), null);
	assert.equal(typeof res.headers.getAll === "function" ? res.headers.getAll("Set-Cookie").length : 0, 0);
}

const WKD_OK_HEADERS = ["content-type", "access-control-allow-origin", "cache-control"];

test("WKD responses send only the allowlisted headers", async () => {
	const cases = [
		["GET", 200, "https://example.org/.well-known/openpgpkey/hu/" + HASH + "?l=Joe.Doe"],
		["HEAD", 200, "https://example.org/.well-known/openpgpkey/hu/" + HASH + "?l=Joe.Doe"],
		["GET", 404, "https://example.org/.well-known/openpgpkey/hu/" + HASH + "?l=Joe.Doe"],
		["HEAD", 404, "https://example.org/.well-known/openpgpkey/hu/" + HASH + "?l=Joe.Doe"],
		["GET", 200, "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/" + HASH + "?l=Joe.Doe"],
		["HEAD", 200, "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/" + HASH + "?l=Joe.Doe"],
		["GET", 404, "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/" + HASH + "?l=Joe.Doe"],
		["HEAD", 404, "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/" + HASH + "?l=Joe.Doe"],
		["GET", 200, "https://example.org/.well-known/openpgpkey/policy"],
		["HEAD", 200, "https://openpgpkey.example.org/.well-known/openpgpkey/example.org/policy"],
	];
	for (const [method, status, url] of cases) {
		upstream = () => leakyUpstream(status);
		const res = await worker.fetch(req(url, method), ENV);
		assert.equal(res.status, status, `${method} ${url}`);
		assertAllowlist(res, WKD_OK_HEADERS);
		assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
		assert.equal(
			res.headers.get("Cache-Control"),
			status === 404 ? "public, max-age=300" : "public, max-age=3600",
			`${method} ${url}`
		);
		assert.equal(
			res.headers.get("Content-Type"),
			status === 404 ? "text/plain; charset=UTF-8" : "application/octet-stream"
		);
		if (method === "HEAD") assert.equal(res.headers.get("Content-Length"), null, url);
		if (method === "GET" && status === 200 && url.includes("/hu/")) {
			assert.deepEqual(new Uint8Array(await res.arrayBuffer()), KEY);
		}
	}
});

test("WKD 429 keeps Retry-After and upstream Cache-Control only", async () => {
	upstream = () => leakyUpstream(429, {
		"Cache-Control": "no-store",
		"Retry-After": "30",
		Expires: "0",
		Pragma: "no-cache",
	});
	for (const url of [
		`https://example.org/.well-known/openpgpkey/hu/${HASH}?l=Joe.Doe`,
		`https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/${HASH}?l=Joe.Doe`,
	]) {
		const res = await worker.fetch(req(url), ENV);
		assert.equal(res.status, 429, url);
		assertAllowlist(res, [
			"content-type",
			"access-control-allow-origin",
			"cache-control",
			"retry-after",
		]);
		assert.equal(res.headers.get("Cache-Control"), "no-store");
		assert.equal(res.headers.get("Retry-After"), "30");
	}
});

test("multi-label domain example.co.uk works on advanced, direct and .asc", async () => {
	const env = { DOMAINS: "example.co.uk" };
	let res = await worker.fetch(
		req(`https://openpgpkey.example.co.uk/.well-known/openpgpkey/example.co.uk/hu/${HASH}?l=Joe.Doe`),
		env
	);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/example.co.uk/hu/${HASH}?l=Joe.Doe`);
	assert.deepEqual(new Uint8Array(await res.arrayBuffer()), KEY);

	calls = [];
	res = await worker.fetch(
		req(`https://example.co.uk/.well-known/openpgpkey/hu/${HASH}?l=Joe.Doe`),
		env
	);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/example.co.uk/hu/${HASH}?l=Joe.Doe`);

	calls = [];
	res = await worker.fetch(req("https://openpgpkey.example.co.uk/joe.asc"), env);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/example.co.uk/hu/n4w4kuq9ejc3kmthngg8ccja7y5j8i97?l=joe`);
	assert.match(await res.text(), /BEGIN PGP PUBLIC KEY BLOCK/);
});

test("Punycode domain works on advanced, direct and .asc", async () => {
	const domain = "xn--rksmrgs-5wao1o.se";
	const env = { DOMAINS: domain };
	let res = await worker.fetch(
		req(`https://openpgpkey.${domain}/.well-known/openpgpkey/${domain}/hu/${HASH}?l=Joe.Doe`),
		env
	);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/${domain}/hu/${HASH}?l=Joe.Doe`);
	assert.deepEqual(new Uint8Array(await res.arrayBuffer()), KEY);

	calls = [];
	res = await worker.fetch(
		req(`https://${domain}/.well-known/openpgpkey/hu/${HASH}?l=Joe.Doe`),
		env
	);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/${domain}/hu/${HASH}?l=Joe.Doe`);

	calls = [];
	res = await worker.fetch(req(`https://openpgpkey.${domain}/joe.asc`), env);
	assert.equal(res.status, 200);
	assert.equal(calls[0].url, `https://api.protonmail.ch/.well-known/openpgpkey/${domain}/hu/n4w4kuq9ejc3kmthngg8ccja7y5j8i97?l=joe`);
	assert.match(await res.text(), /BEGIN PGP PUBLIC KEY BLOCK/);
});
