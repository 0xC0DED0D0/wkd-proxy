import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";

const ENV = { DOMAINS: "example.org, Example.NET" };
const HASH = "iy9q119eutrkn8s1mk4r39qejnbu3n5q";
const KEY = new TextEncoder().encode("123456789");

let calls;
let upstream;
const realFetch = globalThis.fetch;

beforeEach(() => {
	calls = [];
	upstream = () => new Response(KEY, { status: 200, headers: { "Content-Type": "application/octet-stream" } });
	globalThis.fetch = async (input, init = {}) => {
		calls.push({ url: String(input), init });
		return upstream(String(input), init);
	};
});

afterEach(() => {
	globalThis.fetch = realFetch;
});

function req(url, method = "GET") {
	return new Request(url, { method, redirect: "manual" });
}

function assertNoRedirect(res) {
	assert.ok(res.status < 300 || res.status >= 400, `unexpected redirect status ${res.status}`);
	assert.equal(res.headers.get("Location"), null);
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
	const bytes = Uint8Array.from(atob(body.join("")), (c) => c.charCodeAt(0));
	assert.deepEqual(bytes, KEY);
	// CRC-24/OPENPGP check value for "123456789" is 0x21CF02.
	assert.equal(lines.at(-2), "=Ic8C");
	assert.equal(lines.at(-2), "=" + crcBase64(bytes));
});

test(".asc: long key is wrapped at 64 characters and round-trips", async () => {
	const big = Uint8Array.from({ length: 1000 }, (_, i) => (i * 37) & 255);
	upstream = () => new Response(big, { status: 200 });
	const text = await (await worker.fetch(req("https://openpgpkey.example.org/joe.asc"), ENV)).text();
	const lines = text.trimEnd().split("\n");
	const body = lines.slice(2, -2);
	assert.ok(body.length > 1);
	for (const l of body) assert.ok(l.length <= 64);
	const bytes = Uint8Array.from(atob(body.join("")), (c) => c.charCodeAt(0));
	assert.deepEqual(bytes, big);
	assert.equal(lines.at(-2), "=" + crcBase64(big));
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

test(".asc: misplaced dots, controls and invalid bytes return 404", async () => {
	for (const path of [
		"/.a.asc",
		"/a..asc",
		"/a..b.asc",
		"/a%0A.asc",
		"/%00a.asc",
		"/a%20b.asc",
		"/%FF.asc",
		"/.%C3%A5.asc",
		"/%C3%A5..asc",
		"/%C3%A5..b.asc",
		"/a%C2%80b.asc",
		"/a%C2%A0b.asc",
		"/a%E2%80%8Bb.asc",
		"/a%E2%80%AEb.asc",
		"/%ED%A0%80.asc",
	]) {
		const res = await worker.fetch(req("https://openpgpkey.example.org" + path), ENV);
		assert.equal(res.status, 404, path);
		assert.equal(await res.text(), "Not found", path);
		assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*", path);
	}
	assert.equal(calls.length, 0);
});

test(".asc: non-ASCII local parts are accepted with the WKD hash and l", async () => {
	const cases = [
		["/%C3%A5sa.asc", "åsa", "e7ehiap7eo8frgh3ea9jhcnkhjpae4xw"],
		["/%C3%84.asc", "Ä", "s9fme9jo7eezrmouord47paj9xhd37rm"],
		["/%D0%B0.asc", "а", "kg4qi1ck9bbfdt8keq9g3q4rjzyqftno"],
		["/caf%C3%A9.asc", "café", "6o1rkkwsqqeaa5ajsdg7gs3yz48gi36z"],
		["/Joe.%C3%84.asc", "Joe.Ä", "3tq5rizmzko7f3nuxnm46ua6zb1x185d"],
		["/%C3%A5sa.b.asc", "åsa.b", "ht651y5deybe4zji7ciu3kbjo6jycy8t"],
	];
	for (const [path, local, hash] of cases) {
		calls = [];
		const res = await worker.fetch(req("https://openpgpkey.example.org" + path), ENV);
		assert.equal(res.status, 200, path);
		assert.equal(calls.length, 1, path);
		const upstream = new URL(calls[0].url);
		assert.equal(upstream.pathname, `/.well-known/openpgpkey/example.org/hu/${hash}`, path);
		assert.equal(upstream.searchParams.get("l"), local, path);
	}
});

test(".asc: non-ASCII upper case is left unchanged in the hash", async () => {
	const res = await worker.fetch(req("https://openpgpkey.example.org/%C3%84.asc"), ENV);
	assert.equal(res.status, 200);
	const upstream = new URL(calls[0].url);
	assert.equal(upstream.pathname, "/.well-known/openpgpkey/example.org/hu/s9fme9jo7eezrmouord47paj9xhd37rm");
	assert.equal(upstream.searchParams.get("l"), "Ä");
	assert.equal(upstream.pathname.endsWith("1ax4rm5bwizbuh9i9nd81ypctu46pwe9"), false);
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

// Independent CRC-24 (RFC 9580, section 6.1) for checking the Worker's output.
function crcBase64(bytes) {
	let crc = 0xb704ce;
	for (const b of bytes) {
		crc ^= b << 16;
		for (let i = 0; i < 8; i++) {
			crc <<= 1;
			if (crc & 0x1000000) crc ^= 0x1864cfb;
		}
	}
	crc &= 0xffffff;
	return btoa(String.fromCharCode((crc >> 16) & 255, (crc >> 8) & 255, crc & 255));
}
