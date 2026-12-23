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
