// Minimal lint without extra dependencies:
// - JavaScript files must parse (node --check).
// - JS, JSON and JSONC files are indented with tabs, never spaces.
// - No trailing whitespace, and files end with a newline.
import { execFileSync } from "node:child_process";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, extname } from "node:path";

const ROOTS = ["package.json", "wrangler.jsonc", "src", "test", "scripts"];
const EXTS = new Set([".js", ".mjs", ".json", ".jsonc"]);

function collect(path) {
	if (statSync(path).isDirectory()) {
		return readdirSync(path).flatMap((name) => collect(join(path, name)));
	}
	return EXTS.has(extname(path)) ? [path] : [];
}

const files = ROOTS.flatMap(collect);
const problems = [];

for (const file of files) {
	const text = readFileSync(file, "utf8");
	if (!text.endsWith("\n")) problems.push(`${file}: missing final newline`);
	text.split("\n").forEach((line, i) => {
		// Allow " * " continuation lines inside block comments.
		if (/^\t* +(?!\*)\S/.test(line)) {
			problems.push(`${file}:${i + 1}: indented with spaces`);
		}
		if (/[ \t]+$/.test(line)) problems.push(`${file}:${i + 1}: trailing whitespace`);
	});
	if (extname(file) === ".js") {
		try {
			execFileSync(process.execPath, ["--check", file], { stdio: "pipe" });
		} catch (err) {
			problems.push(`${file}: syntax error\n${err.stderr}`);
		}
	}
}

if (problems.length) {
	console.error(problems.join("\n"));
	process.exit(1);
}
console.log(`lint: ${files.length} files OK`);
