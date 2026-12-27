#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Steven Ng
// Serve the FreeBSD/Wasm NSH console on 127.0.0.1: the site `nsh package`
// built from freebsd/nsh (at /freebsd/app/), the SDK straight from js/
// (TypeScript stripped by Node, no bundler), boot.json, and the two images it
// names from a local directory (at /freebsd/assets/). Usage:
//   node freebsd/serve.ts --assets DIR [--port N]   then open http://127.0.0.1:N/freebsd/app/

import { existsSync, readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const arg = (name: string) => {
	const i = process.argv.indexOf(`--${name}`);
	return i > 0 ? process.argv[i + 1] : undefined;
};
const assets = arg("assets");
const port = Number(arg("port") ?? 8730);
const site = path.join(root, "freebsd/nsh/.nsh/out/FreeBSD");
if (!assets || !existsSync(assets)) {
	console.error("usage: node freebsd/serve.ts --assets DIR [--port N]   (DIR holds the files freebsd/boot.json names)");
	process.exit(1);
}
if (!existsSync(path.join(site, "index.html"))) {
	console.error("no NSH site: run `nsh package App.tsx --target web` in freebsd/nsh first");
	process.exit(1);
}
const boot = JSON.parse(readFileSync(path.join(root, "freebsd/boot.json"), "utf8"));
const images = new Set<string>([boot.kernel.file, boot.root.file]);
for (const f of images) if (!existsSync(path.join(assets, f))) console.error(`warning: ${path.join(assets, f)} does not exist`);

const types: Record<string, string> = {
	".html": "text/html; charset=utf-8", ".ts": "text/javascript; charset=utf-8", ".js": "text/javascript; charset=utf-8",
	".mjs": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json",
	".webmanifest": "application/manifest+json", ".wasm": "application/wasm", ".png": "image/png", ".svg": "image/svg+xml",
};

/** The file a URL path names, or undefined: only these places are served. */
function resolve(p: string): string | undefined {
	const inside = (dir: string, rel: string) => {
		const f = path.resolve(dir, rel);
		return f.startsWith(dir + path.sep) ? f : undefined;
	};
	if (p === "/freebsd/boot.json") return path.join(root, "freebsd/boot.json");
	if (p.startsWith("/freebsd/assets/")) {
		const name = p.slice("/freebsd/assets/".length);
		return images.has(name) ? path.join(assets!, name) : undefined;
	}
	if (p.startsWith("/freebsd/app/")) return inside(site, p.slice("/freebsd/app/".length).replace(/^$|\/$/, "$&index.html"));
	if (p.startsWith("/js/")) return inside(path.join(root, "js"), p.slice(4));
	return undefined;
}

createServer(async (req, res) => {
	try {
		// Inside the try: a malformed percent-encoding is a 404, not an uncaught rejection.
		const p = decodeURIComponent(new URL(req.url ?? "/", "http://localhost").pathname);
		if (p === "/" || p === "/freebsd" || p === "/freebsd/" || p === "/freebsd/app") {
			res.writeHead(302, { location: "/freebsd/app/" }).end();
			return;
		}
		const file = resolve(p);
		if (!file) throw new Error("not served");
		let body: string | Buffer = await readFile(file);
		const ext = path.extname(file);
		if (ext === ".ts") body = stripTypeScriptTypes(body.toString("utf8"), { mode: "strip" });
		res.writeHead(200, { "content-type": types[ext] ?? "application/octet-stream", "cache-control": "no-cache" }).end(body);
	} catch {
		res.writeHead(404).end();
	}
}).listen(port, "127.0.0.1", () => console.log(`http://127.0.0.1:${port}/freebsd/app/`));
