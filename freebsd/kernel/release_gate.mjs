#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Fail-closed aggregate release gate for an isolated FreeBSD/Wasm release-candidate
// distribution bundle (freebsd/kernel/out/release-candidate/).
//
// Consumes independent component gate reports ONLY when cryptographic hashes match:
//   1. Bundle hygiene & explicit distribution allowlist (no symlinks, no unlisted
//      files, no PLAN.md / legacy GPL / dev-control / el0-test / omitted NSH assets)
//   2. Host exact-MIT static closure (host_allowlist.mjs) + Wasm 26-import / 5-export policy
//   3. Complete bundled verbatim LICENSES/ texts and NOTICES.txt
//   4. SPDX 2.3 + CycloneDX 1.5 SBOM completeness, exact SHA-256, zero GPL/unknown,
//      AND exact match against dynamically derived component SPDX grant expressions
//      (no abbreviated hard-coded lists; no NOASSERTION on components with passed gates)
//   5. Independent Kernel Closure Gate (kclosure.py summary.json + release-binding.json)
//      bound strictly to bundle kernel32.wasm SHA-256 + relinked kernel64 + notices.txt
//      + report artifact digests + zero GPL/unknown licenses
//   6. Independent Root Closure + Final ELF Binding Gate (authoritative closure.py
//      --root-tar summary["root-tar"]) bound strictly to bundle initrd.tar SHA-256,
//      full ustar archive audit (no symlinks, no duplicate entry names, no escaping
//      paths, every hardlink targeting an existing verified regular file), 1:1 program
//      path + SHA-256 hash match, zero vetoes/unresolved/problems across every shipped
//      binary plus embedded reroot_seed, and root closure report artifact digests.
//      A bundle of the complete system has system/ instead of initrd.tar: its disk
//      and the report of freebsd/system/inventory.py on it, both pinned in PIN.json
//      system, every license of the report's tables, and its notices byte for byte
//   7. Independent NSH 0.9.0 Closure Gate (nshclosure.py summary.json + files.tsv
//      + vetoes.txt) bound strictly to PIN.json runtime sha256 AND every shipped
//      nsh/ file hash + origin/license attribution (rejecting unresolved/vetoed status
//      and any disallowed/GPL selected license)
//   8. Independent Package Set Gate (freebsd/root/build.sh pkgset): absent, or pkg/
//      exactly the root's /usr/share/fbsd-pkg/MANIFEST.tsv files, each program bound
//      by its closure's summary["root-tar"] (pkgset.tar), the closure summary pinned in
//      PIN.json pkgset, report files 1:1, 0 vetoes, and notices.tsv rows under the
//      license policy with LICENSES/pkg-notices/ a byte copy of its notices/
//
// Exit code:
//   0  ONLY if release_approved === true (all 8 checks PASS)
//      OR if --emit-report-only is passed (still writes release_approved: false).
//   1  Otherwise (fail-closed).

import { createHash } from "node:crypto";
import { closeSync, existsSync, lstatSync, openSync, readdirSync, readFileSync, readSync, realpathSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import { auditNodeHostClosure, bundleHost } from "./host_allowlist.mjs";
import { verifyHostContractAgainstArtifacts } from "./host_contract.mjs";
import { parseSpdxExpression, validateSbomDocuments } from "./sbom_schema_validate.mjs";
import {
	BLOCKED_DEV_AND_LEGACY_HASHES,
	CANDIDATE_MANIFEST_SCHEMA,
	CANDIDATE_POLICY_ID,
	POLICY_ALLOWED_WASM_IMPORTS,
} from "./serve_candidate.mjs";

const POLICY_IMPORT_SET = new Set(POLICY_ALLOWED_WASM_IMPORTS);
const REQUIRED_EXPORTS = [
	"_start",
	"__heap_base",
	"__indirect_function_table",
	"ret_from_fork",
	"wasm_host_irqs",
];

export const REQUIRED_BUNDLE_LICENSES = Object.freeze([
	"LICENSES/ALMANACK-MIT.txt",
	"LICENSES/ARMUSER-LICENSE.txt",
	"LICENSES/ARMUSER-THIRD-PARTY-NOTICES.txt",
	"LICENSES/CONCURRENCYKIT-LICENSE.txt",
	"LICENSES/FREEBSD-15.2-COPYRIGHT.txt",
	"LICENSES/FREEBSD-16-COPYRIGHT.txt",
	"LICENSES/NSH-LICENSE-APACHE.txt",
	"LICENSES/RUST-APACHE-2.0.txt",
	"LICENSES/RUST-COMPILER-BUILTINS-LICENSE.txt",
	"LICENSES/RUST-COPYRIGHT-LIBRARY.html",
	"LICENSES/RUST-LLVM-EXCEPTION.txt",
	"LICENSES/RUST-MIT.txt",
]);

const FORBIDDEN_PATH_PATTERNS = [
	/(^|\/)PLAN\.md$/i,
	/(^|\/)HOST_ABI\.md$/i,
	/(^|\/)boot\.json$/,
	/(^|\/)serve\.ts$/,
	/(^|\/)unkernel\.wasm$/,
	/(^|\/)el0-test(\/|$)/,
	/(^|\/)root-dev\.tar$/,
	/(^|\/)root-official\.tar$/,
	/nsh-(syntaxes|math)\./i,
	/(^|\/)pnpm-lock\.yaml$/,
	/(^|\/)node_modules(\/|$)/,
	/(^|\/)sbom-validator(\/|$)/,
	/(^|\/)setup_sbom_validator\.sh$/,
	/(^|\/)wisp_test_server\.mjs$/,
];

const GPL_FAMILY_RE = /(^|[^A-Za-z0-9])(A?L?GPL|GNU\s+(General|Lesser|Affero)\s+Public|Copyleft|CDDL|MPL|EPL|EUPL|OSL|CPAL|CC-BY-SA)([^A-Za-z0-9]|$)/i;
// The one copyleft license the gate lets through, for one shipped file only:
// Mozilla's root certificates (MPL-2.0) of the pinned FreeBSD tree
// (secure/caroot/trusted/*.pem; with the license's text, caroot/MPL-2.0.txt,
// in the notices), as the interactive root's
// /usr/share/certs/cert.pem, the CA bundle, which unkernel's distro images
// ship too (ca-certificates). Approved by the project owner on 2026-12-26.
// A root notices row passes it only if its source matches `sourceRe`, its
// license is exactly `license`, and freebsd/root/scoped-allow.tsv scopes that
// token to that source; the bundle's initrd.tar (and its SBOM entries) carries
// it only when initrd.tar is the pinned interactive root, which has `rootFile`.
// MPL-2.0 anywhere else, and every other copyleft license, stays vetoed.
export const SCOPED_COPYLEFT = Object.freeze({
	license: "MPL-2.0",
	// The certificates, and the license's own text (freebsd/root/caroot/SOURCES.tsv).
	sourceRe: /^(?:secure\/caroot\/trusted\/[A-Za-z0-9_.-]+\.pem|freebsd\/root\/caroot\/MPL-2\.0\.txt)$/,
	rootFile: "usr/share/certs/cert.pem",
});

/** `expr` with every standalone `lic` token removed, for the copyleft test only. */
function withoutLicenseToken(expr, lic) {
	const esc = lic.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
	return expr.replace(new RegExp(`(?<![A-Za-z0-9.+-])${esc}(?![A-Za-z0-9.+-])`, "g"), " ");
}

/** True if `s` names a copyleft license other than `allowed` (a SCOPED_COPYLEFT license or null). */
/** `list` by `key`. Two entries of one key are an error: only one of them would be looked at. */
function byKey(list, key, what, errors) {
	const map = new Map();
	for (const x of list ?? []) {
		const k = key(x);
		if (map.has(k)) errors.push(`${what} is there twice: ${k}`);
		map.set(k, x);
	}
	return map;
}

function copyleftIn(s, allowed = null) {
	return GPL_FAMILY_RE.test(allowed ? withoutLicenseToken(String(s), allowed) : String(s));
}

/**
 * SCOPED_COPYLEFT.license if a root carries it as allowed: its notices rows
 * scoped it (`activeScopedTokens`, rows checked by parseRootNoticesTsv), the
 * root is the pinned interactive one, and its root-tar binds
 * SCOPED_COPYLEFT.rootFile as a regenerated file; else null.
 */
export function rootScopedCopyleft({ activeScopedTokens, rootTarFiles, initrdSha, trustedPin }) {
	const lic = SCOPED_COPYLEFT.license;
	if (!activeScopedTokens?.has(lic)) return null;
	const pinned = trustedPin?.root_gate?.interactive?.initrd_sha256;
	if (!pinned || initrdSha !== pinned) return null;
	if (rootTarFiles?.[SCOPED_COPYLEFT.rootFile]?.kind !== "generated") return null;
	return lic;
}

const UNKNOWN_LICENSE_RE = /(^|[^A-Za-z0-9])(UNKNOWN|UNLICENSED|UNRECOGNIZED|NONE|PROPRIETARY|NO[-_ ]?LICENSE|VETO|UNATTRIBUTED)([^A-Za-z0-9]|$)/i;

// Exact reviewed legacy non-SPDX aliases emitted by kclosure.py and freebsd/root/closure.py.
// Normalized ONLY at lexical token boundaries prior to strict SPDX grammar parsing
// (never replacing substrings inside canonical LicenseRef-* identifiers or stripping parens).
const LEGACY_AUDIT_ALIAS_RULES = Object.freeze([
	[/(?<![A-Za-z0-9_.-])Apache-2\.0\(no SPDX\)(?![A-Za-z0-9_.-])/g, "Apache-2.0"],
	[/(?<![A-Za-z0-9_.-])BSD-2-Clause\(no SPDX\)(?![A-Za-z0-9_.-])/g, "BSD-2-Clause"],
	[/(?<![A-Za-z0-9_.-])BSD-3-Clause\(no SPDX\)(?![A-Za-z0-9_.-])/g, "BSD-3-Clause"],
	[/(?<![A-Za-z0-9_.-])BSD-4-Clause\(no SPDX\)(?![A-Za-z0-9_.-])/g, "BSD-4-Clause"],
	[/(?<![A-Za-z0-9_.-])BSD-4\.3TAHOE(?![A-Za-z0-9_.-])/g, "LicenseRef-BSD-4.3TAHOE"],
	[/(?<![A-Za-z0-9_.-])HPND-style\(no SPDX\)(?![A-Za-z0-9_.-])/g, "HPND"],
	[/(?<![A-Za-z0-9_.-])ISC-style\(no SPDX\)(?![A-Za-z0-9_.-])/g, "ISC"],
	[/(?<![A-Za-z0-9_.-])MIT-style\(no SPDX\)(?![A-Za-z0-9_.-])/g, "MIT"],
	[/(?<![A-Za-z0-9_.-])public-domain\(no SPDX\)(?![A-Za-z0-9_.-])/g, "LicenseRef-public-domain"],
]);

export const ALLOWED_SPDX_LICENSES = new Set([
	"0BSD",
	"Apache-2.0",
	"BSD-1-Clause",
	"BSD-2-Clause",
	"BSD-3-Clause",
	"BSD-4-Clause",
	"HPND",
	"ISC",
	"LicenseRef-BSD-4.3TAHOE",
	"LicenseRef-public-domain",
	"MIT",
	"MIT-CMU",
	"RSA-MD",
]);

const ALLOWED_SPDX_EXCEPTIONS = new Set([
	"LLVM-exception",
]);

// NSH-only additional SPDX allowlist matching freebsd/nsh-license/spdx-allow-nsh.tsv
// (kernel and root gates strictly remain on ALLOWED_SPDX_LICENSES plus path-scoped
// exceptions from their checked-in scoped-allow.tsv tables).
export const ALLOWED_NSH_SPDX_LICENSES = new Set([
	...ALLOWED_SPDX_LICENSES,
	"Unicode-3.0",
	"Zlib",
	"CC0-1.0",
]);

const RELEASE_GATE_HERE = path.dirname(fileURLToPath(import.meta.url));
const TRUSTED_SOURCE_PIN_PATH = path.join(RELEASE_GATE_HERE, "PIN.json");
const KERNEL_SCOPED_ALLOW_PATH = path.join(RELEASE_GATE_HERE, "license", "scoped-allow.tsv");
const ROOT_SCOPED_ALLOW_PATH = path.resolve(RELEASE_GATE_HERE, "..", "root", "scoped-allow.tsv");

/**
 * Load a checked-in path-scoped license allowlist (`scoped-allow.tsv`):
 *   - kernel: `token\tpath\texpression\tnotice\tnote` (5 cols)
 *   - root:   `token\tpath\tfound\texpression\tnotice\tnote` (6 cols)
 * Returns Map<sourcePath, Set<spdxToken>>. Anchored to checked-in source files.
 */
function loadScopedAllowTsv(tsvPath, minCols) {
	if (!existsSync(tsvPath)) {
		throw new Error(`Missing required checked-in scoped-allow.tsv: ${tsvPath}`);
	}
	const byPath = new Map();
	const lines = readFileSync(tsvPath, "utf8").split(/\r?\n/);
	for (const raw of lines) {
		const line = raw.trim();
		if (!line || line.startsWith("#")) continue;
		const cols = raw.split("\t");
		if (cols.length < minCols) {
			throw new Error(`Malformed scoped-allow.tsv row in ${tsvPath}: ${raw}`);
		}
		const token = cols[0].trim();
		const srcPath = cols[1].trim();
		if (!token || !srcPath) {
			throw new Error(`Empty token or path in ${tsvPath}: ${raw}`);
		}
		if (!byPath.has(srcPath)) byPath.set(srcPath, new Set());
		byPath.get(srcPath).add(token);
	}
	return byPath;
}

const KERNEL_SCOPED_ALLOW = loadScopedAllowTsv(KERNEL_SCOPED_ALLOW_PATH, 5);
const ROOT_SCOPED_ALLOW = loadScopedAllowTsv(ROOT_SCOPED_ALLOW_PATH, 6);

function collectUsedScopedTokens(expr, scopedTokens, outSet) {
	if (!scopedTokens || scopedTokens.size === 0) return;
	const ast = parseSpdxExpression(normalizeLegacyAuditAliases(expr));
	const visit = (node) => {
		if (!node || typeof node !== "object") return;
		if (node.conjunction) {
			visit(node.left);
			visit(node.right);
		} else if (node.license && scopedTokens.has(node.license) && !ALLOWED_SPDX_LICENSES.has(node.license)) {
			outSet.add(node.license);
		}
	};
	visit(ast);
}

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

/** The size and hashes of a file, read in pieces: a system's disk is too large to hold. */
export function hashFile(file) {
	const sha256 = createHash("sha256"), sha1 = createHash("sha1"), buf = Buffer.allocUnsafe(1 << 20), fd = openSync(file, "r");
	let bytes = 0;
	try {
		for (let n; (n = readSync(fd, buf, 0, buf.length, null)) > 0; bytes += n) {
			sha256.update(buf.subarray(0, n));
			sha1.update(buf.subarray(0, n));
		}
	} finally {
		closeSync(fd);
	}
	return { bytes, sha256: sha256.digest("hex"), sha1: sha1.digest("hex") };
}

function sha256FileIfExists(p) {
	if (!p || !existsSync(p)) return null;
	return sha256Hex(readFileSync(p));
}

function isSha256Hex(v) {
	return typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
}

/**
 * Normalize ONLY exact reviewed legacy audit aliases at lexical token boundaries
 * prior to strict SPDX parsing. Preserves canonical LicenseRef-* IDs and all parens.
 */
function normalizeLegacyAuditAliases(expr) {
	let out = expr;
	for (const [re, spdxId] of LEGACY_AUDIT_ALIAS_RULES) {
		out = out.replace(re, spdxId);
	}
	return out;
}

/**
 * Validate a parsed spdx-expression-parse AST against the strict license and
 * exception allowlists (rejects GPL/copyleft, unknown licenses, invalid WITH RHS,
 * and unallowlisted exceptions).
 */
function validateSpdxAst(node, rawExpr, allowedLicenses = ALLOWED_SPDX_LICENSES, scopedCopyleft = null) {
	if (!node || typeof node !== "object") return `malformed SPDX AST for '${rawExpr}'`;
	if (node.conjunction) {
		return validateSpdxAst(node.left, rawExpr, allowedLicenses, scopedCopyleft) || validateSpdxAst(node.right, rawExpr, allowedLicenses, scopedCopyleft);
	}
	const lic = node.license;
	if (!lic || typeof lic !== "string") return `missing license id in '${rawExpr}'`;
	if (GPL_FAMILY_RE.test(lic) && !(scopedCopyleft && lic === scopedCopyleft && !node.plus && node.exception === undefined)) {
		return `forbidden GPL/copyleft license '${lic}' in '${rawExpr}'`;
	}
	if (UNKNOWN_LICENSE_RE.test(lic)) return `unknown/unrecognized license '${lic}' in '${rawExpr}'`;
	if (!allowedLicenses.has(lic)) return `unallowlisted license '${lic}' in '${rawExpr}'`;
	if (node.plus) return `unsupported '+' operator on '${lic}' in '${rawExpr}'`;
	if (node.exception !== undefined) {
		if (!ALLOWED_SPDX_EXCEPTIONS.has(node.exception)) {
			return `unallowlisted SPDX exception '${node.exception}' in '${rawExpr}'`;
		}
	}
	return null;
}

/**
 * Audit a license expression from a kernel/root/NSH gate report using the
 * established pinned `spdx-expression-parse` grammar (enforcing balanced parens,
 * valid `WITH <exception>` grammar, and strict license/exception allowlists).
 */
export function checkReportLicenseExpr(expr, { allowedLicenses = ALLOWED_SPDX_LICENSES, scopedCopyleft = null } = {}) {
	if (typeof expr !== "string" || !expr.trim()) return "empty license expression";
	if (scopedCopyleft !== null && scopedCopyleft !== SCOPED_COPYLEFT.license) return `scopedCopyleft '${scopedCopyleft}' is not SCOPED_COPYLEFT`;
	if (scopedCopyleft && !allowedLicenses.has(scopedCopyleft)) return `scopedCopyleft '${scopedCopyleft}' is not in this check's allowlist`;
	if (copyleftIn(expr, scopedCopyleft)) return `forbidden GPL/copyleft license token in '${expr}'`;
	if (UNKNOWN_LICENSE_RE.test(expr)) return `unknown/unrecognized license token in '${expr}'`;
	const normalized = normalizeLegacyAuditAliases(expr);
	let ast;
	try {
		ast = parseSpdxExpression(normalized);
	} catch (e) {
		return `invalid SPDX grammar in '${expr}': ${e.message}`;
	}
	return validateSpdxAst(ast, expr, allowedLicenses, scopedCopyleft);
}

/**
 * Format a validated spdx-expression-parse AST canonically while preserving
 * exact nested AND / OR precedence semantics (never flattening OR into AND).
 */
function canonicalizeAst(node) {
	if (!node.conjunction) {
		return node.exception ? `${node.license} WITH ${node.exception}` : node.license;
	}
	const op = node.conjunction.toUpperCase(); // "AND" or "OR"
	const collectSameOp = (n, out) => {
		if (n.conjunction && n.conjunction.toUpperCase() === op) {
			collectSameOp(n.left, out);
			collectSameOp(n.right, out);
		} else {
			out.push(n);
		}
	};
	const terms = [];
	collectSameOp(node, terms);
	const formatted = [...new Set(terms.map((t) => {
		const s = canonicalizeAst(t);
		// Parenthesize child compound expressions of different conjunction to preserve exact semantics.
		if (t.conjunction && t.conjunction.toUpperCase() !== op) return `(${s})`;
		return s;
	}))].sort();
	return formatted.join(` ${op} `);
}

/**
 * Dynamically derive the complete, deterministic SPDX conjunction expression from
 * one or more component `licenses` maps using real SPDX AST parsing (preserving
 * nested AND/OR semantics and WITH exceptions, omitting zero reviewed grants).
 */
export function deriveCanonicalSpdxFromReportLicenses(licenseMaps, { allowedLicenses = ALLOWED_SPDX_LICENSES, scopedCopyleft = null } = {}) {
	const topAndConjuncts = new Set();
	const rawKeys = new Set();

	function collectTopAnd(node) {
		if (node.conjunction === "and") {
			collectTopAnd(node.left);
			collectTopAnd(node.right);
		} else if (node.conjunction === "or") {
			topAndConjuncts.add(`(${canonicalizeAst(node)})`);
		} else {
			topAndConjuncts.add(canonicalizeAst(node));
		}
	}

	for (const lm of licenseMaps) {
		if (!lm || typeof lm !== "object") continue;
		for (const expr of Object.keys(lm)) {
			const err = checkReportLicenseExpr(expr, { allowedLicenses, scopedCopyleft });
			if (err) throw new Error(err);
			rawKeys.add(expr);
			const ast = parseSpdxExpression(normalizeLegacyAuditAliases(expr));
			collectTopAnd(ast);
		}
	}
	const sortedConjuncts = [...topAndConjuncts].sort();
	if (sortedConjuncts.length === 0) throw new Error("Cannot derive SPDX expression from empty license map");
	return {
		spdx_expression: sortedConjuncts.join(" AND "),
		conjuncts: sortedConjuncts,
		raw_grant_count: rawKeys.size,
	};
}

/**
 * Parse NSH gate `packages.tsv` (`name\tversion\tclosure\tdeclared\telected\tsymbols\tspdx_lines\tnotice_files`)
 * and dynamically derive the exact canonical SPDX expression across all audited
 * NSH packages using ALLOWED_NSH_SPDX_LICENSES (matching freebsd/nsh-license/spdx-allow-nsh.tsv).
 */
export function deriveCanonicalSpdxFromNshPackagesTsv(packagesTsvPath) {
	if (!packagesTsvPath || !existsSync(packagesTsvPath)) {
		throw new Error(`Missing NSH packages.tsv: ${packagesTsvPath}`);
	}
	const lines = readFileSync(packagesTsvPath, "utf8").split(/\r?\n/).filter(Boolean);
	if (lines.length < 2) throw new Error(`Empty NSH packages.tsv: ${packagesTsvPath}`);
	const header = lines[0].split("\t");
	if (header[0] !== "name" || header[1] !== "version" || header[4] !== "elected" || header[7] !== "notice_files") {
		throw new Error(`Unexpected NSH packages.tsv header: ${lines[0]}`);
	}
	const electedCounts = {};
	const packageSpdxMap = new Map();
	const noticeFilesByPkg = new Map();
	for (const line of lines.slice(1)) {
		const cols = line.split("\t");
		if (cols.length < 8) throw new Error(`Malformed NSH packages.tsv row: ${line}`);
		const pkgKey = `${cols[0]}-${cols[1]}`;
		const elected = cols[4].trim();
		const noticesRaw = cols[7].trim();
		if (!elected || elected === "-") {
			throw new Error(`Missing elected license for NSH package ${pkgKey}`);
		}
		const err = checkReportLicenseExpr(elected, { allowedLicenses: ALLOWED_NSH_SPDX_LICENSES });
		if (err) throw new Error(`NSH package ${pkgKey}: ${err}`);
		const pkgDerived = deriveCanonicalSpdxFromReportLicenses([{ [elected]: 1 }], { allowedLicenses: ALLOWED_NSH_SPDX_LICENSES });
		packageSpdxMap.set(pkgKey, pkgDerived.spdx_expression);
		electedCounts[elected] = (electedCounts[elected] ?? 0) + 1;
		const noticeList = noticesRaw && noticesRaw !== "-"
			? noticesRaw.split(",").map((s) => s.trim()).filter(Boolean)
			: [];
		if (noticeList.length === 0) {
			throw new Error(`Missing notice files for NSH package ${pkgKey}`);
		}
		noticeFilesByPkg.set(pkgKey, noticeList);
	}
	const derived = deriveCanonicalSpdxFromReportLicenses([electedCounts], { allowedLicenses: ALLOWED_NSH_SPDX_LICENSES });
	return {
		...derived,
		package_count: packageSpdxMap.size,
		package_spdx_map: packageSpdxMap,
		notice_files_by_pkg: noticeFilesByPkg,
	};
}

/**
 * Full security & integrity audit of a ustar tar archive (`initrd.tar`):
 *   - Rejects duplicate normalized entry names
 *   - Rejects absolute paths or `..` traversal in entry names or hardlink targets
 *   - Rejects symlinks ('2'), char/block/FIFO ('3','4','6'), PAX/GNU headers ('x','g','L','K'), or unknown typeflags
 *   - Verifies every hardlink ('1') targets an existing regular file in the same archive
 *   - Computes exact byte size and SHA-256 of every regular file entry
 */
export function auditUstarArchive(tarBuf) {
	const regularFiles = new Map();
	const hardlinks = new Map();
	const directories = [];
	const seenNames = new Set();
	const errors = [];

	function normalizeTarPath(raw, kind) {
		if (!raw || raw.includes("\0")) {
			errors.push(`empty or NUL-containing tar ${kind} path`);
			return null;
		}
		if (raw.startsWith("/")) {
			errors.push(`absolute tar ${kind} path forbidden: ${raw}`);
			return null;
		}
		let norm = raw.replace(/^\.\//, "").replace(/\/+$/, "");
		if (!norm) {
			errors.push(`empty normalized tar ${kind} path: ${raw}`);
			return null;
		}
		const segs = norm.split("/");
		if (segs.some((s) => s === "" || s === "." || s === "..")) {
			errors.push(`unsafe traversal/empty segment in tar ${kind} path: ${raw}`);
			return null;
		}
		return norm;
	}

	let off = 0;
	while (off + 512 <= tarBuf.length) {
		const hdr = tarBuf.subarray(off, off + 512);
		if (hdr.every((b) => b === 0)) break;
		const readStr = (start, len) => {
			let end = start;
			while (end < start + len && hdr[end] !== 0) end++;
			return hdr.subarray(start, end).toString("utf8");
		};
		const name = readStr(0, 100);
		const prefix = readStr(345, 155);
		const rawPath = prefix ? `${prefix}/${name}` : name;
		const sizeOct = readStr(124, 12).trim();
		const size = sizeOct ? parseInt(sizeOct, 8) : 0;
		const typeflag = String.fromCharCode(hdr[156]);
		const linkname = readStr(157, 100);

		off += 512;
		if (off + size > tarBuf.length) {
			errors.push(`truncated tar entry data for ${rawPath}`);
			break;
		}
		const data = tarBuf.subarray(off, off + size);
		off += Math.ceil(size / 512) * 512;

		if (typeflag === "x" || typeflag === "g" || typeflag === "L" || typeflag === "K") {
			errors.push(`forbidden PAX/GNU extension tar header '${typeflag}' for ${rawPath}`);
			continue;
		}
		if (typeflag === "2") {
			errors.push(`forbidden symlink in initrd.tar: ${rawPath} -> ${linkname}`);
			continue;
		}
		if (typeflag !== "0" && typeflag !== "\0" && typeflag !== "5" && typeflag !== "1") {
			errors.push(`forbidden special tar entry type '${typeflag}' for ${rawPath}`);
			continue;
		}

		const normPath = normalizeTarPath(rawPath, "entry");
		if (!normPath) continue;
		if (seenNames.has(normPath)) {
			errors.push(`duplicate tar entry name: ${normPath}`);
			continue;
		}
		seenNames.add(normPath);

		if (typeflag === "0" || typeflag === "\0") {
			regularFiles.set(normPath, { bytes: size, sha256: sha256Hex(data) });
		} else if (typeflag === "5") {
			directories.push(normPath);
		} else if (typeflag === "1") {
			const normTarget = normalizeTarPath(linkname, "hardlink target");
			if (normTarget) hardlinks.set(normPath, normTarget);
		}
	}

	for (const [linkPath, targetPath] of hardlinks) {
		if (!regularFiles.has(targetPath)) {
			errors.push(`hardlink '${linkPath}' targets non-regular or missing entry '${targetPath}'`);
		}
	}

	return { regularFiles, hardlinks, directories, errors };
}

/**
 * Walk a directory recursively, returning sorted POSIX relative paths of regular
 * files while collecting any symlinks or non-file entries for fail-closed rejection.
 */
export function walkBundleFiles(rootDir) {
	const files = [];
	const symlinks = [];
	const special = [];
	function walk(dir, prefix) {
		const entries = readdirSync(dir).sort();
		for (const name of entries) {
			const abs = path.join(dir, name);
			const rel = prefix ? `${prefix}/${name}` : name;
			const st = lstatSync(abs);
			if (st.isSymbolicLink()) {
				symlinks.push(rel);
			} else if (st.isDirectory()) {
				walk(abs, rel);
			} else if (st.isFile()) {
				files.push(rel);
			} else {
				special.push(rel);
			}
		}
	}
	walk(rootDir, "");
	return { files, symlinks, special };
}

export function computeSubtreeDigest(bundleDir, prefix, fileHashes) {
	const lines = [];
	for (const rel of Object.keys(fileHashes).sort()) {
		if (rel.startsWith(prefix)) {
			lines.push(`${fileHashes[rel].sha256}  ${rel}\n`);
		}
	}
	return {
		file_count: lines.length,
		tree_sha256: sha256Hex(Buffer.from(lines.join(""), "utf8")),
	};
}

/**
 * Parse the single agreed 6-column `notices.tsv` emitted by `freebsd/kernel/license/knotices.py`:
 *   `notice\tsha256\tkind\tsource\tsource_sha256\tlicense`
 * Validates exact header, 64-hex digests, and strict SPDX license grammar.
 */
export function parseKernelNoticesTsv(noticesTsvPath) {
	if (!noticesTsvPath || !existsSync(noticesTsvPath)) {
		throw new Error(`Missing required kernel notices.tsv: ${noticesTsvPath}`);
	}
	const lines = readFileSync(noticesTsvPath, "utf8").split(/\r?\n/).filter(Boolean);
	if (lines.length < 2) throw new Error(`Empty kernel notices.tsv: ${noticesTsvPath}`);
	const wantHeader = "notice\tsha256\tkind\tsource\tsource_sha256\tlicense";
	if (lines[0] !== wantHeader) {
		throw new Error(`Unexpected kernel notices.tsv header: '${lines[0]}' (expected '${wantHeader}')`);
	}
	const byNoticePath = new Map();
	const activeScopedTokens = new Set();
	for (const line of lines.slice(1)) {
		const cols = line.split("\t");
		if (cols.length !== 6) throw new Error(`Malformed kernel notices.tsv row (expected 6 cols): ${line}`);
		const [noticeRel, sha, kind, source, sourceSha, license] = cols;
		if (!noticeRel.startsWith("notices/")) throw new Error(`Invalid notice path in kernel notices.tsv: ${noticeRel}`);
		if (!isSha256Hex(sha)) throw new Error(`Invalid sha256 in kernel notices.tsv for ${noticeRel}`);
		if (!isSha256Hex(sourceSha)) throw new Error(`Invalid source_sha256 in kernel notices.tsv for ${noticeRel}`);
		const isShipWhole = kind === "ship" && license === "-";
		const isExceptionTemplate = kind === "license-text" && ALLOWED_SPDX_EXCEPTIONS.has(license);
		if (!isShipWhole && !isExceptionTemplate) {
			const scopedForPath = KERNEL_SCOPED_ALLOW.get(source);
			const rowAllowed = scopedForPath ? new Set([...ALLOWED_SPDX_LICENSES, ...scopedForPath]) : ALLOWED_SPDX_LICENSES;
			const licErr = checkReportLicenseExpr(license, { allowedLicenses: rowAllowed });
			if (licErr) throw new Error(`Kernel notices.tsv ${noticeRel} (${source}): ${licErr}`);
			collectUsedScopedTokens(license, scopedForPath, activeScopedTokens);
		}
		byNoticePath.set(noticeRel, { sha256: sha, kind, source, source_sha256: sourceSha, license });
	}
	return { byNoticePath, activeScopedTokens };
}

/**
 * Parse the single agreed 7-column `notices.tsv` emitted by `freebsd/root/notices.py`:
 *   `notice\tsha256\tkind\tsource\tsource_sha256\tlicense\tprograms`
 * Validates exact header, 64-hex digests, and strict SPDX license grammar
 * (with path-scoped exceptions from `freebsd/root/scoped-allow.tsv`).
 */
export function parseRootNoticesTsv(noticesTsvPath) {
	if (!noticesTsvPath || !existsSync(noticesTsvPath)) {
		throw new Error(`Missing required root notices.tsv: ${noticesTsvPath}`);
	}
	const lines = readFileSync(noticesTsvPath, "utf8").split(/\r?\n/).filter(Boolean);
	if (lines.length < 2) throw new Error(`Empty root notices.tsv: ${noticesTsvPath}`);
	const wantHeader = "notice\tsha256\tkind\tsource\tsource_sha256\tlicense\tprograms";
	if (lines[0] !== wantHeader) {
		throw new Error(`Unexpected root notices.tsv header: '${lines[0]}' (expected '${wantHeader}')`);
	}
	const byNoticePath = new Map();
	const dataLicensesBySource = new Map();
	const activeScopedTokens = new Set();
	for (const line of lines.slice(1)) {
		const cols = line.split("\t");
		if (cols.length !== 7) throw new Error(`Malformed root notices.tsv row (expected 7 cols): ${line}`);
		const [noticeRel, sha, kind, source, sourceSha, license, programsRaw] = cols;
		if (!noticeRel.startsWith("notices/")) throw new Error(`Invalid notice path in notices.tsv: ${noticeRel}`);
		if (!isSha256Hex(sha)) throw new Error(`Invalid sha256 in notices.tsv for ${noticeRel}`);
		if (!isSha256Hex(sourceSha)) throw new Error(`Invalid source_sha256 in notices.tsv for ${noticeRel}`);
		if (!(kind === "license-text" && ALLOWED_SPDX_EXCEPTIONS.has(license))) {
			const scopedForPath = ROOT_SCOPED_ALLOW.get(source) ?? (source.startsWith("obj/") ? ROOT_SCOPED_ALLOW.get(source.slice(4)) : undefined);
			const rowAllowed = scopedForPath ? new Set([...ALLOWED_SPDX_LICENSES, ...scopedForPath]) : ALLOWED_SPDX_LICENSES;
			// SCOPED_COPYLEFT: exactly its license, from exactly its sources, scoped there by scoped-allow.tsv.
			const copyleftRow = license === SCOPED_COPYLEFT.license && SCOPED_COPYLEFT.sourceRe.test(source) &&
				!!scopedForPath?.has(SCOPED_COPYLEFT.license);
			const licErr = checkReportLicenseExpr(license, { allowedLicenses: rowAllowed, scopedCopyleft: copyleftRow ? SCOPED_COPYLEFT.license : null });
			if (licErr) throw new Error(`Root notices.tsv ${noticeRel} (${source}): ${licErr}`);
			collectUsedScopedTokens(license, scopedForPath, activeScopedTokens);
		}
		const programs = programsRaw.split(",").map((s) => s.trim()).filter(Boolean);
		byNoticePath.set(noticeRel, { sha256: sha, kind, source, source_sha256: sourceSha, license, programs });
		if (programs.includes("data")) {
			dataLicensesBySource.set(source, { notice: noticeRel, license, sha256: sha });
		}
	}
	return { byNoticePath, dataLicensesBySource, activeScopedTokens };
}

/**
 * Evaluate the complete fail-closed aggregate release gate for `bundleDir`.
 *
 * Security anchor: expected component report summary pins (`kernel_gate`,
 * `root_gate`, `nsh_web`) are ALWAYS loaded from the checked-in trusted source
 * `PIN.json` alongside this module (`freebsd/kernel/PIN.json`), NEVER overridden
 * by caller arguments, `bundleDir/PIN.json`, or caller-supplied reports. The
 * bundled `PIN.json` must match the trusted source `PIN.json` byte-for-byte.
 */
/** The complete system's allowlist: the root's licenses and its own, as system/inventory.py takes them. */
const SYSTEM_ALLOWED = new Set(["root", "system"].flatMap((d) =>
	readFileSync(path.resolve(RELEASE_GATE_HERE, "..", d, "spdx-allow.tsv"), "utf8").split("\n")
		.map((l) => l.split("\t")).filter((c) => c[0] === "license" || c[0] === "notice").map((c) => normalizeLegacyAuditAliases(c[1]))));

/**
 * The licenses in the tables of system/inventory.py (`dir`), as a map for
 * deriveCanonicalSpdxFromReportLicenses(), and SCOPED_COPYLEFT.license if files
 * of the image have it: only files that are Mozilla's certificates, or made of
 * nothing else, may. Throws on any other copyleft and any license not allowed.
 */
export function systemLicenses(dir) {
	const licenses = {}, { license: scoped, sourceRe } = SCOPED_COPYLEFT, allowed = new Set([...SYSTEM_ALLOWED, scoped]);
	let copyleft = null;
	for (const [name, head] of [["files.tsv", "path\tkind\tlicense\tbasis\tsha256\torigin"], ["sources.tsv", "path\tkind\tlicense\tbasis\tsha256"]]) {
		const [first, ...rows] = readFileSync(path.join(dir, name), "utf8").trimEnd().split("\n");
		if (first !== head || rows.length === 0) throw new Error(`${name}: not a table of system/inventory.py`);
		for (const row of rows) {
			const [file, kind, expr, , , origin = ""] = row.split("\t");
			// Programs have the licenses of sources.tsv; an empty file has none.
			if (expr === "-" && name === "files.tsv" && (kind === "built" || kind === "empty")) continue;
			const certs = expr === scoped && kind === "src" && origin !== "" && origin.split(" ").every((s) => sourceRe.test(s) && ROOT_SCOPED_ALLOW.get(s)?.has(scoped));
			const err = checkReportLicenseExpr(expr, { allowedLicenses: allowed, scopedCopyleft: certs ? scoped : null });
			if (err) throw new Error(`${name}: ${file}: ${err}`);
			if (certs) copyleft = scoped;
			licenses[expr] = (licenses[expr] ?? 0) + 1;
		}
	}
	return { licenses, copyleft, allowed };
}

/** The size of the disk in a kwsparse file, from its header. */
export function sparseDiskBytes(file) {
	const head = Buffer.alloc(24), fd = openSync(file, "r");
	try { readSync(fd, head, 0, 24, 0); } finally { closeSync(fd); }
	if (head.toString("latin1", 0, 8) !== "KWSPARS1") throw new Error(`${file} is not a kwsparse image`);
	return Number(head.readBigUInt64LE(8));
}

/** What manifest.json and host_contract.json say of the system's disk `rel` in the bundle, from the file itself. */
export function systemRootDisk(bundleDir, rel, { bytes, sha256 }, imageSha256) {
	return { file: rel, bytes, sha256, logical_bytes: sparseDiskBytes(path.join(bundleDir, rel)), image_sha256: imageSha256 };
}

/**
 * Gate 6 for the bundle of the complete system: system/ holds one file, the
 * disk that PIN.json's `system` names; `dir` is the report of system/inventory.py
 * on it, also pinned, without a problem; the licenses are those allowed, read from
 * the report's tables; and the bundle has the report's notices, byte for byte.
 */
/** SPDX's hasExtractedLicensingInfos for the system's own licenses: the words of each, from the inventory's license-texts.json. */
export function systemLicenseInfos(dir) {
	const told = JSON.parse(readFileSync(path.join(dir, "license-texts.json"), "utf8"));
	return Object.keys(told).sort().map((id) => {
		if (!/^LicenseRef-[A-Za-z0-9.-]+$/.test(id) || !(told[id].length > 0) || !told[id].every((t) => t.source && t.text?.trim())) throw new Error(`license-texts.json: ${id} has no text`);
		return {
			licenseId: id,
			name: `${id.slice("LicenseRef-".length)} (a notice in FreeBSD's source)`,
			extractedText: told[id].map((t) => t.text).join("\n\n"),
			comment: `The notices, in this order, of: ${told[id].map((t) => t.source).join(", ")}.`,
		};
	});
}

function evaluateSystemGate({ dir, fileHashes, pin }) {
	const errors = [], shipped = Object.keys(fileHashes).filter((f) => f.startsWith("system/"));
	const gate = { status: "rejected", inventory_dir: dir ? path.resolve(dir) : null, disk: shipped[0] ?? null, disk_sha256: fileHashes[shipped[0]]?.sha256 ?? null,
		summary_sha256: null, notices: null, derived_spdx_expression: null, errors };
	const done = (extra = {}) => { if (errors.length === 0) gate.status = "pass"; return { gate, derived: null, copyleft: null, allowed: new Set(), ...extra }; };
	const want = pin.system ?? {};
	for (const k of ["inventory_summary_sha256", "sparse_sha256", "image_sha256"]) {
		if (!isSha256Hex(want[k])) errors.push(`system_not_pinned: trusted PIN.json has no system.${k}`);
	}
	if (shipped.length !== 1) errors.push(`system/ must hold the disk and nothing else: ${shipped.join(", ")}`);
	else if (gate.disk_sha256 !== want.sparse_sha256) errors.push(`system_disk_not_pinned: ${shipped[0]} is ${gate.disk_sha256}, PIN.json system.sparse_sha256 is ${want.sparse_sha256}`);
	if (shipped[0] !== `system/fbsd-${gate.disk_sha256?.slice(0, 16)}.kwsparse`) errors.push(`system_disk_name: ${shipped[0]} is not named after its content`);
	if (!dir || !existsSync(path.join(dir, "summary.json"))) {
		errors.push("missing_system_gate: no report of system/inventory.py supplied (--system-inventory-dir)");
		return done();
	}
	const raw = readFileSync(path.join(dir, "summary.json")), sum = JSON.parse(raw.toString("utf8"));
	gate.summary_sha256 = sha256Hex(raw);
	if (gate.summary_sha256 !== want.inventory_summary_sha256) errors.push(`system_summary_pin_mismatch: summary.json is ${gate.summary_sha256}, PIN.json system.inventory_summary_sha256 is ${want.inventory_summary_sha256}`);
	if (sum.sparse_sha256 !== gate.disk_sha256) errors.push(`system_report_of_another_disk: summary.json judged ${sum.sparse_sha256}`);
	if (sum.image_sha256 !== want.image_sha256) errors.push(`system_report_of_another_image: summary.json judged ${sum.image_sha256}`);
	if (!sum.problems || typeof sum.problems !== "object" || Object.keys(sum.problems).length > 0) errors.push(`system_problems: ${JSON.stringify(sum.problems)}`);
	const reports = ["COPYRIGHT", "evidence.tsv", "files.tsv", "license-texts.json", "problems.tsv", "sources.tsv"];
	if (Object.keys(sum.reports ?? {}).sort().join() !== reports.join()) errors.push("system_reports: summary.json does not name the inventory's reports");
	for (const n of reports) {
		if (sha256FileIfExists(path.join(dir, n)) !== sum.reports?.[n]) errors.push(`system_reports: ${n} is not the one summary.json names`);
	}
	if (fileHashes["LICENSES/FREEBSD-15.2-COPYRIGHT.txt"]?.sha256 !== sum.reports?.COPYRIGHT) errors.push("LICENSES/FREEBSD-15.2-COPYRIGHT.txt is not the system's COPYRIGHT");
	const notices = fileHashes["LICENSES/system-notices.txt"];
	gate.notices = sum.notices ?? null;
	if (!notices) errors.push("missing LICENSES/system-notices.txt");
	else if (!(sum.notices?.texts > 0) || notices.sha256 !== sum.notices.sha256 || notices.bytes !== sum.notices.bytes) errors.push("LICENSES/system-notices.txt is not the inventory's");
	try {
		const { licenses, copyleft, allowed } = systemLicenses(dir);
		const derived = deriveCanonicalSpdxFromReportLicenses([licenses], { allowedLicenses: allowed, scopedCopyleft: copyleft });
		gate.derived_spdx_expression = derived.spdx_expression;
		return done({ derived, copyleft, allowed });
	} catch (e) {
		errors.push(`system licenses: ${e.message}`);
		return done();
	}
}

export function evaluateReleaseGate(options) {
	if (options && Object.prototype.hasOwnProperty.call(options, "trustedPinPath")) {
		throw new Error("trustedPinPath override is forbidden: release_gate always anchors to checked-in PIN.json");
	}
	const {
		bundleDir,
		kernelGateDir = null,
		kernelDerivationDir = null,
		rootClosureDir = null,
		systemInventoryDir = null,
		nshGateDir = null,
		pkgsetClosureDir = null,
	} = options ?? {};
	const resolvedBundle = path.resolve(bundleDir);
	if (!existsSync(resolvedBundle)) {
		throw new Error(`Bundle directory does not exist: ${resolvedBundle}`);
	}
	if (!existsSync(TRUSTED_SOURCE_PIN_PATH)) {
		throw new Error(`Trusted source PIN.json does not exist: ${TRUSTED_SOURCE_PIN_PATH}`);
	}
	const trustedPinBytes = readFileSync(TRUSTED_SOURCE_PIN_PATH);
	const trustedPinSha = sha256Hex(trustedPinBytes);
	const trustedPin = JSON.parse(trustedPinBytes.toString("utf8"));

	const walk = walkBundleFiles(resolvedBundle);
	const fileHashes = {};
	for (const rel of walk.files) {
		fileHashes[rel] = hashFile(path.join(resolvedBundle, rel));
	}

	// The complete system's bundle has its disk in system/ instead of initrd.tar.
	const systemFiles = walk.files.filter((f) => f.startsWith("system/")), isSystem = systemFiles.length > 0;

	// ---- Gate 1: Explicit distribution allowlist, hygiene, no symlinks ----
	const hygieneErrors = [];
	if (walk.symlinks.length > 0) hygieneErrors.push(`symlinks present: ${walk.symlinks.join(", ")}`);
	if (walk.special.length > 0) hygieneErrors.push(`special files present: ${walk.special.join(", ")}`);

	const unexpectedDotfiles = walk.files.filter((f) => {
		if (f === ".fbsd-release-candidate-owned") return false;
		return f.split("/").some((seg) => seg.startsWith("."));
	});
	if (unexpectedDotfiles.length > 0) {
		hygieneErrors.push(`unexpected dotfiles: ${unexpectedDotfiles.join(", ")}`);
	}
	for (const f of walk.files) {
		for (const pat of FORBIDDEN_PATH_PATTERNS) {
			if (pat.test(f)) hygieneErrors.push(`forbidden distribution file: ${f}`);
		}
	}

	const allowlistPath = path.join(resolvedBundle, "distribution_allowlist.json");
	let allowlist = null;
	if (!existsSync(allowlistPath)) {
		hygieneErrors.push("missing distribution_allowlist.json");
	} else {
		allowlist = JSON.parse(readFileSync(allowlistPath, "utf8"));
		const listed = byKey(allowlist.files, (e) => e.path, "distribution_allowlist.json file", hygieneErrors);
		const exemptMeta = new Set([
			".fbsd-release-candidate-owned",
			"distribution_allowlist.json",
			"sbom/spdx-2.3.json",
			"sbom/cyclonedx-1.5.json",
			"gates/aggregate_gate_report.json",
		]);
		for (const f of walk.files) {
			if (exemptMeta.has(f)) continue;
			const spec = listed.get(f);
			if (!spec) {
				hygieneErrors.push(`unlisted file outside explicit distribution allowlist: ${f}`);
			} else if (spec.sha256 !== fileHashes[f].sha256 || spec.bytes !== fileHashes[f].bytes) {
				hygieneErrors.push(`allowlist hash/size mismatch for ${f}`);
			}
		}
		for (const [p] of listed) {
			if (!fileHashes[p]) hygieneErrors.push(`allowlisted file missing on disk: ${p}`);
		}
	}

	// The data disk template (disk/): only disk/kwdata-ufs.img.gz, only beside the
	// interactive root, and exactly what trusted PIN.json data_disk pins (the gzip and
	// the image in it). A bundle without disk/ is fine: its hosts then make no new
	// data disk.
	const diskFiles = walk.files.filter((f) => f.startsWith("disk/"));
	if (diskFiles.length > 0) {
		const dd = trustedPin.data_disk;
		const interactiveSha = trustedPin.root_gate?.interactive?.initrd_sha256;
		if (diskFiles.length !== 1 || diskFiles[0] !== "disk/kwdata-ufs.img.gz") {
			hygieneErrors.push(`disk/ holds other files than kwdata-ufs.img.gz: ${diskFiles.join(", ")}`);
		} else if (!interactiveSha || fileHashes["initrd.tar"]?.sha256 !== interactiveSha) {
			hygieneErrors.push("disk/kwdata-ufs.img.gz ships only with the pinned interactive root");
		} else if (!dd || fileHashes["disk/kwdata-ufs.img.gz"].sha256 !== dd.template_gz_sha256) {
			hygieneErrors.push("disk/kwdata-ufs.img.gz is not the template PIN.json data_disk pins");
		} else {
			let img = null;
			try { img = zlib.gunzipSync(readFileSync(path.join(resolvedBundle, "disk/kwdata-ufs.img.gz"))); } catch {}
			if (!img || img.length !== dd.image_bytes || sha256Hex(img) !== dd.image_sha256) {
				hygieneErrors.push("disk/kwdata-ufs.img.gz does not hold the image PIN.json data_disk pins");
			}
		}
	}

	// ---- Gate 2: Host exact-MIT closure (host_allowlist.mjs) + manifest/Wasm/initrd policy ----
	const artifactErrors = [];
	let hostClosure = null;
	try {
		const host = bundleHost(resolvedBundle);
		hostClosure = auditNodeHostClosure(resolvedBundle, host);
		if (hostClosure.file_count !== host.files.length || !hostClosure.exact_mit_spdx_only) {
			artifactErrors.push(`unexpected host closure count/SPDX: ${hostClosure.file_count}`);
		}
	} catch (e) {
		artifactErrors.push(`host closure audit failed: ${e.message}`);
	}

	let manifest = null;
	// Trusted checked-in source PIN is the sole authority for expected provenance & gate summary pins.
	const pin = trustedPin;
	let bundlePinMatchesTrusted = false;
	let kernel32Sha = null;
	let initrdSha = null;
	let initrdBuf = null;
	const manifestPath = path.join(resolvedBundle, "manifest.json");
	const pinPath = path.join(resolvedBundle, "PIN.json");
	const contractPath = path.join(resolvedBundle, "host_contract.json");
	const wasmPath = path.join(resolvedBundle, "kernel32.wasm");
	const initrdPath = path.join(resolvedBundle, "initrd.tar");
	let hostContractValid = false;
	let hostContractSha = sha256FileIfExists(contractPath);

	if (!existsSync(manifestPath)) artifactErrors.push("missing manifest.json");
	if (!existsSync(pinPath)) {
		artifactErrors.push("missing PIN.json");
	} else {
		const bundlePinSha = fileHashes["PIN.json"]?.sha256 ?? sha256Hex(readFileSync(pinPath));
		if (bundlePinSha !== trustedPinSha) {
			artifactErrors.push(`bundle_pin_mismatch_with_trusted_source: bundled PIN.json sha256 (${bundlePinSha}) != trusted source PIN.json (${trustedPinSha})`);
		} else {
			bundlePinMatchesTrusted = true;
		}
	}
	if (!existsSync(contractPath)) artifactErrors.push("missing host_contract.json");
	if (!existsSync(wasmPath)) artifactErrors.push("missing kernel32.wasm");
	if (isSystem && existsSync(initrdPath)) artifactErrors.push("two roots: a bundle has initrd.tar or system/, not both");
	if (!isSystem && !existsSync(initrdPath)) artifactErrors.push("missing initrd.tar");

	if (existsSync(manifestPath) && existsSync(pinPath) && existsSync(wasmPath) && (isSystem || existsSync(initrdPath))) {
		manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
		const wasmBuf = readFileSync(wasmPath);
		kernel32Sha = sha256Hex(wasmBuf);
		let rootDisk = null;
		if (isSystem) {
			try { rootDisk = systemRootDisk(resolvedBundle, systemFiles[0], fileHashes[systemFiles[0]], pin.system?.image_sha256); } catch (e) { artifactErrors.push(e.message); }
			for (const f of systemFiles) {
				if (BLOCKED_DEV_AND_LEGACY_HASHES[fileHashes[f].sha256]) artifactErrors.push(`blocked legacy/dev system disk: ${f}`);
			}
		} else {
			initrdBuf = readFileSync(initrdPath);
			initrdSha = sha256Hex(initrdBuf);
		}

		if (manifest.schema !== CANDIDATE_MANIFEST_SCHEMA) artifactErrors.push(`bad manifest schema: ${manifest.schema}`);
		if (manifest.policy !== CANDIDATE_POLICY_ID) artifactErrors.push(`bad manifest policy: ${manifest.policy}`);
		if (manifest.build_mode !== "candidate") artifactErrors.push(`non-candidate build_mode: ${manifest.build_mode}`);
		if (manifest.kernel?.sha256 !== kernel32Sha || manifest.kernel?.bytes !== wasmBuf.length) {
			artifactErrors.push("manifest kernel32.wasm sha256/bytes mismatch");
		}
		if (isSystem) {
			if (manifest.initrd !== undefined || JSON.stringify(manifest.system) !== JSON.stringify(rootDisk)) artifactErrors.push("manifest system disk mismatch");
		} else if (manifest.initrd?.sha256 !== initrdSha || manifest.initrd?.bytes !== initrdBuf.length) {
			artifactErrors.push("manifest initrd.tar sha256/bytes mismatch");
		}
		if (manifest.provenance?.freebsd_upstream_commit !== pin.freebsd_upstream?.commit) {
			artifactErrors.push("provenance freebsd_upstream_commit mismatch with PIN.json");
		}
		if (manifest.provenance?.freebsd_wasm_bsd_commit !== pin.freebsd_wasm_bsd_base?.commit) {
			artifactErrors.push("provenance freebsd_wasm_bsd_commit mismatch with PIN.json");
		}
		if (manifest.provenance?.armuser_commit !== pin.armuser?.commit) {
			artifactErrors.push("provenance armuser_commit mismatch with PIN.json");
		}
		if (BLOCKED_DEV_AND_LEGACY_HASHES[kernel32Sha]) {
			artifactErrors.push(`blocked legacy/dev kernel hash: ${kernel32Sha}`);
		}
		if (BLOCKED_DEV_AND_LEGACY_HASHES[initrdSha]) {
			artifactErrors.push(`blocked legacy/dev initrd hash: ${initrdSha}`);
		}
		for (const pat of ["armuser_oom_inject", "armuser_stuck_fault_inject"]) {
			if (wasmBuf.includes(Buffer.from(pat))) {
				artifactErrors.push(`test-only injection string present in kernel32.wasm: ${pat}`);
			}
		}
		const mod = new WebAssembly.Module(wasmBuf);
		const imps = WebAssembly.Module.imports(mod).map((i) => `${i.module}.${i.name}`).sort();
		for (const imp of imps) {
			if (!POLICY_IMPORT_SET.has(imp)) artifactErrors.push(`forbidden Wasm import: ${imp}`);
		}
		const exps = new Set(WebAssembly.Module.exports(mod).map((e) => e.name));
		for (const req of REQUIRED_EXPORTS) {
			if (!exps.has(req)) artifactErrors.push(`missing required Wasm export: ${req}`);
		}
		if (exps.has("kw_resume")) artifactErrors.push("forbidden Wasm export kw_resume");

		if (existsSync(contractPath)) {
			const contractObj = JSON.parse(readFileSync(contractPath, "utf8"));
			const cRes = verifyHostContractAgainstArtifacts({
				contract: contractObj,
				wasmBytes: wasmBuf,
				initrdBytes: initrdBuf ?? Buffer.alloc(0),
				rootDisk,
				pin,
				blockTsPath: path.join(bundleDir, "js", "core", "block.ts"),
			});
			hostContractValid = cRes.valid;
			for (const e of cRes.errors) {
				artifactErrors.push(`host_contract.json: ${e}`);
			}
		}
	}

	// ---- Gate 3: Complete bundled verbatim licenses & notices ----
	const licenseErrors = [];
	for (const licPath of REQUIRED_BUNDLE_LICENSES) {
		if (!fileHashes[licPath] || fileHashes[licPath].bytes === 0) {
			licenseErrors.push(`missing or empty required license file: ${licPath}`);
		}
	}
	if (!fileHashes["NOTICES.txt"] || fileHashes["NOTICES.txt"].bytes === 0) {
		licenseErrors.push("missing or empty NOTICES.txt");
	}
	if (pin?.nsh_web?.license_apache_sha256 && fileHashes["LICENSES/NSH-LICENSE-APACHE.txt"]) {
		if (fileHashes["LICENSES/NSH-LICENSE-APACHE.txt"].sha256 !== pin.nsh_web.license_apache_sha256) {
			licenseErrors.push("LICENSES/NSH-LICENSE-APACHE.txt sha256 mismatch with PIN.json");
		}
	}

	// ---- Gate 5 (evaluated before SBOM cross-check so exact grants are derived): Independent Kernel Gate ----
	// Consumes the agreed kernel closure + complete notice schema (kclosure.py + knotices.py):
	//   - summary.notices uses schema "kernel-notices/1" with { files, by_kind, closure_files, problems: [] }
	//   - summary.report_files binds every file in kernelGateDir except summary.json itself
	//   - notices.tsv binds every notice path, sha256, kind, source, source_sha256, and license
	//   - Every notices/<rel> is copied byte-for-byte into bundle LICENSES/kernel-notices/<rel>
	let derivedKernelSpdx = null;
	let kernelActiveScopedTokens = new Set();
	const bundledKernelNoticesSubtree = computeSubtreeDigest(resolvedBundle, "LICENSES/kernel-notices/", fileHashes);
	const kernelGate = {
		status: "rejected",
		report_dir: kernelGateDir ? path.resolve(kernelGateDir) : null,
		report_digests: null,
		kernel64_sha256: null,
		kernel32_sha256: null,
		inputs: null,
		files: null,
		vetoes: null,
		notices_schema: null,
		notices_problems: null,
		notices_verified: 0,
		report_files_verified: null,
		kernel_notices_verified: false,
		derived_spdx_expression: null,
		errors: [],
	};
	// Debug-stripped kernel (kernel-derivation/1, freebsd/kernel/license/kderive.py): when the
	// trusted PIN carries kernel_gate.derivation, the bundled kernel must be exactly the pinned
	// derived module, bound by a pinned derivation report to the gated original kernel32.
	// Closure/notices of the original then apply unchanged. Without the pin entry, behaviour is
	// unchanged and a supplied derivation report is rejected.
	let gatedKernel32Sha = kernel32Sha;
	const kernelDerivation = { status: "not_applicable", report_dir: kernelDerivationDir ? path.resolve(kernelDerivationDir) : null, summary_json_sha256: null, source_sha256: null, derived_sha256: null, errors: [] };
	const derivPin = pin?.kernel_gate?.derivation ?? null;
	if (!derivPin) {
		if (kernelDerivationDir) kernelDerivation.errors.push("kernel_derivation_not_pinned: derivation report supplied but trusted PIN.json has no kernel_gate.derivation");
	} else {
		gatedKernel32Sha = null;
		kernelDerivation.status = "rejected";
		if (!isSha256Hex(derivPin.derived_sha256) || !isSha256Hex(derivPin.summary_sha256)) {
			kernelDerivation.errors.push("kernel_derivation_pin_invalid: PIN.json kernel_gate.derivation needs derived_sha256 and summary_sha256");
		} else if (!kernelDerivationDir) {
			kernelDerivation.errors.push("missing_kernel_derivation: PIN.json pins a derived kernel but no --kernel-derivation-dir was supplied");
		} else {
			const dSum = path.join(kernelDerivationDir, "summary.json");
			const dJson = path.join(kernelDerivationDir, "derivation.json");
			const dWalk = existsSync(kernelDerivationDir) ? walkBundleFiles(kernelDerivationDir) : { files: [], symlinks: [], special: [] };
			if (dWalk.symlinks.length > 0 || dWalk.special.length > 0) {
				kernelDerivation.errors.push(`forbidden symlink/special file in kernel derivation report: ${[...dWalk.symlinks, ...dWalk.special].join(", ")}`);
			}
			if (!existsSync(dSum) || !existsSync(dJson)) {
				kernelDerivation.errors.push("missing kernel derivation summary.json or derivation.json");
			} else {
				kernelDerivation.summary_json_sha256 = sha256FileIfExists(dSum);
				if (kernelDerivation.summary_json_sha256 !== derivPin.summary_sha256) {
					kernelDerivation.errors.push(`kernel_derivation_summary_pin_mismatch: summary.json sha256 (${kernelDerivation.summary_json_sha256}) != trusted PIN kernel_gate.derivation.summary_sha256 (${derivPin.summary_sha256})`);
				}
				const dsum = JSON.parse(readFileSync(dSum, "utf8"));
				const d = JSON.parse(readFileSync(dJson, "utf8"));
				const want = {};
				for (const rel of dWalk.files) if (rel !== "summary.json") want[rel] = sha256Hex(readFileSync(path.join(kernelDerivationDir, rel)));
				const got = dsum.report_files ?? null;
				if (!got || JSON.stringify(Object.entries(got).sort()) !== JSON.stringify(Object.entries(want).sort())) {
					kernelDerivation.errors.push("kernel derivation report_files does not bind exactly the files of the report");
				}
				kernelDerivation.source_sha256 = d.source?.sha256 ?? null;
				kernelDerivation.derived_sha256 = d.derived?.sha256 ?? null;
				if (d.schema !== "kernel-derivation/1" || d.status !== "pass" || !Array.isArray(d.problems) || d.problems.length !== 0) {
					kernelDerivation.errors.push(`kernel derivation is not a passing kernel-derivation/1 report (schema=${d.schema}, status=${d.status})`);
				}
				if (dsum.derivation?.status !== "pass" || dsum.derivation?.derived?.sha256 !== d.derived?.sha256 || dsum.derivation?.source?.sha256 !== d.source?.sha256) {
					kernelDerivation.errors.push("kernel derivation summary disagrees with derivation.json");
				}
				if (d.source?.sha256 !== pin?.kernel_gate?.kernel32_sha256) {
					kernelDerivation.errors.push(`kernel derivation source (${d.source?.sha256}) != trusted PIN kernel_gate.kernel32_sha256`);
				}
				if (d.gate_summary_sha256 !== pin?.kernel_gate?.gate_summary_sha256) {
					kernelDerivation.errors.push("kernel derivation gate_summary_sha256 != trusted PIN kernel_gate.gate_summary_sha256");
				}
				if (d.derived?.sha256 !== derivPin.derived_sha256 || d.reproduced_sha256 !== derivPin.derived_sha256) {
					kernelDerivation.errors.push("kernel derivation derived/reproduced sha256 != trusted PIN kernel_gate.derivation.derived_sha256");
				}
				if (typeof derivPin.derived_bytes === "number" && d.derived?.bytes !== derivPin.derived_bytes) {
					kernelDerivation.errors.push(`kernel derivation derived.bytes (${d.derived?.bytes}) != trusted PIN kernel_gate.derivation.derived_bytes (${derivPin.derived_bytes})`);
				}
				if (d.tool?.sha256 !== pin?.wasi_sdk_34?.llvm_objcopy_sha256 || JSON.stringify(d.tool?.flags) !== JSON.stringify(["--strip-debug"])) {
					kernelDerivation.errors.push("kernel derivation tool is not the pinned llvm-objcopy --strip-debug");
				}
				if (!kernel32Sha || kernel32Sha !== derivPin.derived_sha256) {
					kernelDerivation.errors.push(`bundle kernel32.wasm (${kernel32Sha}) != trusted PIN kernel_gate.derivation.derived_sha256 (${derivPin.derived_sha256})`);
				}
			}
		}
		if (kernelDerivation.errors.length === 0) {
			kernelDerivation.status = "pass";
			gatedKernel32Sha = kernelDerivation.source_sha256;
		}
	}
	kernelGate.kernel_derivation = kernelDerivation;
	kernelGate.errors.push(...kernelDerivation.errors);

	if (!kernelGateDir) {
		kernelGate.errors.push("missing_kernel_gate: no independent kernel gate report directory supplied (--kernel-gate-dir)");
	} else {
		const sumPath = path.join(kernelGateDir, "summary.json");
		const bindPath = path.join(kernelGateDir, "release-binding.json");
		const filesTsvPath = path.join(kernelGateDir, "files.tsv");
		const noticesTsvPath = path.join(kernelGateDir, "notices.tsv");
		const noticesDirPath = path.join(kernelGateDir, "notices");
		const noticesTxtPath = path.join(kernelGateDir, "notices.txt");

		let gateKernelNoticesTreeSha = null;
		let gateKernelNoticesCount = 0;
		const gateKernelNoticeFileHashes = new Map();
		if (existsSync(noticesDirPath)) {
			const knWalk = walkBundleFiles(noticesDirPath);
			if (knWalk.symlinks.length > 0 || knWalk.special.length > 0) {
				kernelGate.errors.push(`forbidden symlink/special file in kernel gate notices/: ${[...knWalk.symlinks, ...knWalk.special].join(", ")}`);
			}
			const lines = [];
			for (const rel of knWalk.files) {
				const h = sha256Hex(readFileSync(path.join(noticesDirPath, rel)));
				gateKernelNoticeFileHashes.set(`notices/${rel}`, h);
				lines.push(`${h}  notices/${rel}\n`);
			}
			gateKernelNoticesCount = knWalk.files.length;
			gateKernelNoticesTreeSha = sha256Hex(Buffer.from(lines.join(""), "utf8"));
		}

		kernelGate.report_digests = {
			summary_json_sha256: sha256FileIfExists(sumPath),
			release_binding_json_sha256: sha256FileIfExists(bindPath),
			files_tsv_sha256: sha256FileIfExists(filesTsvPath),
			notices_tsv_sha256: sha256FileIfExists(noticesTsvPath),
			notices_txt_sha256: sha256FileIfExists(noticesTxtPath),
			notices_file_count: gateKernelNoticesCount,
			notices_tree_sha256: gateKernelNoticesTreeSha,
		};
		for (const [label, p] of [
			["summary.json", sumPath],
			["release-binding.json", bindPath],
			["files.tsv", filesTsvPath],
			["notices.tsv", noticesTsvPath],
		]) {
			if (!existsSync(p)) kernelGate.errors.push(`missing required kernel gate artifact ${label}: ${p}`);
		}
		if (existsSync(sumPath) && existsSync(bindPath)) {
			const sum = JSON.parse(readFileSync(sumPath, "utf8"));
			const bind = JSON.parse(readFileSync(bindPath, "utf8"));
			kernelGate.kernel64_sha256 = sum.kernel_sha256 ?? null;
			kernelGate.kernel32_sha256 = sum.kernel32_sha256 ?? null;
			kernelGate.inputs = sum.inputs ?? null;
			kernelGate.files = sum.files ?? null;
			kernelGate.vetoes = sum.vetoes ?? null;

			if (sum.status !== "pass") kernelGate.errors.push(`kernel gate summary status=${sum.status}`);
			if (sum.vetoes !== 0) kernelGate.errors.push(`kernel gate vetoes=${sum.vetoes}`);
			if (bind.status !== "pass") kernelGate.errors.push(`kernel release-binding status=${bind.status}`);

			// Mandatory trusted-source PIN binding for kernel gate summary.json and kernel32/kernel64 hashes
			// (prevents coherent omission/forgery of report + inventory + bundle).
			const wantKernelSummarySha = pin?.kernel_gate?.gate_summary_sha256;
			const wantKernel32Sha = pin?.kernel_gate?.kernel32_sha256;
			if (!isSha256Hex(wantKernelSummarySha)) {
				kernelGate.errors.push("kernel_summary_not_pinned: trusted source PIN.json kernel_gate.gate_summary_sha256 is missing or invalid");
			} else if (kernelGate.report_digests.summary_json_sha256 !== wantKernelSummarySha) {
				kernelGate.errors.push(`kernel_summary_pin_mismatch: kernel gate summary.json sha256 (${kernelGate.report_digests.summary_json_sha256}) != trusted PIN kernel_gate.gate_summary_sha256 (${wantKernelSummarySha})`);
			}
			if (!isSha256Hex(wantKernel32Sha)) {
				kernelGate.errors.push("kernel32_not_pinned: trusted source PIN.json kernel_gate.kernel32_sha256 is missing or invalid");
			} else if (gatedKernel32Sha !== wantKernel32Sha) {
				kernelGate.errors.push(`kernel32_pin_mismatch: gated kernel32 (${gatedKernel32Sha}; bundle ${kernel32Sha}) != trusted PIN kernel_gate.kernel32_sha256 (${wantKernel32Sha})`);
			}
			if (!gatedKernel32Sha || sum.kernel32_sha256 !== gatedKernel32Sha) {
				kernelGate.errors.push(`kernel summary kernel32_sha256 (${sum.kernel32_sha256}) != gated kernel32 (${gatedKernel32Sha})`);
			}
			if (!gatedKernel32Sha || bind.kernel32?.sha256 !== gatedKernel32Sha || bind.kernel32?.relowered_sha256 !== gatedKernel32Sha) {
				kernelGate.errors.push(`kernel binding kernel32/relowered sha256 mismatch with gated kernel32 (${gatedKernel32Sha})`);
			}
			if (!isSha256Hex(sum.kernel_sha256) || bind.kernel64?.sha256 !== sum.kernel_sha256 || bind.relinked_kernel64_sha256 !== sum.kernel_sha256) {
				kernelGate.errors.push("kernel binding kernel64/relinked_kernel64 sha256 mismatch with summary");
			}
			if (bind.files_tsv_sha256 && kernelGate.report_digests.files_tsv_sha256 && bind.files_tsv_sha256 !== kernelGate.report_digests.files_tsv_sha256) {
				kernelGate.errors.push("kernel binding files_tsv_sha256 mismatch with files.tsv on disk");
			}
			// 1. Mandatory `summary.report_files` 1:1 on-disk cryptographic binding.
			if (!sum.report_files || typeof sum.report_files !== "object" || Array.isArray(sum.report_files) || Object.keys(sum.report_files).length === 0) {
				kernelGate.errors.push("missing_kernel_report_files: kernel summary.json must provide non-empty report_files map binding all report outputs");
			} else {
				const reportWalk = walkBundleFiles(kernelGateDir);
				if (reportWalk.symlinks.length > 0 || reportWalk.special.length > 0) {
					kernelGate.errors.push(`forbidden symlink/special file in kernel gate dir: ${[...reportWalk.symlinks, ...reportWalk.special].join(", ")}`);
				}
				const onDiskNonSummary = new Set(reportWalk.files.filter((f) => f !== "summary.json"));
				let rfVerified = 0;
				for (const [rel, wantSha] of Object.entries(sum.report_files)) {
					const abs = path.join(kernelGateDir, rel);
					if (!isSha256Hex(wantSha)) {
						kernelGate.errors.push(`kernel summary report_files invalid sha256 for ${rel}`);
					} else if (!onDiskNonSummary.has(rel) || !existsSync(abs)) {
						kernelGate.errors.push(`kernel summary report_files entry missing on disk: ${rel}`);
					} else if (sha256Hex(readFileSync(abs)) !== wantSha) {
						kernelGate.errors.push(`kernel summary report_files hash mismatch for ${rel}`);
					} else {
						rfVerified++;
					}
				}
				for (const rel of onDiskNonSummary) {
					if (!(rel in sum.report_files)) {
						kernelGate.errors.push(`kernel gate dir contains file unlisted in summary.report_files: ${rel}`);
					}
				}
				kernelGate.report_files_verified = rfVerified;
			}

			// 2. Parse authoritative 6-column `notices.tsv` (enforcing path-scoped allowlist).
			let parsedKernelNoticesTsv = null;
			if (existsSync(noticesTsvPath)) {
				try {
					parsedKernelNoticesTsv = parseKernelNoticesTsv(noticesTsvPath);
					kernelActiveScopedTokens = parsedKernelNoticesTsv.activeScopedTokens;
				} catch (e) {
					kernelGate.errors.push(`kernel notices.tsv audit: ${e.message}`);
				}
			}

			if (!sum.licenses || typeof sum.licenses !== "object" || Object.keys(sum.licenses).length === 0) {
				kernelGate.errors.push("kernel gate summary missing licenses map");
			} else {
				try {
					const kernelAllowed = new Set([...ALLOWED_SPDX_LICENSES, ...kernelActiveScopedTokens]);
					derivedKernelSpdx = deriveCanonicalSpdxFromReportLicenses([sum.licenses], { allowedLicenses: kernelAllowed });
					kernelGate.derived_spdx_expression = derivedKernelSpdx.spdx_expression;
				} catch (e) {
					kernelGate.errors.push(`kernel gate license audit: ${e.message}`);
				}
			}

			// 3. Mandatory `summary.notices` (`kernel-notices/1`) with `problems: []` + 1:1 byte copy into LICENSES/kernel-notices/.
			const kn = sum.notices;
			if (!kn || typeof kn !== "object") {
				kernelGate.errors.push("missing_kernel_notices_evidence: kernel summary.json lacks authoritative 'notices' (schema kernel-notices/1)");
			} else {
				kernelGate.notices_schema = kn.schema ?? null;
				if (kn.schema !== "kernel-notices/1") {
					kernelGate.errors.push(`unexpected kernel notices schema: ${kn.schema} (expected kernel-notices/1)`);
				}
				if (!Array.isArray(kn.problems)) {
					kernelGate.errors.push("invalid_kernel_notices_problems: summary.notices.problems must exist and be an array");
				} else {
					kernelGate.notices_problems = kn.problems.length;
					if (kn.problems.length > 0) {
						kernelGate.errors.push(`kernel_notices_problems_nonzero: summary.notices.problems has ${kn.problems.length} problems (${kn.problems.slice(0, 2).join("; ")})`);
					}
				}
				if (!(typeof kn.closure_files === "number" && kn.closure_files > 0)) {
					kernelGate.errors.push(`invalid kernel summary.notices.closure_files: ${kn.closure_files}`);
				}
				const declaredNoticeFiles = kn.files && typeof kn.files === "object" ? kn.files : null;
				const declaredKeys = declaredNoticeFiles ? Object.keys(declaredNoticeFiles).sort() : [];
				if (declaredKeys.length === 0 || !existsSync(noticesDirPath) || gateKernelNoticeFileHashes.size === 0) {
					kernelGate.errors.push("missing_kernel_notices_evidence: summary.notices.files or notices/ directory is empty/missing");
				} else {
					let verifiedKernelNotices = 0;
					const missingNotices = [];
					const tamperedNotices = [];
					const verifiedBundleRels = new Set();
					for (const noticeKey of declaredKeys) {
						const invSha = declaredNoticeFiles[noticeKey];
						if (!noticeKey.startsWith("notices/") || !isSha256Hex(invSha)) {
							tamperedNotices.push(`summary.notices.files:${noticeKey}`);
							continue;
						}
						const diskSha = gateKernelNoticeFileHashes.get(noticeKey);
						if (!diskSha) {
							missingNotices.push(`gate:${noticeKey}`);
							continue;
						}
						if (diskSha !== invSha) {
							tamperedNotices.push(`gate:${noticeKey}`);
							continue;
						}
						if (parsedKernelNoticesTsv) {
							const tsvRec = parsedKernelNoticesTsv.byNoticePath.get(noticeKey);
							if (!tsvRec || tsvRec.sha256 !== invSha) {
								tamperedNotices.push(`notices.tsv:${noticeKey}`);
								continue;
							}
						}
						const subRel = noticeKey.slice("notices/".length);
						const bundleRel = `LICENSES/kernel-notices/${subRel}`;
						verifiedBundleRels.add(bundleRel);
						const bundled = fileHashes[bundleRel];
						if (!bundled) {
							missingNotices.push(bundleRel);
						} else if (bundled.sha256 !== invSha) {
							tamperedNotices.push(bundleRel);
						} else {
							verifiedKernelNotices++;
						}
					}
					if (gateKernelNoticeFileHashes.size !== declaredKeys.length) {
						kernelGate.errors.push(`kernel gate notices/ file count (${gateKernelNoticeFileHashes.size}) != summary.notices.files count (${declaredKeys.length})`);
					}
					if (parsedKernelNoticesTsv && parsedKernelNoticesTsv.byNoticePath.size !== declaredKeys.length) {
						kernelGate.errors.push(`kernel notices.tsv row count (${parsedKernelNoticesTsv.byNoticePath.size}) != summary.notices.files count (${declaredKeys.length})`);
					}
					if (bundledKernelNoticesSubtree.file_count !== verifiedKernelNotices) {
						const extras = Object.keys(fileHashes)
							.filter((k) => k.startsWith("LICENSES/kernel-notices/") && !verifiedBundleRels.has(k));
						kernelGate.errors.push(`bundle LICENSES/kernel-notices/ count (${bundledKernelNoticesSubtree.file_count}) != verified kernel notices (${verifiedKernelNotices}; e.g. ${extras[0] ?? "mismatch"})`);
					}
					kernelGate.notices_verified = verifiedKernelNotices;
					if (missingNotices.length > 0) {
						kernelGate.errors.push(`missing ${missingNotices.length} required kernel notice files (e.g. ${missingNotices[0]})`);
					}
					if (tamperedNotices.length > 0) {
						kernelGate.errors.push(`hash mismatch on ${tamperedNotices.length} kernel notice files (e.g. ${tamperedNotices[0]})`);
					}
					if (
						missingNotices.length === 0 &&
						tamperedNotices.length === 0 &&
						Array.isArray(kn.problems) &&
						kn.problems.length === 0 &&
						verifiedKernelNotices === declaredKeys.length &&
						bundledKernelNoticesSubtree.file_count === verifiedKernelNotices
					) {
						kernelGate.kernel_notices_verified = true;
					}
				}
			}
			if (kernelGate.errors.length === 0) kernelGate.status = "pass";
		}
	}

	// ---- Gate 6 (evaluated before SBOM cross-check so exact grants are derived): Independent Root Gate ----
	// Consumes the ONE agreed root closure + notice schema (closure.py + notices.py):
	//   - summary["root-tar"].files uses typed records:
	//       { kind: "program", program, sha256 }
	//       { kind: "data", source, git_blob, sha256 }
	//       { kind: "generated", regenerated, sha256 }
	//   - summary["notices"] uses schema "root-notices/1" with { files, by_kind, closure_files, problems: [] }
	//   - summary["report_files"] binds every file in rootClosureDir except summary.json itself
	//   - notices.tsv binds every notice path, sha256, source, license, and programs
	let derivedRootSpdx = null;
	let rootActiveScopedTokens = new Set();
	let rootCopyleft = null;	// SCOPED_COPYLEFT.license when the pinned interactive root carries it (rootScopedCopyleft)
	const bundledRootNoticesSubtree = computeSubtreeDigest(resolvedBundle, "LICENSES/root-notices/", fileHashes);
	const rootGate = {
		status: "rejected",
		closure_dir: rootClosureDir ? path.resolve(rootClosureDir) : null,
		report_digests: null,
		initrd_sha256: initrdSha,
		root_tar_sha256: null,
		root_tar_files: null,
		root_tar_hardlinks: null,
		root_tar_file_hashes: null,
		programs_verified: [],
		data_files_verified: [],
		generated_files_verified: [],
		repo_files_verified: [],
		closure_vetoes: null,
		unresolved_inputs: null,
		tar_problems: null,
		notices_schema: null,
		notices_problems: null,
		notices_verified: 0,
		report_files_verified: null,
		derived_spdx_expression: null,
		final_elf_binding_verified: false,
		root_notices_verified: false,
		errors: [],
	};
	if (isSystem) {
		const s = evaluateSystemGate({ dir: systemInventoryDir, fileHashes, pin });
		for (const k of Object.keys(rootGate)) delete rootGate[k];
		Object.assign(rootGate, s.gate);
		[derivedRootSpdx, rootCopyleft, rootActiveScopedTokens] = [s.derived, s.copyleft, s.allowed];
		if (bundledRootNoticesSubtree.file_count > 0 || rootClosureDir) rootGate.errors.push("a system has no root closure and no LICENSES/root-notices/");
		if (rootGate.errors.length > 0) rootGate.status = "rejected";
	} else if (!rootClosureDir) {
		rootGate.errors.push("missing_root_gate: no root closure directory supplied (--root-closure-dir)");
	} else {
		const sumPath = path.join(rootClosureDir, "summary.json");
		const closureTsvPath = path.join(rootClosureDir, "closure.tsv");
		const inputsTsvPath = path.join(rootClosureDir, "inputs.tsv");
		const evidenceTsvPath = path.join(rootClosureDir, "evidence.tsv");
		const noticesTsvPath = path.join(rootClosureDir, "notices.tsv");
		const noticesTxtPath = path.join(rootClosureDir, "NOTICES.txt");
		const noticesDirPath = path.join(rootClosureDir, "notices");

		let gateRootNoticesTreeSha = null;
		let gateRootNoticesCount = 0;
		const gateRootNoticeFileHashes = new Map();
		if (existsSync(noticesDirPath)) {
			const rnWalk = walkBundleFiles(noticesDirPath);
			if (rnWalk.symlinks.length > 0 || rnWalk.special.length > 0) {
				rootGate.errors.push(`forbidden symlink/special file in root closure notices/: ${[...rnWalk.symlinks, ...rnWalk.special].join(", ")}`);
			}
			const lines = [];
			for (const rel of rnWalk.files) {
				const h = sha256Hex(readFileSync(path.join(noticesDirPath, rel)));
				gateRootNoticeFileHashes.set(`notices/${rel}`, h);
				lines.push(`${h}  notices/${rel}\n`);
			}
			gateRootNoticesCount = rnWalk.files.length;
			gateRootNoticesTreeSha = sha256Hex(Buffer.from(lines.join(""), "utf8"));
		}

		rootGate.report_digests = {
			summary_json_sha256: sha256FileIfExists(sumPath),
			closure_tsv_sha256: sha256FileIfExists(closureTsvPath),
			inputs_tsv_sha256: sha256FileIfExists(inputsTsvPath),
			evidence_tsv_sha256: sha256FileIfExists(evidenceTsvPath),
			notices_tsv_sha256: sha256FileIfExists(noticesTsvPath),
			notices_txt_sha256: sha256FileIfExists(noticesTxtPath),
			notices_file_count: gateRootNoticesCount,
			notices_tree_sha256: gateRootNoticesTreeSha,
		};
		for (const [label, p] of [
			["summary.json", sumPath],
			["closure.tsv", closureTsvPath],
			["inputs.tsv", inputsTsvPath],
			["evidence.tsv", evidenceTsvPath],
			["notices.tsv", noticesTsvPath],
			["NOTICES.txt", noticesTxtPath],
		]) {
			if (!existsSync(p)) rootGate.errors.push(`missing required root closure artifact ${label}: ${p}`);
		}

		if (existsSync(sumPath)) {
			const rsum = JSON.parse(readFileSync(sumPath, "utf8"));

			// 0. Mandatory trusted-source PIN binding for root closure summary.json (matched by initrd sha256
			//    against reviewed profiles in trusted PIN.json root_gate.{minimal,interactive}).
			const rootGatePins = pin?.root_gate && typeof pin.root_gate === "object" ? pin.root_gate : null;
			let matchedRootProfile = null;
			let matchedRootPin = null;
			if (rootGatePins && initrdSha) {
				for (const [profName, profSpec] of Object.entries(rootGatePins)) {
					if (profSpec && profSpec.initrd_sha256 === initrdSha) {
						matchedRootProfile = profName;
						matchedRootPin = profSpec;
						break;
					}
				}
			}
			rootGate.pinned_profile = matchedRootProfile;
			if (!matchedRootPin) {
				rootGate.errors.push(`root_profile_not_pinned: bundle initrd.tar sha256 (${initrdSha}) does not match any reviewed profile in trusted PIN.json root_gate`);
			} else if (!isSha256Hex(matchedRootPin.gate_summary_sha256)) {
				rootGate.errors.push(`root_summary_not_pinned: trusted PIN.json root_gate.${matchedRootProfile}.gate_summary_sha256 is missing or invalid`);
			} else if (rootGate.report_digests.summary_json_sha256 !== matchedRootPin.gate_summary_sha256) {
				rootGate.errors.push(`root_summary_pin_mismatch: root closure summary.json sha256 (${rootGate.report_digests.summary_json_sha256}) != trusted PIN root_gate.${matchedRootProfile}.gate_summary_sha256 (${matchedRootPin.gate_summary_sha256})`);
			}

			// 1. Mandatory `summary.report_files` 1:1 on-disk cryptographic binding.
			if (!rsum.report_files || typeof rsum.report_files !== "object" || Object.keys(rsum.report_files).length === 0) {
				rootGate.errors.push("missing_root_report_files: summary.json must provide non-empty report_files map binding all report outputs");
			} else {
				const reportWalk = walkBundleFiles(rootClosureDir);
				if (reportWalk.symlinks.length > 0 || reportWalk.special.length > 0) {
					rootGate.errors.push(`forbidden symlink/special file in root closure dir: ${[...reportWalk.symlinks, ...reportWalk.special].join(", ")}`);
				}
				const onDiskNonSummary = new Set(reportWalk.files.filter((f) => f !== "summary.json"));
				let rfVerified = 0;
				for (const [rel, wantSha] of Object.entries(rsum.report_files)) {
					const abs = path.join(rootClosureDir, rel);
					if (!isSha256Hex(wantSha)) {
						rootGate.errors.push(`root summary report_files invalid sha256 for ${rel}`);
					} else if (!onDiskNonSummary.has(rel) || !existsSync(abs)) {
						rootGate.errors.push(`root summary report_files entry missing on disk: ${rel}`);
					} else if (sha256Hex(readFileSync(abs)) !== wantSha) {
						rootGate.errors.push(`root summary report_files hash mismatch for ${rel}`);
					} else {
						rfVerified++;
					}
				}
				for (const rel of onDiskNonSummary) {
					if (!(rel in rsum.report_files)) {
						rootGate.errors.push(`root closure dir contains file unlisted in summary.report_files: ${rel}`);
					}
				}
				rootGate.report_files_verified = rfVerified;
			}

			// 2. Parse authoritative 7-column `notices.tsv` (required for data-file provenance + path-scoped license checks).
			let parsedNoticesTsv = null;
			if (existsSync(noticesTsvPath)) {
				try {
					parsedNoticesTsv = parseRootNoticesTsv(noticesTsvPath);
					rootActiveScopedTokens = parsedNoticesTsv.activeScopedTokens;
				} catch (e) {
					rootGate.errors.push(`root notices.tsv audit: ${e.message}`);
				}
			}

			// 3. Mandatory `summary.notices` (`root-notices/1`) with explicit `problems: []` + 1:1 byte copy into LICENSES/root-notices/.
			const rn = rsum.notices;
			if (!rn || typeof rn !== "object") {
				rootGate.errors.push("missing_root_notices_evidence: summary.json lacks authoritative 'notices' (schema root-notices/1)");
			} else {
				rootGate.notices_schema = rn.schema ?? null;
				if (rn.schema !== "root-notices/1") {
					rootGate.errors.push(`unexpected root notices schema: ${rn.schema} (expected root-notices/1)`);
				}
				if (!Array.isArray(rn.problems)) {
					rootGate.errors.push("invalid_root_notices_problems: summary.notices.problems must exist and be an array");
				} else {
					rootGate.notices_problems = rn.problems.length;
					if (rn.problems.length > 0) {
						rootGate.errors.push(`root_notices_problems_nonzero: summary.notices.problems has ${rn.problems.length} problems (${rn.problems.slice(0, 2).join("; ")})`);
					}
				}
				if (!(typeof rn.closure_files === "number" && rn.closure_files > 0)) {
					rootGate.errors.push(`invalid summary.notices.closure_files: ${rn.closure_files}`);
				}
				const declaredNoticeFiles = rn.files && typeof rn.files === "object" ? rn.files : null;
				const declaredKeys = declaredNoticeFiles ? Object.keys(declaredNoticeFiles).sort() : [];
				if (declaredKeys.length === 0 || !existsSync(noticesDirPath) || gateRootNoticeFileHashes.size === 0) {
					rootGate.errors.push("missing_root_notices_evidence: summary.notices.files or notices/ directory is empty/missing");
				} else {
					let verifiedRootNotices = 0;
					const missingNotices = [];
					const tamperedNotices = [];
					const verifiedBundleRels = new Set();
					for (const noticeKey of declaredKeys) {
						const invSha = declaredNoticeFiles[noticeKey];
						if (!noticeKey.startsWith("notices/") || !isSha256Hex(invSha)) {
							tamperedNotices.push(`summary.notices.files:${noticeKey}`);
							continue;
						}
						const diskSha = gateRootNoticeFileHashes.get(noticeKey);
						if (!diskSha) {
							missingNotices.push(`gate:${noticeKey}`);
							continue;
						}
						if (diskSha !== invSha) {
							tamperedNotices.push(`gate:${noticeKey}`);
							continue;
						}
						if (parsedNoticesTsv) {
							const tsvRec = parsedNoticesTsv.byNoticePath.get(noticeKey);
							if (!tsvRec || tsvRec.sha256 !== invSha) {
								tamperedNotices.push(`notices.tsv:${noticeKey}`);
								continue;
							}
						}
						const subRel = noticeKey.slice("notices/".length);
						const bundleRel = `LICENSES/root-notices/${subRel}`;
						verifiedBundleRels.add(bundleRel);
						const bundled = fileHashes[bundleRel];
						if (!bundled) {
							missingNotices.push(bundleRel);
						} else if (bundled.sha256 !== invSha) {
							tamperedNotices.push(bundleRel);
						} else {
							verifiedRootNotices++;
						}
					}
					if (gateRootNoticeFileHashes.size !== declaredKeys.length) {
						rootGate.errors.push(`root closure notices/ file count (${gateRootNoticeFileHashes.size}) != summary.notices.files count (${declaredKeys.length})`);
					}
					if (parsedNoticesTsv && parsedNoticesTsv.byNoticePath.size !== declaredKeys.length) {
						rootGate.errors.push(`root notices.tsv row count (${parsedNoticesTsv.byNoticePath.size}) != summary.notices.files count (${declaredKeys.length})`);
					}
					if (bundledRootNoticesSubtree.file_count !== verifiedRootNotices) {
						const extras = Object.keys(fileHashes)
							.filter((k) => k.startsWith("LICENSES/root-notices/") && !verifiedBundleRels.has(k));
						rootGate.errors.push(`bundle LICENSES/root-notices/ count (${bundledRootNoticesSubtree.file_count}) != verified root notices (${verifiedRootNotices}; e.g. ${extras[0] ?? "mismatch"})`);
					}
					rootGate.notices_verified = verifiedRootNotices;
					if (missingNotices.length > 0) {
						rootGate.errors.push(`missing ${missingNotices.length} required root notice files (e.g. ${missingNotices[0]})`);
					}
					if (tamperedNotices.length > 0) {
						rootGate.errors.push(`hash mismatch on ${tamperedNotices.length} root notice files (e.g. ${tamperedNotices[0]})`);
					}
					if (
						missingNotices.length === 0 &&
						tamperedNotices.length === 0 &&
						Array.isArray(rn.problems) &&
						rn.problems.length === 0 &&
						verifiedRootNotices === declaredKeys.length &&
						bundledRootNoticesSubtree.file_count === verifiedRootNotices
					) {
						rootGate.root_notices_verified = true;
					}
				}
			}

			// 4. Mandatory `summary["root-tar"]` typed file binding (`program` | `data` | `generated`).
			const rt = rsum["root-tar"];
			if (!rt || typeof rt !== "object") {
				rootGate.errors.push(`unresolved_root_final_elf_binding: summary.json lacks authoritative 'root-tar' binding for initrd.tar (${initrdSha})`);
			} else {
				rootGate.root_tar_sha256 = rt.sha256 ?? null;
				rootGate.root_tar_files = rt.files ?? null;
				rootGate.tar_problems = Array.isArray(rt.problems) ? rt.problems.length : null;
				if (!initrdSha || rt.sha256 !== initrdSha) {
					rootGate.errors.push(`root-tar sha256 (${rt.sha256}) != bundle initrd.tar (${initrdSha})`);
				}
				if (!Array.isArray(rt.problems) || rt.problems.length > 0) {
					rootGate.errors.push(`root-tar binding has ${rt.problems?.length ?? "unknown"} problems: ${(rt.problems ?? []).join("; ")}`);
				}
				const boundFiles = rt.files && typeof rt.files === "object" ? rt.files : {};
				const boundPaths = Object.keys(boundFiles).sort();
				if (boundPaths.length === 0) {
					rootGate.errors.push("root-tar binding lists zero files");
				}

				const tarAudit = initrdBuf ? auditUstarArchive(initrdBuf) : null;
				if (tarAudit) {
					for (const e of tarAudit.errors) {
						rootGate.errors.push(`initrd.tar audit: ${e}`);
					}
					rootGate.root_tar_hardlinks = Object.fromEntries(tarAudit.hardlinks);
					rootGate.root_tar_file_hashes = Object.fromEntries(
						[...tarAudit.regularFiles.entries()].map(([p, info]) => [p, info.sha256]),
					);
					for (const actualPath of tarAudit.regularFiles.keys()) {
						if (!boundFiles[actualPath]) {
							rootGate.errors.push(`bundle initrd.tar contains unbound regular file: ${actualPath}`);
						}
					}
					for (const claimedPath of boundPaths) {
						if (!tarAudit.regularFiles.has(claimedPath)) {
							rootGate.errors.push(`root-tar binding claims missing file in initrd.tar: ${claimedPath}`);
						}
					}
				}

				const neededProgs = new Set();
				const extraLicenseMaps = [];
				for (const tarPath of boundPaths) {
					const rec = boundFiles[tarPath];
					if (!rec || typeof rec !== "object" || Array.isArray(rec)) {
						rootGate.errors.push(`invalid_root_tar_record: root-tar.files['${tarPath}'] must be a typed object {kind, ..., sha256}`);
						continue;
					}
					if (!isSha256Hex(rec.sha256)) {
						rootGate.errors.push(`missing_root_file_hash: root-tar.files['${tarPath}'] missing valid 64-hex sha256`);
						continue;
					}
					const actualEntry = tarAudit?.regularFiles.get(tarPath);
					if (actualEntry && actualEntry.sha256 !== rec.sha256) {
						rootGate.errors.push(`initrd.tar ${tarPath} sha256 (${actualEntry.sha256}) != root-tar.files['${tarPath}'].sha256 (${rec.sha256})`);
					}
					if (rec.kind === "program") {
						if (typeof rec.program !== "string" || !rec.program.trim()) {
							rootGate.errors.push(`invalid_root_tar_record: root-tar.files['${tarPath}'] kind='program' missing program name`);
						} else {
							neededProgs.add(rec.program);
						}
					} else if (rec.kind === "data") {
						if (typeof rec.source !== "string" || !rec.source.trim() || typeof rec.git_blob !== "string" || !/^[0-9a-f]{40}$/.test(rec.git_blob)) {
							rootGate.errors.push(`invalid_root_tar_record: root-tar.files['${tarPath}'] kind='data' requires source and 40-hex git_blob`);
						} else {
							const dataNotice = parsedNoticesTsv?.dataLicensesBySource.get(rec.source);
							if (!dataNotice || !rsum.notices?.files?.[dataNotice.notice]) {
								rootGate.errors.push(`missing_root_data_notice: root-tar data file '${tarPath}' (source '${rec.source}') lacks provenance/license notice in notices.tsv/summary.notices.files`);
							} else {
								extraLicenseMaps.push({ [dataNotice.license]: 1 });
								rootGate.data_files_verified.push(tarPath);
							}
						}
					} else if (rec.kind === "generated") {
						if (typeof rec.regenerated !== "string" || !rec.regenerated.trim()) {
							rootGate.errors.push(`invalid_root_tar_record: root-tar.files['${tarPath}'] kind='generated' requires regenerated path`);
						} else {
							rootGate.generated_files_verified.push(tarPath);
						}
					} else if (rec.kind === "repo") {
						const src = typeof rec.source === "string" ? rec.source.trim() : "";
						const lic = typeof rec.license === "string" ? rec.license.trim() : "";
						const srcSegs = src.split("/");
						if (!src.startsWith("freebsd/root/") || src.includes("\\") || src.includes("\0") || srcSegs.some((s) => !s || s === "." || s === "..")) {
							rootGate.errors.push(`invalid_root_repo_source: root-tar.files['${tarPath}'] kind='repo' source '${src}' must be a clean path under freebsd/root/`);
						} else {
							const repoRootDir = path.resolve(RELEASE_GATE_HERE, "..", "..");
							const allowedRootBase = realpathSync(path.join(repoRootDir, "freebsd", "root"));
							const absRepoFile = path.join(repoRootDir, src);
							let repoBuf = null;
							if (!existsSync(absRepoFile)) {
								rootGate.errors.push(`missing_root_repo_file: root-tar.files['${tarPath}'] source '${src}' does not exist`);
							} else {
								const st = lstatSync(absRepoFile);
								if (!st.isFile() || st.isSymbolicLink()) {
									rootGate.errors.push(`invalid_root_repo_source: root-tar.files['${tarPath}'] source '${src}' must be a regular non-symlink file`);
								} else {
									const realRepoFile = realpathSync(absRepoFile);
									if (!realRepoFile.startsWith(allowedRootBase + path.sep)) {
										rootGate.errors.push(`invalid_root_repo_source: root-tar.files['${tarPath}'] source '${src}' escapes freebsd/root/`);
									} else {
										repoBuf = readFileSync(absRepoFile);
										const repoSha = sha256Hex(repoBuf);
										if (repoSha !== rec.sha256) {
											rootGate.errors.push(`repo_file_sha256_mismatch: root-tar.files['${tarPath}'] sha256 (${rec.sha256}) != repo file '${src}' (${repoSha})`);
										}
									}
								}
							}
							const licErr = checkReportLicenseExpr(lic);
							if (licErr) {
								rootGate.errors.push(`invalid_root_repo_license: root-tar.files['${tarPath}'] (${src}): ${licErr}`);
							} else if (repoBuf) {
								const headerLines = repoBuf.toString("utf8").split(/\r?\n/).slice(0, 20);
								const spdxLines = headerLines
									.map((l) => l.indexOf("SPDX-License-Identifier:") >= 0 ? l.slice(l.indexOf("SPDX-License-Identifier:") + "SPDX-License-Identifier:".length).replace(/\*\/$/, "").trim() : null)
									.filter(Boolean);
								if (spdxLines.length === 0) {
									rootGate.errors.push(`invalid_root_repo_license: repo file '${src}' lacks SPDX-License-Identifier header`);
								} else {
									let fileLicOk = true;
									for (const fl of spdxLines) {
										const flErr = checkReportLicenseExpr(fl);
										if (flErr) {
											rootGate.errors.push(`invalid_root_repo_license: repo file '${src}' header SPDX '${fl}': ${flErr}`);
											fileLicOk = false;
										}
									}
									if (fileLicOk && !spdxLines.includes(lic)) {
										rootGate.errors.push(`invalid_root_repo_license: repo file '${src}' header SPDX (${spdxLines.join(", ")}) does not match declared '${lic}'`);
									}
									if (fileLicOk && spdxLines.includes(lic) && sha256Hex(repoBuf) === rec.sha256) {
										extraLicenseMaps.push({ [lic]: 1 });
										rootGate.repo_files_verified.push(tarPath);
									}
								}
							}
						}
					} else {
						rootGate.errors.push(`invalid_root_tar_record: root-tar.files['${tarPath}'] has unsupported kind '${rec.kind}'`);
					}
				}

				// A generated file's inputs are the notices rows marked "data" (the data files the
				// root ships, and what its regenerated files are made from): their licenses too.
				if (rootGate.generated_files_verified.length > 0) {
					for (const dn of parsedNoticesTsv?.dataLicensesBySource.values() ?? []) extraLicenseMaps.push({ [dn.license]: 1 });
				}
				rootCopyleft = rootScopedCopyleft({ activeScopedTokens: rootActiveScopedTokens, rootTarFiles: boundFiles, initrdSha, trustedPin: pin });
				if (rootActiveScopedTokens.has(SCOPED_COPYLEFT.license) && !rootCopyleft) {
					rootGate.errors.push(`root_scoped_copyleft_misplaced: notices.tsv scopes ${SCOPED_COPYLEFT.license}, but the root is not the pinned interactive root binding ${SCOPED_COPYLEFT.rootFile} as a regenerated file`);
				}
				rootGate.scoped_copyleft = rootCopyleft;
				if (neededProgs.has("init")) neededProgs.add("reroot_seed");
				let totalVetoes = 0;
				let totalUnresolved = 0;
				const progLicenseMaps = [...extraLicenseMaps];
				for (const prog of [...neededProgs].sort()) {
					const ps = rsum[prog];
					if (!ps) {
						rootGate.errors.push(`root closure summary missing constituent program entry: ${prog}`);
						continue;
					}
					const v = Array.isArray(ps.vetoes) ? ps.vetoes.length : 1;
					const u = Array.isArray(ps.inputs_unresolved) ? ps.inputs_unresolved.length : 1;
					totalVetoes += v;
					totalUnresolved += u;
					if (v > 0) rootGate.errors.push(`root program ${prog} has ${v} vetoes`);
					if (u > 0) rootGate.errors.push(`root program ${prog} has ${u} unresolved inputs`);
					if (!(ps.inputs > 0) || !(ps.files > 0)) {
						rootGate.errors.push(`root program ${prog} has empty inputs/files`);
					}
					if (!ps.licenses || typeof ps.licenses !== "object" || Object.keys(ps.licenses).length === 0) {
						rootGate.errors.push(`root program ${prog} missing licenses map`);
					} else {
						progLicenseMaps.push(ps.licenses);
					}
					rootGate.programs_verified.push(prog);
				}
				if (progLicenseMaps.length > 0) {
					try {
						const rootAllowed = new Set([...ALLOWED_SPDX_LICENSES, ...rootActiveScopedTokens]);
						derivedRootSpdx = deriveCanonicalSpdxFromReportLicenses(progLicenseMaps, { allowedLicenses: rootAllowed, scopedCopyleft: rootCopyleft });
						rootGate.derived_spdx_expression = derivedRootSpdx.spdx_expression;
					} catch (e) {
						rootGate.errors.push(`root closure license audit: ${e.message}`);
					}
				}
				rootGate.closure_vetoes = totalVetoes;
				rootGate.unresolved_inputs = totalUnresolved;

				if (rootGate.errors.length === 0) {
					rootGate.final_elf_binding_verified = true;
					rootGate.status = "pass";
				}
			}
		}
	}

	// ---- Gate 8: Independent Package Set Gate (fbsd-pkg's set, served at pkg/) ----
	// A bundle either ships no package set (no pkg/, no LICENSES/pkg-notices/: "absent")
	// or a whole one, bound like a root (freebsd/root/build.sh pkgset):
	//   - closure summary.json pinned in trusted PIN.json pkgset.gate_summary_sha256,
	//     report_files 1:1 on disk, 0 vetoes and 0 unresolved inputs per program;
	//   - notices.tsv rows pass the license policy (parseRootNoticesTsv), summary.notices
	//     (root-notices/1) has no problems, and LICENSES/pkg-notices/ is a byte copy of notices/;
	//   - summary["root-tar"] (pkgset.tar) binds every program file by sha256, 0 problems;
	//   - pkg/MANIFEST.tsv is the root's /usr/share/fbsd-pkg/MANIFEST.tsv, byte for byte
	//     (from the audited initrd.tar), and pkg/ holds exactly its files at its sha256s:
	//     the programs bound above and the set's NOTICES.txt.
	let derivedPkgSpdx = null;
	let pkgActiveScopedTokens = new Set();
	const bundlePkgFiles = walk.files.filter((f) => f.startsWith("pkg/"));
	const bundlePkgNotices = walk.files.filter((f) => f.startsWith("LICENSES/pkg-notices/"));
	const pkgGate = {
		status: "rejected",
		closure_dir: pkgsetClosureDir ? path.resolve(pkgsetClosureDir) : null,
		summary_json_sha256: null,
		programs_verified: [],
		files_verified: 0,
		notices_verified: 0,
		report_files_verified: null,
		manifest_matches_root: false,
		derived_spdx_expression: null,
		errors: [],
	};
	if (bundlePkgFiles.length === 0 && bundlePkgNotices.length === 0) {
		pkgGate.status = "absent";
		if (pkgsetClosureDir) pkgGate.errors.push("a package set closure was supplied, and the bundle ships no pkg/");
		if (pkgGate.errors.length === 0) pkgGate.status = "pass";
		pkgGate.shipped = false;
	} else {
		pkgGate.shipped = true;
		const pe = pkgGate.errors;
		if (!pkgsetClosureDir) {
			pe.push("missing_pkgset_gate: the bundle ships pkg/ and no package set closure was supplied (--pkgset-closure-dir)");
		} else {
			const sumPath = path.join(pkgsetClosureDir, "summary.json");
			const noticesTsvPath = path.join(pkgsetClosureDir, "notices.tsv");
			const noticesDir = path.join(pkgsetClosureDir, "notices");
			pkgGate.summary_json_sha256 = sha256FileIfExists(sumPath);
			const pinned = trustedPin?.pkgset?.gate_summary_sha256;
			if (!isSha256Hex(pinned)) pe.push("pkgset_summary_not_pinned: trusted PIN.json pkgset.gate_summary_sha256 is missing or invalid");
			else if (pkgGate.summary_json_sha256 !== pinned) pe.push(`pkgset_summary_pin_mismatch: ${pkgGate.summary_json_sha256} != trusted PIN pkgset.gate_summary_sha256 ${pinned}`);
			if (!existsSync(sumPath)) {
				pe.push(`missing package set summary.json: ${sumPath}`);
			} else {
				const psum = JSON.parse(readFileSync(sumPath, "utf8"));
				// report_files 1:1
				const rfw = walkBundleFiles(pkgsetClosureDir);
				if (rfw.symlinks.length > 0 || rfw.special.length > 0) pe.push(`forbidden symlink/special file in package set closure: ${[...rfw.symlinks, ...rfw.special].join(", ")}`);
				const onDisk = new Set(rfw.files.filter((f) => f !== "summary.json"));
				const rf = psum.report_files && typeof psum.report_files === "object" ? psum.report_files : {};
				let rfOk = 0;
				for (const [rel, want] of Object.entries(rf)) {
					if (!isSha256Hex(want) || !onDisk.has(rel) || sha256Hex(readFileSync(path.join(pkgsetClosureDir, rel))) !== want) pe.push(`package set report_files mismatch: ${rel}`);
					else rfOk++;
				}
				for (const rel of onDisk) if (!(rel in rf)) pe.push(`package set closure has a file unlisted in report_files: ${rel}`);
				if (Object.keys(rf).length === 0) pe.push("package set summary.json has no report_files");
				pkgGate.report_files_verified = rfOk;
				// notices
				let parsed = null;
				try {
					parsed = parseRootNoticesTsv(noticesTsvPath);
					pkgActiveScopedTokens = parsed.activeScopedTokens;
				} catch (e) {
					pe.push(`package set notices.tsv audit: ${e.message}`);
				}
				const pn = psum.notices;
				if (!pn || pn.schema !== "root-notices/1" || !Array.isArray(pn.problems) || pn.problems.length > 0) {
					pe.push(`package set summary.notices must be root-notices/1 with problems: [] (got ${pn?.schema}, ${pn?.problems?.length ?? "no"} problems)`);
				}
				const nw = existsSync(noticesDir) ? walkBundleFiles(noticesDir).files : [];
				const shipped = new Set(bundlePkgNotices.map((f) => f.slice("LICENSES/pkg-notices/".length)));
				let nOk = 0;
				for (const rel of nw) {
					const want = sha256Hex(readFileSync(path.join(noticesDir, rel)));
					const row = parsed?.byNoticePath.get(`notices/${rel}`);
					if (!row || row.sha256 !== want) pe.push(`package set notice not in notices.tsv at its sha256: notices/${rel}`);
					else if (!shipped.has(rel) || fileHashes[`LICENSES/pkg-notices/${rel}`]?.sha256 !== want) pe.push(`package set notice not shipped verbatim: LICENSES/pkg-notices/${rel}`);
					else nOk++;
				}
				for (const rel of shipped) if (!nw.includes(rel)) pe.push(`shipped package set notice not in the closure: LICENSES/pkg-notices/${rel}`);
				if (parsed && parsed.byNoticePath.size !== nw.length) pe.push(`package set notices.tsv lists ${parsed.byNoticePath.size} notices, notices/ has ${nw.length}`);
				pkgGate.notices_verified = nOk;
				// programs and their binding
				const rt = psum["root-tar"];
				const progs = Object.keys(psum).filter((k) => !["root-tar", "notices", "report_files"].includes(k));
				const licenseMaps = [];
				for (const prog of progs.sort()) {
					const ps = psum[prog];
					if (!Array.isArray(ps?.vetoes) || ps.vetoes.length > 0) pe.push(`package set program ${prog} has ${ps?.vetoes?.length ?? "unknown"} vetoes`);
					else if (!Array.isArray(ps.inputs_unresolved) || ps.inputs_unresolved.length > 0) pe.push(`package set program ${prog} has unresolved inputs`);
					else if (!ps.licenses || typeof ps.licenses !== "object") pe.push(`package set program ${prog} has no licenses`);
					else { licenseMaps.push(ps.licenses); pkgGate.programs_verified.push(prog); }
				}
				const bound = new Map();
				if (!rt || !Array.isArray(rt.problems) || rt.problems.length > 0 || !rt.files) {
					pe.push(`package set root-tar binding missing or with problems: ${(rt?.problems ?? []).join("; ")}`);
				} else {
					for (const [name, w] of Object.entries(rt.files)) {
						if (w?.kind !== "program" || !progs.includes(w.program) || !isSha256Hex(w.sha256)) pe.push(`package set root-tar entry is not a bound program: ${name}`);
						else bound.set(name, w.sha256);
					}
					for (const prog of progs) if (![...Object.values(rt.files)].some((w) => w?.program === prog)) pe.push(`package set program ${prog} has no file in pkgset.tar`);
				}
				// MANIFEST.tsv: the root's, and pkg/ exactly its files
				const rootManifestSha = rootGate.root_tar_file_hashes?.["usr/share/fbsd-pkg/MANIFEST.tsv"] ?? null;
				if (!fileHashes["pkg/MANIFEST.tsv"]) pe.push("missing pkg/MANIFEST.tsv");
				else if (!rootManifestSha || fileHashes["pkg/MANIFEST.tsv"].sha256 !== rootManifestSha) pe.push(`pkg/MANIFEST.tsv (${fileHashes["pkg/MANIFEST.tsv"].sha256}) is not the root's usr/share/fbsd-pkg/MANIFEST.tsv (${rootManifestSha})`);
				else {
					pkgGate.manifest_matches_root = true;
					const rows = readFileSync(path.join(resolvedBundle, "pkg/MANIFEST.tsv"), "utf8").split("\n").filter((l) => l && !l.startsWith("#")).map((l) => l.split("\t"));
					const want = new Map();
					for (const r of rows) {
						if (r.length !== 6 || !isSha256Hex(r[3]) || !/^[A-Za-z0-9._+-]+$/.test(r[2])) { pe.push(`malformed pkg/MANIFEST.tsv row: ${r.join(" ")}`); continue; }
						want.set(`pkg/${r[2]}`, { name: r[0], sha256: r[3], bytes: Number(r[4]) });
					}
					const noticesTxt = rf["NOTICES.txt"];
					for (const [rel, w] of want) {
						const h = fileHashes[rel];
						if (!h || h.sha256 !== w.sha256 || h.bytes !== w.bytes) { pe.push(`${rel} is not the manifest's (${w.sha256})`); continue; }
						const isNotices = w.name === "NOTICES";
						if (isNotices ? w.sha256 !== noticesTxt : bound.get(rel.slice(4)) !== w.sha256) pe.push(`${rel} is not ${isNotices ? "the closure's NOTICES.txt" : "a program bound by the closure"}`);
						else pkgGate.files_verified++;
					}
					for (const f of bundlePkgFiles) if (f !== "pkg/MANIFEST.tsv" && !want.has(f)) pe.push(`pkg/ file not in the manifest: ${f}`);
					for (const name of bound.keys()) if (!want.has(`pkg/${name}`)) pe.push(`bound program file not in the manifest: ${name}`);
				}
				if (licenseMaps.length > 0) {
					try {
						derivedPkgSpdx = deriveCanonicalSpdxFromReportLicenses(licenseMaps, { allowedLicenses: new Set([...ALLOWED_SPDX_LICENSES, ...pkgActiveScopedTokens]) });
						pkgGate.derived_spdx_expression = derivedPkgSpdx.spdx_expression;
					} catch (e) {
						pe.push(`package set license derivation: ${e.message}`);
					}
				}
			}
		}
		if (pe.length === 0) pkgGate.status = "pass";
	}

	// ---- Gate 7: Independent NSH 0.9.0 Closure Gate ----
	let derivedNshSpdx = null;
	const nshSubtree = computeSubtreeDigest(resolvedBundle, "nsh/", fileHashes);
	const bundledNshNoticesSubtree = computeSubtreeDigest(resolvedBundle, "LICENSES/nsh-notices/", fileHashes);
	const nshGate = {
		status: "rejected",
		report_dir: nshGateDir ? path.resolve(nshGateDir) : null,
		report_digests: null,
		schema: null,
		features: null,
		nsh_file_count: nshSubtree.file_count,
		nsh_tree_sha256: nshSubtree.tree_sha256,
		runtime_sha256: null,
		build_provenance_sha256: null,
		packages_verified: null,
		notices_verified: 0,
		report_files_verified: null,
		derived_spdx_expression: null,
		vetoes: null,
		gpl_veto_count: 0,
		unattributed_bundle_files: 0,
		errors: [],
	};
	if (nshSubtree.file_count === 0) {
		nshGate.errors.push("bundle contains zero files under nsh/");
	}
	if (nshGateDir) {
		const sumPath = path.join(nshGateDir, "summary.json");
		const vetoesPath = path.join(nshGateDir, "vetoes.txt");
		const filesTsvPath = path.join(nshGateDir, "files.tsv");
		const packagesTsvPath = path.join(nshGateDir, "packages.tsv");
		const choicesTsvPath = path.join(nshGateDir, "choices.tsv");
		const fileEvidencePath = path.join(nshGateDir, "file-evidence.tsv");
		const noticesDirPath = path.join(nshGateDir, "notices");
		let gateNoticesTreeSha = null;
		let gateNoticesCount = 0;
		const gateNoticeFileHashes = new Map();
		if (existsSync(noticesDirPath)) {
			const nWalk = walkBundleFiles(noticesDirPath);
			if (nWalk.symlinks.length > 0 || nWalk.special.length > 0) {
				nshGate.errors.push(`forbidden symlink/special file in NSH gate notices/: ${[...nWalk.symlinks, ...nWalk.special].join(", ")}`);
			}
			const lines = [];
			for (const rel of nWalk.files) {
				const h = sha256Hex(readFileSync(path.join(noticesDirPath, rel)));
				gateNoticeFileHashes.set(rel, h);
				lines.push(`${h}  ${rel}\n`);
			}
			gateNoticesCount = nWalk.files.length;
			gateNoticesTreeSha = sha256Hex(Buffer.from(lines.join(""), "utf8"));
		}
		nshGate.report_digests = {
			summary_json_sha256: sha256FileIfExists(sumPath),
			vetoes_txt_sha256: sha256FileIfExists(vetoesPath),
			files_tsv_sha256: sha256FileIfExists(filesTsvPath),
			packages_tsv_sha256: sha256FileIfExists(packagesTsvPath),
			choices_tsv_sha256: sha256FileIfExists(choicesTsvPath),
			file_evidence_tsv_sha256: sha256FileIfExists(fileEvidencePath),
			notices_file_count: gateNoticesCount,
			notices_tree_sha256: gateNoticesTreeSha,
		};
		for (const [label, p] of [
			["summary.json", sumPath],
			["vetoes.txt", vetoesPath],
			["files.tsv", filesTsvPath],
			["packages.tsv", packagesTsvPath],
			["choices.tsv", choicesTsvPath],
			["file-evidence.tsv", fileEvidencePath],
		]) {
			if (!existsSync(p)) nshGate.errors.push(`missing required NSH gate artifact ${label}: ${p}`);
		}
		if (existsSync(sumPath)) {
			const nsum = JSON.parse(readFileSync(sumPath, "utf8"));
			nshGate.schema = nsum.schema ?? null;
			nshGate.features = nsum.source?.features ?? null;
			nshGate.runtime_sha256 = nsum.runtime?.sha256 ?? null;
			nshGate.build_provenance_sha256 = nsum.build?.provenance ?? null;
			nshGate.vetoes = nsum.vetoes ?? null;

			// The report is the one PIN.json names: summary.json and files.tsv by exact
			// sha256 (mandatory; a summary edited in any way, or a PIN without the
			// digests, rejects).
			const wantSummarySha = pin?.nsh_web?.gate_summary_sha256;
			const wantFilesTsvSha = pin?.nsh_web?.gate_files_tsv_sha256;
			if (!isSha256Hex(wantSummarySha)) {
				nshGate.errors.push("nsh_summary_not_pinned: PIN.json nsh_web.gate_summary_sha256 is missing or not a sha256");
			} else if (nshGate.report_digests.summary_json_sha256 !== wantSummarySha) {
				nshGate.errors.push(`nsh_summary_pin_mismatch: NSH gate summary.json sha256 (${nshGate.report_digests.summary_json_sha256}) != PIN.json nsh_web.gate_summary_sha256 (${wantSummarySha})`);
			}
			if (!isSha256Hex(wantFilesTsvSha)) {
				nshGate.errors.push("nsh_files_tsv_not_pinned: PIN.json nsh_web.gate_files_tsv_sha256 is missing or not a sha256");
			} else if (nshGate.report_digests.files_tsv_sha256 !== wantFilesTsvSha) {
				nshGate.errors.push(`nsh_files_tsv_pin_mismatch: NSH gate files.tsv sha256 (${nshGate.report_digests.files_tsv_sha256}) != PIN.json nsh_web.gate_files_tsv_sha256 (${wantFilesTsvSha})`);
			}

			// Mandatory summary.report_files ({relative-path: sha256} over every report
			// output except summary.json itself, incl. notices/**), verified 1:1 on disk.
			if (!nsum.report_files || typeof nsum.report_files !== "object" || Array.isArray(nsum.report_files) || Object.keys(nsum.report_files).length === 0) {
				nshGate.errors.push("missing_nsh_report_files: NSH gate summary.json must provide a non-empty report_files map binding every report output");
			} else {
				const reportWalk = walkBundleFiles(nshGateDir);
				if (reportWalk.symlinks.length > 0 || reportWalk.special.length > 0) {
					nshGate.errors.push(`forbidden symlink/special file in NSH gate dir: ${[...reportWalk.symlinks, ...reportWalk.special].join(", ")}`);
				}
				const onDiskNonSummary = new Set(reportWalk.files.filter((f) => f !== "summary.json"));
				const declaredKeys = Object.keys(nsum.report_files);
				let rfVerified = 0;
				for (const rel of declaredKeys) {
					const wantSha = nsum.report_files[rel];
					const abs = path.join(nshGateDir, rel);
					if (!isSha256Hex(wantSha)) {
						nshGate.errors.push(`NSH summary report_files invalid sha256 for ${rel}`);
					} else if (!onDiskNonSummary.has(rel) || !existsSync(abs)) {
						nshGate.errors.push(`NSH summary report_files entry missing on disk: ${rel}`);
					} else {
						const gotSha = sha256Hex(readFileSync(abs));
						if (gotSha !== wantSha) {
							nshGate.errors.push(`NSH summary report_files hash mismatch for ${rel}`);
						} else {
							rfVerified++;
						}
					}
				}
				for (const rel of onDiskNonSummary) {
					if (!(rel in nsum.report_files)) {
						nshGate.errors.push(`NSH gate dir contains file unlisted in summary.report_files: ${rel}`);
					}
				}
				nshGate.report_files_verified = rfVerified;
			}

			if (nsum.schema !== "nsh-gate-report/1") {
				nshGate.errors.push(`unexpected NSH gate summary schema: ${nsum.schema} (expected nsh-gate-report/1)`);
			}
			if (pin?.nsh_web?.profile && nsum.source?.features !== pin.nsh_web.profile) {
				nshGate.errors.push(`NSH gate features (${nsum.source?.features}) != PIN.json (${pin.nsh_web.profile})`);
			}
			if (pin?.nsh_web?.source_archive_sha256 && nsum.source?.archive !== pin.nsh_web.source_archive_sha256) {
				nshGate.errors.push(`NSH gate source.archive (${nsum.source?.archive}) != PIN.json`);
			}
			if (pin?.nsh_web?.cargo_lock_sha256 && nsum.source?.cargo_lock !== pin.nsh_web.cargo_lock_sha256) {
				nshGate.errors.push(`NSH gate source.cargo_lock (${nsum.source?.cargo_lock}) != PIN.json`);
			}
			if (pin?.nsh_web?.patch_sha256 && nsum.source?.patches?.["0001-web-terminal-page.patch"] !== pin.nsh_web.patch_sha256) {
				nshGate.errors.push("NSH gate source.patches['0001-web-terminal-page.patch'] mismatch with PIN.json");
			}
			const wantRuntime = pin?.nsh_web?.nsh_browser_wasm_sha256;
			if (wantRuntime && nsum.runtime?.sha256 !== wantRuntime) {
				nshGate.errors.push(`NSH gate runtime sha256 (${nsum.runtime?.sha256}) != PIN.json (${wantRuntime})`);
			}
			if (pin?.nsh_web?.build_provenance_sha256 && nsum.build?.provenance !== pin.nsh_web.build_provenance_sha256) {
				nshGate.errors.push(`NSH gate build.provenance (${nsum.build?.provenance}) != PIN.json`);
			}
			if (nsum.build?.rejected !== 0) {
				nshGate.errors.push(`NSH gate build.rejected=${nsum.build?.rejected} (must be 0)`);
			}
			if (nsum.status !== "pass") {
				nshGate.errors.push(`nsh_closure_unresolved_or_vetoed: NSH gate status=${nsum.status} (vetoes=${nsum.vetoes})`);
			}
			if (nsum.vetoes !== 0) {
				nshGate.errors.push(`nsh_closure_vetoes_nonzero: ${nsum.vetoes} vetoes in NSH closure`);
			}
			if (existsSync(vetoesPath)) {
				const vLines = readFileSync(vetoesPath, "utf8").split(/\r?\n/).filter(Boolean);
				const gplLines = vLines.filter((l) => GPL_FAMILY_RE.test(l));
				nshGate.gpl_veto_count = gplLines.length;
				if (gplLines.length > 0) {
					nshGate.errors.push(`nsh_gpl_vetoes: ${gplLines.length} GPL vetoes present (${gplLines[0]})`);
				}
				if (vLines.length > 0) {
					nshGate.errors.push(`nsh_vetoes_txt_nonempty: ${vLines.length} veto lines in vetoes.txt`);
				}
			}
			if (existsSync(filesTsvPath)) {
				const tsvMap = new Map();
				const lines = readFileSync(filesTsvPath, "utf8").split(/\r?\n/).filter(Boolean);
				for (const line of lines.slice(1)) {
					const cols = line.split("\t");
					if (cols.length >= 4) {
						tsvMap.set(cols[0], { sha256: cols[1], origin: cols[2], license: cols[3] });
					}
				}
				const sumPkgFiles = nsum.package_files && typeof nsum.package_files === "object" ? nsum.package_files : null;
				if (!sumPkgFiles) {
					nshGate.errors.push("NSH gate summary.json missing package_files hash map");
				} else if (Object.keys(sumPkgFiles).length !== nshSubtree.file_count) {
					nshGate.errors.push(`NSH summary package_files count (${Object.keys(sumPkgFiles).length}) != bundle nsh/ files (${nshSubtree.file_count})`);
				}
				if (tsvMap.size !== nshSubtree.file_count) {
					nshGate.errors.push(`NSH files.tsv row count (${tsvMap.size}) != bundle nsh/ files (${nshSubtree.file_count})`);
				}
				if (nsum.package?.files !== nshSubtree.file_count || nsum.package?.reproduced !== nshSubtree.file_count) {
					nshGate.errors.push(`NSH summary package count/reproduced (${nsum.package?.files}/${nsum.package?.reproduced}) != bundle nsh/ files (${nshSubtree.file_count})`);
				}
				let unattributed = 0;
				for (const rel of Object.keys(fileHashes).sort()) {
					if (!rel.startsWith("nsh/")) continue;
					const sub = rel.slice("nsh/".length);
					const rec = tsvMap.get(sub);
					const sumSha = sumPkgFiles ? sumPkgFiles[sub] : null;
					if (!rec) {
						unattributed++;
					} else if (
						rec.sha256 !== fileHashes[rel].sha256 ||
						(sumPkgFiles && sumSha !== fileHashes[rel].sha256) ||
						rec.origin === "UNATTRIBUTED" ||
						UNKNOWN_LICENSE_RE.test(rec.origin) ||
						GPL_FAMILY_RE.test(rec.license)
					) {
						unattributed++;
					}
				}
				nshGate.unattributed_bundle_files = unattributed;
				if (unattributed > 0) {
					nshGate.errors.push(`nsh_bundle_files_unattributed: ${unattributed} of ${nshSubtree.file_count} shipped nsh/ files are unattributed or hash-mismatched against NSH files.tsv/summary.json`);
				}
				// Verify every shipped nsh/**/*.br and nsh/**/*.gz decodes byte-exact to its raw sibling
				// (serve_browser.mjs serves these verbatim and the SDK does not hash NSH assets).
				let compressedSiblingsVerified = 0;
				const compressedMismatch = [];
				for (const rel of Object.keys(fileHashes).sort()) {
					if (!rel.startsWith("nsh/")) continue;
					const isBr = rel.endsWith(".br");
					const isGz = rel.endsWith(".gz");
					if (!isBr && !isGz) continue;
					const rawRel = rel.slice(0, -3);
					if (!fileHashes[rawRel]) {
						compressedMismatch.push(`${rel} (missing raw sibling ${rawRel})`);
						continue;
					}
					try {
						const compBytes = readFileSync(path.join(resolvedBundle, rel));
						const rawBytes = readFileSync(path.join(resolvedBundle, rawRel));
						const decoded = isBr ? zlib.brotliDecompressSync(compBytes) : zlib.gunzipSync(compBytes);
						if (!decoded.equals(rawBytes)) {
							compressedMismatch.push(`${rel} (decoded bytes != ${rawRel})`);
						} else {
							compressedSiblingsVerified++;
						}
					} catch (e) {
						compressedMismatch.push(`${rel} (decompress error: ${e.message})`);
					}
				}
				nshGate.compressed_siblings_verified = compressedSiblingsVerified;
				if (compressedMismatch.length > 0) {
					nshGate.errors.push(`nsh_compressed_sibling_mismatch: ${compressedMismatch.slice(0, 5).join("; ")}`);
				}
			}
			// Derive exact NSH SPDX expression from packages.tsv and verify 1:1 exact
			// SHA-256 bijection between gate/notices/** and bundle LICENSES/nsh-notices/**.
			if (existsSync(packagesTsvPath)) {
				try {
					derivedNshSpdx = deriveCanonicalSpdxFromNshPackagesTsv(packagesTsvPath);
					nshGate.packages_verified = derivedNshSpdx.package_count;
					nshGate.derived_spdx_expression = derivedNshSpdx.spdx_expression;
				} catch (e) {
					nshGate.errors.push(`NSH packages.tsv license audit: ${e.message}`);
				}
			}
			if (!existsSync(noticesDirPath)) {
				nshGate.errors.push(`missing NSH gate notices directory: ${noticesDirPath}`);
			} else if (derivedNshSpdx) {
				let verifiedNoticeCount = 0;
				const missingNotices = [];
				const tamperedNotices = [];
				const verifiedBundleNoticeRels = new Set();
				for (const [pkgKey, noticeFiles] of derivedNshSpdx.notice_files_by_pkg) {
					const pkgDirAbs = path.join(noticesDirPath, pkgKey);
					if (!existsSync(pkgDirAbs)) {
						missingNotices.push(`gate:${pkgKey}/`);
						continue;
					}
					const actualFiles = readdirSync(pkgDirAbs).sort();
					if (actualFiles.length === 0) {
						missingNotices.push(`gate:${pkgKey}/(empty)`);
						continue;
					}
					for (const nf of noticeFiles) {
						const matched = actualFiles.some((af) => af === nf || af.endsWith(`__${nf}`));
						if (!matched) {
							missingNotices.push(`gate:${pkgKey}/${nf}`);
						}
					}
					for (const af of actualFiles) {
						const gateRel = `${pkgKey}/${af}`;
						const wantSha = gateNoticeFileHashes.get(gateRel);
						const bundleNoticeRel = `LICENSES/nsh-notices/${gateRel}`;
						verifiedBundleNoticeRels.add(bundleNoticeRel);
						if (!wantSha) {
							tamperedNotices.push(`gate:${gateRel}(non-file)`);
							continue;
						}
						const got = fileHashes[bundleNoticeRel];
						if (!got) {
							missingNotices.push(bundleNoticeRel);
						} else if (got.sha256 !== wantSha) {
							tamperedNotices.push(bundleNoticeRel);
						} else {
							verifiedNoticeCount++;
						}
					}
				}
				// Reject any extra/unreferenced notice files in either gate/notices/ or bundle LICENSES/nsh-notices/.
				if (gateNoticeFileHashes.size !== verifiedNoticeCount) {
					nshGate.errors.push(`NSH gate notices/ contains ${gateNoticeFileHashes.size - verifiedNoticeCount} files outside packages.tsv`);
				}
				if (bundledNshNoticesSubtree.file_count !== verifiedNoticeCount) {
					const extras = Object.keys(fileHashes)
						.filter((k) => k.startsWith("LICENSES/nsh-notices/") && !verifiedBundleNoticeRels.has(k));
					nshGate.errors.push(`bundle LICENSES/nsh-notices/ count (${bundledNshNoticesSubtree.file_count}) != verified gate notices (${verifiedNoticeCount}; e.g. ${extras[0] ?? "mismatch"})`);
				}
				nshGate.notices_verified = verifiedNoticeCount;
				if (missingNotices.length > 0) {
					nshGate.errors.push(`missing ${missingNotices.length} bundled NSH transitive notice files (e.g. ${missingNotices[0]})`);
				}
				if (tamperedNotices.length > 0) {
					nshGate.errors.push(`hash mismatch on ${tamperedNotices.length} bundled NSH notice files (e.g. ${tamperedNotices[0]})`);
				}
			}
			if (nshGate.errors.length === 0) nshGate.status = "pass";
		}
	} else {
		nshGate.errors.push("missing_nsh_gate: no hash-bound NSH 0.9.0 closure gate report directory supplied (--nsh-gate-dir)");
	}

	// ---- Gate 4: SPDX 2.3 + CycloneDX 1.5 SBOM verification ----
	// Verifies exact SHA-256 of every file, zero GPL/unknown licenses, AND exact
	// match against dynamically derived component SPDX expressions (no abbreviated
	// hard-coded lists; no NOASSERTION on any component whose gate passed!).
	const sbomErrors = [];
	const spdxPath = path.join(resolvedBundle, "sbom/spdx-2.3.json");
	const cdxPath = path.join(resolvedBundle, "sbom/cyclonedx-1.5.json");
	let spdxFileCount = 0;
	let cdxComponentCount = 0;
	const expectedSbomFiles = (allowlist?.files ?? []).map((f) => f.path).sort();

	const rootPackage = isSystem ? "freebsd-15.2-system" : "freebsd-15.2-stock-root", rootFile = isSystem ? systemFiles[0] : "initrd.tar";
	const expectedComponentSpdx = new Map();
	if (derivedKernelSpdx) expectedComponentSpdx.set("freebsd-wasm-kernel", derivedKernelSpdx.spdx_expression);
	if (derivedRootSpdx) expectedComponentSpdx.set(rootPackage, derivedRootSpdx.spdx_expression);
	if (derivedPkgSpdx && pkgGate.status === "pass") expectedComponentSpdx.set("freebsd-15.2-pkgset", derivedPkgSpdx.spdx_expression);
	if (derivedNshSpdx && nshGate.status === "pass") expectedComponentSpdx.set("nsh-web-minimal", derivedNshSpdx.spdx_expression);
	expectedComponentSpdx.set("armuser-core", "MIT");
	expectedComponentSpdx.set("unkernel-js-core-host", "MIT");

	let derivedBundleSpdx = null;
	if (derivedKernelSpdx && derivedRootSpdx && derivedNshSpdx && nshGate.status === "pass" && (!pkgGate.shipped || derivedPkgSpdx)) {
		const bundleAllowed = new Set([
			...ALLOWED_NSH_SPDX_LICENSES,
			...kernelActiveScopedTokens,
			...rootActiveScopedTokens,
			...pkgActiveScopedTokens,
		]);
		derivedBundleSpdx = deriveCanonicalSpdxFromReportLicenses(
			[{
				[derivedKernelSpdx.spdx_expression]: 1,
				[derivedRootSpdx.spdx_expression]: 1,
				[derivedNshSpdx.spdx_expression]: 1,
				...(derivedPkgSpdx ? { [derivedPkgSpdx.spdx_expression]: 1 } : {}),
				MIT: 1,
			}],
			{ allowedLicenses: bundleAllowed, scopedCopyleft: rootCopyleft },
		);
		expectedComponentSpdx.set("freebsd-wasm-release-candidate", derivedBundleSpdx.spdx_expression);
	}

	let spdxObj = null;
	let cdxObj = null;
	let schemaValidation = null;
	// SCOPED_COPYLEFT in the SBOMs: only where both the entry and its expression are the
	// root's or the bundle's. The interactive root's derived expression may stand on the
	// root's package, initrd.tar and the root's notice files (LICENSES/root-notices/), or
	// the system's package, its disk and LICENSES/system-notices.txt;
	// the bundle's on the bundle's package. Anything else naming it, even with one of
	// those exact expressions, stays a copyleft error.
	const rootExpr = derivedRootSpdx?.spdx_expression ?? null;
	const bundleExpr = derivedBundleSpdx?.spdx_expression ?? null;
	const sbomCopyleft = (expr, owner) => {
		if (!rootCopyleft) return null;
		const e = String(expr);
		if (rootExpr && e === rootExpr && (owner === `package:${rootPackage}` || owner === `file:${rootFile}` || (isSystem ? owner === "file:LICENSES/system-notices.txt" : owner.startsWith("file:LICENSES/root-notices/")))) return rootCopyleft;
		if (bundleExpr && e === bundleExpr && owner === "package:freebsd-wasm-release-candidate") return rootCopyleft;
		return null;
	};
	const sbomName = (n) => String(n ?? "").replace(/^\.\//, "");

	if (!existsSync(spdxPath)) {
		sbomErrors.push("missing sbom/spdx-2.3.json");
	} else {
		const spdx = JSON.parse(readFileSync(spdxPath, "utf8"));
		spdxObj = spdx;
		if (spdx.spdxVersion !== "SPDX-2.3") sbomErrors.push(`unexpected spdxVersion: ${spdx.spdxVersion}`);
		if (spdx.dataLicense !== "CC0-1.0") sbomErrors.push(`unexpected dataLicense: ${spdx.dataLicense}`);
		const infos = byKey(spdx.hasExtractedLicensingInfos, (x) => x.licenseId, "SPDX license definition", sbomErrors);
		if (isSystem && systemInventoryDir && existsSync(path.join(systemInventoryDir, "license-texts.json"))) {
			const told = systemLicenseInfos(systemInventoryDir), ids = new Set(told.map((x) => x.licenseId));
			for (const x of told) if (JSON.stringify(infos.get(x.licenseId)) !== JSON.stringify(x)) sbomErrors.push(`SPDX ${x.licenseId} does not have the text of the inventory's license-texts.json`);
			for (const id of infos.keys()) if (!ids.has(id)) sbomErrors.push(`SPDX defines ${id}, which license-texts.json does not have`);
			for (const id of new Set(derivedRootSpdx?.spdx_expression.match(/LicenseRef-[A-Za-z0-9.-]+/g) ?? [])) if (!ids.has(id)) sbomErrors.push(`license-texts.json has no text of ${id}`);
		}
		const pkgByName = byKey(spdx.packages, (p) => p.name, "SPDX package", sbomErrors);
		for (const pkg of spdx.packages ?? []) {
			for (const fld of [pkg.licenseConcluded, pkg.licenseDeclared]) {
				if (typeof fld === "string" && copyleftIn(fld, sbomCopyleft(fld, `package:${pkg.name}`))) {
					sbomErrors.push(`SPDX package ${pkg.name} declares forbidden GPL/copyleft license: ${fld}`);
				}
			}
		}
		for (const [compName, wantExpr] of expectedComponentSpdx) {
			const pkg = pkgByName.get(compName);
			if (!pkg) {
				sbomErrors.push(`SPDX missing required package: ${compName}`);
			} else {
				if (pkg.licenseConcluded === "NOASSERTION" || pkg.licenseDeclared === "NOASSERTION") {
					sbomErrors.push(`SPDX passed component ${compName} must not use NOASSERTION`);
				}
				if (pkg.licenseConcluded !== wantExpr || pkg.licenseDeclared !== wantExpr) {
					sbomErrors.push(`SPDX package ${compName} license mismatch (got concluded='${pkg.licenseConcluded}', expected exact derived '${wantExpr}')`);
				}
			}
		}
		if (nshGate.status === "pass") {
			const nshPkg = pkgByName.get("nsh-web-minimal");
			if (!nshPkg || nshPkg.licenseConcluded === "NOASSERTION" || nshPkg.licenseDeclared === "NOASSERTION") {
				sbomErrors.push("SPDX nsh-web-minimal must not use NOASSERTION when NSH gate passes");
			}
		}
		const byName = byKey(spdx.files, (f) => sbomName(f.fileName), "SPDX file", sbomErrors);
		spdxFileCount = byName.size;
		for (const rel of expectedSbomFiles) {
			const entry = byName.get(rel);
			if (!entry) {
				sbomErrors.push(`SPDX missing file: ${rel}`);
				continue;
			}
			const shaObj = (entry.checksums ?? []).find((c) => c.algorithm === "SHA256");
			if (!shaObj || shaObj.checksumValue !== fileHashes[rel]?.sha256) {
				sbomErrors.push(`SPDX SHA256 mismatch for ${rel}`);
			}
			const sha1Obj = (entry.checksums ?? []).find((c) => c.algorithm === "SHA1");
			if (sha1Obj && sha1Obj.checksumValue !== fileHashes[rel]?.sha1) {
				sbomErrors.push(`SPDX SHA1 mismatch for ${rel}`);
			}
			for (const lic of [entry.licenseConcluded, ...(entry.licenseInfoInFiles ?? [])]) {
				if (typeof lic === "string" && copyleftIn(lic, sbomCopyleft(lic, `file:${rel}`))) {
					sbomErrors.push(`SPDX file ${rel} declares forbidden GPL/copyleft license: ${lic}`);
				}
			}
			// The host closure is exact MIT (host_allowlist.mjs): so must its SBOM rows be.
			if (rel.startsWith("js/") && (entry.licenseConcluded !== "MIT" || (entry.licenseInfoInFiles ?? []).some((l) => l !== "MIT"))) {
				sbomErrors.push(`SPDX host file ${rel} must be exactly MIT (got '${entry.licenseConcluded}')`);
			}
			if (derivedBundleSpdx && (entry.licenseConcluded === "NOASSERTION" || (entry.licenseInfoInFiles ?? []).includes("NOASSERTION"))) {
				sbomErrors.push(`SPDX file ${rel} must not use NOASSERTION when all component gates pass`);
			}
		}
		if (derivedKernelSpdx && byName.get("kernel32.wasm")?.licenseConcluded !== derivedKernelSpdx.spdx_expression) {
			sbomErrors.push("SPDX file kernel32.wasm licenseConcluded does not match exact derived kernel SPDX expression");
		}
		if (derivedRootSpdx && byName.get(rootFile)?.licenseConcluded !== derivedRootSpdx.spdx_expression) {
			sbomErrors.push(`SPDX file ${rootFile} licenseConcluded does not match exact derived root SPDX expression`);
		}
		if (derivedNshSpdx && nshGate.status === "pass") {
			const nshWasmEntry = [...byName.entries()].find(([k]) => /^nsh\/nsh\.[0-9a-f]+\.wasm$/.test(k));
			if (!nshWasmEntry || nshWasmEntry[1].licenseConcluded !== derivedNshSpdx.spdx_expression) {
				sbomErrors.push("SPDX shipped nsh/*.wasm licenseConcluded does not match exact derived NSH SPDX expression");
			}
		}
	}

	if (!existsSync(cdxPath)) {
		sbomErrors.push("missing sbom/cyclonedx-1.5.json");
	} else {
		const cdx = JSON.parse(readFileSync(cdxPath, "utf8"));
		cdxObj = cdx;
		if (cdx.bomFormat !== "CycloneDX" || cdx.specVersion !== "1.5") {
			sbomErrors.push(`unexpected CycloneDX format/version: ${cdx.bomFormat} ${cdx.specVersion}`);
		}
		const comps = cdx.components ?? [];
		cdxComponentCount = comps.length;
		const compByName = byKey(comps.filter((c) => c.type !== "file"), (c) => c.name, "CycloneDX component", sbomErrors);
		for (const c of comps) {
			const owner = c.type === "file" ? `file:${sbomName(c.name)}` : `package:${c.name}`;
			for (const l of c.licenses ?? []) {
				const s = l.expression ?? l.license?.id ?? l.license?.name ?? "";
				if (copyleftIn(s, sbomCopyleft(s, owner))) {
					sbomErrors.push(`CycloneDX component ${c.name} declares forbidden GPL/copyleft license: ${s}`);
				}
			}
			for (const p of c.properties ?? []) {
				if (p.name === "license_declared" && copyleftIn(String(p.value), sbomCopyleft(p.value, owner))) {
					sbomErrors.push(`CycloneDX file ${c.name} property declares forbidden GPL/copyleft license: ${p.value}`);
				}
			}
			if (c.type === "file" && sbomName(c.name).startsWith("js/")) {
				const declared = (c.properties ?? []).filter((p) => p.name === "license_declared").map((p) => String(p.value));
				const listed = (c.licenses ?? []).map((l) => l.expression ?? l.license?.id ?? l.license?.name ?? "");
				if (declared.length !== 1 || declared[0] !== "MIT" || listed.some((l) => l !== "MIT")) {
					sbomErrors.push(`CycloneDX host file ${c.name} must be exactly MIT (got ${JSON.stringify([...declared, ...listed])})`);
				}
			}
		}
		for (const [compName, wantExpr] of expectedComponentSpdx) {
			if (compName === "freebsd-wasm-release-candidate") {
				const rootLic = cdx.metadata?.component?.licenses?.[0]?.expression ?? null;
				if (!rootLic || rootLic === "NOASSERTION" || rootLic !== wantExpr) {
					sbomErrors.push(`CycloneDX metadata.component license mismatch (got '${rootLic}', expected exact derived '${wantExpr}')`);
				}
				continue;
			}
			const c = compByName.get(compName);
			if (!c) {
				sbomErrors.push(`CycloneDX missing required component: ${compName}`);
			} else {
				const licStr = c.licenses?.[0]?.expression ?? c.licenses?.[0]?.license?.id ?? null;
				if (!licStr || licStr === "NOASSERTION" || licStr !== wantExpr) {
					sbomErrors.push(`CycloneDX component ${compName} license mismatch (got '${licStr}', expected exact derived '${wantExpr}')`);
				}
			}
		}
		const fileComps = byKey(comps.filter((c) => c.type === "file"), (c) => c.name, "CycloneDX file", sbomErrors);
		for (const rel of expectedSbomFiles) {
			const entry = fileComps.get(rel);
			if (!entry) {
				sbomErrors.push(`CycloneDX missing file component: ${rel}`);
				continue;
			}
			const shaObj = (entry.hashes ?? []).find((h) => h.alg === "SHA-256");
			if (!shaObj || shaObj.content !== fileHashes[rel]?.sha256) {
				sbomErrors.push(`CycloneDX SHA-256 mismatch for ${rel}`);
			}
		}
	}

	// Validate both SBOM documents against official pinned SPDX 2.3.1 & CycloneDX 1.5 JSON Schemas.
	if (spdxObj || cdxObj) {
		try {
			schemaValidation = validateSbomDocuments({
				spdxDoc: spdxObj,
				cdxDoc: cdxObj,
				pinPath: existsSync(pinPath) ? pinPath : undefined,
			});
			for (const e of schemaValidation.spdx_errors ?? []) {
				sbomErrors.push(`SPDX 2.3.1 official schema error: ${e}`);
			}
			for (const e of schemaValidation.cyclonedx_errors ?? []) {
				sbomErrors.push(`CycloneDX 1.5 official schema error: ${e}`);
			}
		} catch (e) {
			sbomErrors.push(`Official SBOM schema validation failed: ${e.message}`);
		}
	}

	// Verify every distributed compressed asset (.gz/.br) is accounted for in both SBOMs.
	const compressedBundleFiles = walk.files.filter((f) => f.endsWith(".gz") || f.endsWith(".br"));
	const expectedSet = new Set(expectedSbomFiles);
	for (const cf of compressedBundleFiles) {
		if (!expectedSet.has(cf)) {
			sbomErrors.push(`distributed compressed asset missing from SBOM allowlist: ${cf}`);
		}
	}

	const gates = {
		bundle_allowlist_and_hygiene: { status: hygieneErrors.length === 0 ? "pass" : "rejected", errors: hygieneErrors },
		host_closure_and_wasm_policy: {
			status: artifactErrors.length === 0 ? "pass" : "rejected",
			host_file_count: hostClosure?.file_count ?? 0,
			exact_mit_spdx_only: hostClosure?.exact_mit_spdx_only ?? false,
			trusted_pin_sha256: trustedPinSha,
			bundle_pin_matches_trusted_source: bundlePinMatchesTrusted,
			host_contract_valid: hostContractValid,
			host_contract_sha256: hostContractSha,
			errors: artifactErrors,
		},
		bundled_licenses_and_notices: {
			status: licenseErrors.length === 0 ? "pass" : "rejected",
			required_license_count: REQUIRED_BUNDLE_LICENSES.length,
			errors: licenseErrors,
		},
		sbom_spdx_and_cyclonedx: {
			status: sbomErrors.length === 0 ? "pass" : "rejected",
			spdx_file_count: spdxFileCount,
			cyclonedx_component_count: cdxComponentCount,
			compressed_assets_covered: compressedBundleFiles.length,
			official_schema_valid: Boolean(schemaValidation?.valid),
			official_schema_digests: schemaValidation?.schema_digests ?? null,
			derived_kernel_spdx: derivedKernelSpdx?.spdx_expression ?? null,
			derived_root_spdx: derivedRootSpdx?.spdx_expression ?? null,
			derived_pkgset_spdx: derivedPkgSpdx?.spdx_expression ?? null,
			derived_nsh_spdx: derivedNshSpdx?.spdx_expression ?? null,
			derived_bundle_spdx: derivedBundleSpdx?.spdx_expression ?? null,
			errors: sbomErrors,
		},
		independent_kernel_gate: kernelGate,
		independent_root_gate: rootGate,
		independent_nsh_gate: nshGate,
		independent_pkgset_gate: pkgGate,
	};

	const failedGates = Object.entries(gates)
		.filter(([, g]) => g.status !== "pass")
		.map(([k]) => k);
	const releaseApproved = failedGates.length === 0;

	return {
		schema: "al-kernel.freebsd-wasm.aggregate-release-gate.v1",
		bundle_dir: resolvedBundle,
		kernel32_sha256: kernel32Sha,
		...(isSystem ? { system_disk_sha256: fileHashes[systemFiles[0]].sha256 } : { initrd_sha256: initrdSha }),
		nsh_tree_sha256: nshSubtree.tree_sha256,
		release_approved: releaseApproved,
		release_compliance_gate: releaseApproved ? "approved" : "fail_closed_rejected",
		failed_gates: failedGates,
		gates,
	};
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
	if (process.argv.slice(2).some((a) => a === "--trusted-pin" || a.startsWith("--trusted-pin="))) {
		console.error("release_gate.mjs: --trusted-pin override is forbidden; expected pins are anchored solely to checked-in freebsd/kernel/PIN.json");
		process.exit(1);
	}
	function getArg(flag) {
		const idx = process.argv.indexOf(flag);
		return idx > 0 && idx + 1 < process.argv.length ? process.argv[idx + 1] : undefined;
	}
	const HERE = path.dirname(fileURLToPath(import.meta.url));
	const bundleDir = path.resolve(getArg("--bundle") ?? path.join(HERE, "out", "release-candidate"));
	const kernelGateDir = getArg("--kernel-gate-dir") ?? null;
	const kernelDerivationDir = getArg("--kernel-derivation-dir") ?? null;
	const rootClosureDir = getArg("--root-closure-dir") ?? null;
	const systemInventoryDir = getArg("--system-inventory-dir") ?? null;
	const nshGateDir = getArg("--nsh-gate-dir") ?? null;
	const pkgsetClosureDir = getArg("--pkgset-closure-dir") ?? null;
	const outPath = getArg("--out") ?? null;
	const emitReportOnly = process.argv.includes("--emit-report-only");

	const report = evaluateReleaseGate({
		bundleDir,
		kernelGateDir,
		kernelDerivationDir,
		rootClosureDir,
		systemInventoryDir,
		nshGateDir,
		pkgsetClosureDir,
	});
	if (outPath) {
		writeFileSync(path.resolve(outPath), JSON.stringify(report, null, 2) + "\n");
	}
	console.log(JSON.stringify(report, null, 2));
	if (!report.release_approved && !emitReportOnly) {
		process.exit(1);
	}
}
