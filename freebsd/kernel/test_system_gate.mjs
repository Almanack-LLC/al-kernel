#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// What the release gate must refuse in the bundle of the complete system: each
// case changes one thing in a copy of the bundle or of the inventory, and passes
// only if the gate refuses it for that reason. PIN.json must name the system.
//
//   test_system_gate.mjs --bundle DIR --inventory DIR --kernel-gate-dir DIR
//                        --kernel-derivation-dir DIR --nsh-gate-dir DIR [--out FILE]

import { createHash } from "node:crypto";
import { constants, cpSync, mkdirSync, mkdtempSync, openSync, closeSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync, writeSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseArgs } from "node:util";

import { evaluateReleaseGate } from "./release_gate.mjs";

const dir = { type: "string" };
const { values: o } = parseArgs({ options: { bundle: dir, inventory: dir, "kernel-gate-dir": dir, "kernel-derivation-dir": dir, "nsh-gate-dir": dir, out: dir } });
const sha = (f) => createHash("sha256").update(readFileSync(f)).digest("hex");
const T = mkdtempSync(path.join(os.tmpdir(), "fbsd-system-gate-"));

/** Change a text file; a change that changes nothing is a mistake of the case. */
function edit(file, fn) {
	const old = readFileSync(file, "utf8"), text = fn(old);
	if (text === old) throw new Error(`${file}: nothing changed`);
	writeFileSync(file, text);
}
const json = (file, fn) => edit(file, (t) => { const d = JSON.parse(t); fn(d); return JSON.stringify(d, null, 2) + "\n"; });
const summary = (fn) => ({ inv }) => json(path.join(inv, "summary.json"), fn);
/** Another license on the row of files.tsv that starts with `file`; summary.json agrees with the new table. */
const license = (file, lic) => ({ inv }) => {
	const t = path.join(inv, "files.tsv");
	edit(t, (s) => s.split("\n").map((l) => { const c = l.split("\t"); if (c[0] === file) c[2] = lic; return c.join("\t"); }).join("\n"));
	json(path.join(inv, "summary.json"), (d) => { d.reports["files.tsv"] = sha(t); });
};
const at = (...p) => ({ b }) => path.join(b, ...p);
const SPDX = at("sbom/spdx-2.3.json"), CDX = at("sbom/cyclonedx-1.5.json");
/** An entry of a list in a JSON file a second time, before or after the right one, with `change` made to it. */
const twice = (file, list, is, change, before) => (c) => json(file(c), (d) => {
	const x = structuredClone(d[list].find(is));
	change(x);
	d[list][before ? "unshift" : "push"](x);
});
const disk = (b) => path.join(b, "system", readdirSync(path.join(b, "system"))[0]);

const CASES = [
	["as it is", () => {}, null],
	["two roots", ({ b }) => writeFileSync(path.join(b, "initrd.tar"), "x"), /two roots/],
	["no root", ({ b }) => rmSync(path.join(b, "system"), { recursive: true }), /missing initrd\.tar/],
	["a changed disk", ({ b }) => { const fd = openSync(disk(b), "r+"); writeSync(fd, "x", 100 << 20); closeSync(fd); }, /system_disk_not_pinned/],
	["a renamed disk", ({ b }) => renameSync(disk(b), path.join(b, "system/fbsd-0123456789abcdef.kwsparse")), /system_disk_name/],
	["a second file beside it", ({ b }) => writeFileSync(path.join(b, "system/other"), "x"), /the disk and nothing else/],
	["no report", (c) => { c.inv = null; }, /missing_system_gate/],
	["another report than the pinned", summary((d) => { d.archives++; }), /system_summary_pin_mismatch/],
	["a report on another disk", summary((d) => { d.sparse_sha256 = "0".repeat(64); }), /system_report_of_another_disk/],
	["a report on another image", summary((d) => { d.image_sha256 = "0".repeat(64); }), /system_report_of_another_image/],
	["a report with a problem", summary((d) => { d.problems = { license: 1 }; }), /system_problems/],
	["a report that does not tell", summary((d) => { delete d.problems; }), /system_problems/],
	["a table that summary.json does not name", ({ inv }) => edit(path.join(inv, "sources.tsv"), (t) => t.replace("BSD-2-Clause", "MIT")), /system_reports: sources\.tsv/],
	["a table left out", summary((d) => { delete d.reports["files.tsv"]; }), /does not name the inventory's reports/],
	["the GPL", license("COPYRIGHT", "GPL-2.0-only"), /files\.tsv: COPYRIGHT: forbidden GPL\/copyleft/],
	["a choice with the GPL", license("COPYRIGHT", "BSD-2-Clause OR GPL-2.0-only"), /files\.tsv: COPYRIGHT: forbidden GPL\/copyleft/],
	["the MPL elsewhere", license("COPYRIGHT", "MPL-2.0"), /files\.tsv: COPYRIGHT: forbidden GPL\/copyleft/],
	["the MPL on a certificate that scoped-allow.tsv does not name", ({ inv }) => {
		const t = path.join(inv, "files.tsv");
		edit(t, (s) => s.replace("\tsecure/caroot/trusted/GlobalSign_Root_R46.pem\n", "\tsecure/caroot/trusted/Nobody.pem\n"));
		json(path.join(inv, "summary.json"), (d) => { d.reports["files.tsv"] = sha(t); });
	}, /files\.tsv: etc\/ssl\/certs\/002c0b4f\.0: forbidden GPL\/copyleft/],
	["a license nobody allowed", license("COPYRIGHT", "LicenseRef-Nobody"), /files\.tsv: COPYRIGHT: unallowlisted/],
	["a file without a license", license("COPYRIGHT", "-"), /files\.tsv: COPYRIGHT: /],
	["no notices", ({ b }) => rmSync(path.join(b, "LICENSES/system-notices.txt")), /missing LICENSES\/system-notices\.txt/],
	["notices cut short", ({ b }) => edit(path.join(b, "LICENSES/system-notices.txt"), (t) => t.slice(0, -100)), /system-notices\.txt is not the inventory's/],
	["another COPYRIGHT", (c) => edit(at("LICENSES/FREEBSD-15.2-COPYRIGHT.txt")(c), (t) => t + "\n"), /is not the system's COPYRIGHT/],
	["a manifest of another disk", (c) => json(at("manifest.json")(c), (d) => { d.system.logical_bytes *= 2; }), /manifest system disk mismatch/],
	["a contract of another disk", (c) => json(at("host_contract.json")(c), (d) => { d.artifacts.root_disk.sha256 = "0".repeat(64); }), /host contract root_disk mismatch/],
	["a contract with an initrd", (c) => json(at("host_contract.json")(c), (d) => { d.artifacts.initrd = {}; }), /must not name an initrd/],
	["the small bundles' contract version", (c) => json(at("host_contract.json")(c), (d) => { d.contract_version = "4.0.0"; }), /unsupported host contract_version/],
	["a host file under the GPL", (c) => edit(at("js/fbsd/root-disk.mjs")(c), (t) => t.replace("Identifier: MIT", "Identifier: GPL-2.0-only")), /host closure audit failed/],
	["a data disk", ({ b }) => { mkdirSync(path.join(b, "disk")); writeFileSync(path.join(b, "disk/kwdata-ufs.img.gz"), "x"); }, /ships only with the pinned interactive root/],
	["a license's text in the SBOM that is a pointer", (c) => json(at("sbom/spdx-2.3.json")(c), (d) => { d.hasExtractedLicensingInfos.find((x) => x.licenseId === "LicenseRef-LeFebvre").extractedText = "See LICENSES/system-notices.txt."; }), /SPDX LicenseRef-LeFebvre does not have the text/],
	["a license without its text in the SBOM", (c) => json(at("sbom/spdx-2.3.json")(c), (d) => { d.hasExtractedLicensingInfos = d.hasExtractedLicensingInfos.filter((x) => x.licenseId !== "LicenseRef-Rizzo"); }), /SPDX LicenseRef-Rizzo does not have the text/],
	["a license without its text in the inventory", (c) => {
		const t = path.join(c.inv, "license-texts.json");
		json(t, (d) => { delete d["LicenseRef-Rizzo"]; });
		json(path.join(c.inv, "summary.json"), (d) => { d.reports["license-texts.json"] = sha(t); });
	}, /license-texts\.json has no text of LicenseRef-Rizzo/],
	...[true, false].flatMap((first) => [
		["a license's text and a pointer", SPDX, "hasExtractedLicensingInfos", (x) => x.licenseId === "LicenseRef-LeFebvre", (x) => { x.extractedText = "See LICENSES/system-notices.txt."; }, /SPDX license definition is there twice: LicenseRef-LeFebvre/],
		["a license's text", SPDX, "hasExtractedLicensingInfos", (x) => x.licenseId === "LicenseRef-LeFebvre", () => {}, /SPDX license definition is there twice: LicenseRef-LeFebvre/],
		["a package under two licenses", SPDX, "packages", (x) => x.name === "freebsd-15.2-system", (x) => { x.licenseConcluded = x.licenseDeclared = "MIT"; }, /SPDX package is there twice: freebsd-15\.2-system/],
		["a file under two licenses", SPDX, "files", (x) => x.fileName === "./kernel32.wasm", (x) => { x.licenseConcluded = "MIT"; }, /SPDX file is there twice: kernel32\.wasm/],
		["a component under two licenses", CDX, "components", (x) => x.name === "freebsd-15.2-system", (x) => { x.licenses = [{ expression: "MIT" }]; }, /CycloneDX component is there twice: freebsd-15\.2-system/],
		["a file component", CDX, "components", (x) => x.type === "file" && x.name === "kernel32.wasm", () => {}, /CycloneDX file is there twice: kernel32\.wasm/],
		["a file in the allowlist", at("distribution_allowlist.json"), "files", (x) => x.path === "kernel32.wasm", (x) => { x.license = "MIT"; }, /distribution_allowlist\.json file is there twice: kernel32\.wasm/],
	].map(([name, file, list, is, change, want]) => [`${name}, twice, the ${first ? "first" : "last"} one added`, twice(file, list, is, change, first), want])),
	["a license definition that nothing asks for", twice(SPDX, "hasExtractedLicensingInfos", (x) => x.licenseId === "LicenseRef-LeFebvre", (x) => { x.licenseId = "LicenseRef-Nobody"; }), /SPDX defines LicenseRef-Nobody/],
	["the MPL on the kernel, in the SBOM", (c) => json(at("sbom/spdx-2.3.json")(c), (d) => { d.files.find((f) => f.fileName === "./kernel32.wasm").licenseConcluded += " AND MPL-2.0"; }), /kernel32\.wasm declares forbidden GPL\/copyleft/],
];

const results = [];
for (const [name, change, want] of CASES) {
	const c = { b: path.join(T, "bundle"), inv: path.join(T, "inventory") };
	cpSync(o.bundle, c.b, { recursive: true, mode: constants.COPYFILE_FICLONE });
	cpSync(o.inventory, c.inv, { recursive: true, mode: constants.COPYFILE_FICLONE });
	change(c);
	const r = evaluateReleaseGate({ bundleDir: c.b, systemInventoryDir: c.inv, kernelGateDir: o["kernel-gate-dir"], kernelDerivationDir: o["kernel-derivation-dir"], nshGateDir: o["nsh-gate-dir"] });
	const errors = Object.values(r.gates).flatMap((g) => g.errors ?? []);
	const ok = want ? !r.release_approved && errors.some((e) => want.test(e)) : r.release_approved;
	results.push({ name, ok, errors: errors.slice(0, 6) });
	console.log(`${ok ? "ok  " : "FAIL"} ${name}${ok ? "" : ` ${JSON.stringify(errors.slice(0, 6))}`}`);
	rmSync(T, { recursive: true, force: true });
	mkdirSync(T);
}
rmSync(T, { recursive: true, force: true });
const passed = results.every((r) => r.ok);
if (o.out) writeFileSync(o.out, JSON.stringify({ passed, results }, null, 2) + "\n");
console.log(passed ? "PASS" : "FAILED");
process.exit(passed ? 0 : 1);
