#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Thin build-time wrapper around established, version-pinned Ajv 8.17.1
// (Ajv Draft-07 + Ajv2019 Draft 2019-09) and ajv-formats 3.0.1 executing the
// official version-pinned SPDX 2.3.1 (`spdx-2.3.schema.json`) and CycloneDX 1.5
// (`bom-1.5.schema.json` + `spdx.schema.json` + `jsf-0.82.schema.json`) schemas.
//
// Zero custom JSON Schema engine; zero runtime dependency shipped in bundles.
// Verifies all pinned official schema files and the build-time validator
// package-lock.json against freebsd/kernel/PIN.json before validating.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { EVIDENCE } from "./evidence.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_SCHEMA_DIR = process.env.FBSD_SBOM_SCHEMA_DIR || path.join(EVIDENCE, "sbom-schemas");
const DEFAULT_VALIDATOR_DIR = process.env.FBSD_SBOM_VALIDATOR_DIR || path.join(EVIDENCE, "sbom-validator");

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

let cachedContext = null;

function getValidatorContext(pinPath, schemaDir, validatorDir) {
	const cacheKey = `${pinPath}|${schemaDir}|${validatorDir}`;
	if (cachedContext && cachedContext.key === cacheKey) return cachedContext;

	const pin = JSON.parse(readFileSync(pinPath, "utf8"));
	const specs = pin.sbom_schemas;
	if (!specs?.validator) throw new Error(`PIN.json missing sbom_schemas.validator: ${pinPath}`);

	const lockPath = path.join(validatorDir, "package-lock.json");
	if (!existsSync(lockPath)) {
		throw new Error(`Missing build-time Ajv validator at ${validatorDir}; install pinned ajv@${specs.validator.ajv_version} + ajv-formats@${specs.validator.ajv_formats_version}`);
	}
	const lockSha = sha256Hex(readFileSync(lockPath));
	if (lockSha !== specs.validator.package_lock_sha256) {
		throw new Error(`Build-time validator package-lock.json sha256=${lockSha}, expected ${specs.validator.package_lock_sha256}`);
	}

	const schemaFiles = ["spdx_2_3", "cyclonedx_1_5", "cyclonedx_spdx", "cyclonedx_jsf"];
	const byKey = {};
	const digests = { validator_package_lock_sha256: lockSha };
	for (const k of schemaFiles) {
		const spec = specs[k];
		if (!spec) throw new Error(`PIN.json missing sbom_schemas.${k}`);
		const full = path.join(schemaDir, spec.file);
		if (!existsSync(full)) {
			throw new Error(`Missing pinned official SBOM schema '${spec.file}' at ${full} (expected sha256=${spec.sha256})`);
		}
		const buf = readFileSync(full);
		const got = sha256Hex(buf);
		if (got !== spec.sha256) {
			throw new Error(`Pinned SBOM schema '${spec.file}' sha256=${got}, expected ${spec.sha256}`);
		}
		byKey[k] = JSON.parse(buf.toString("utf8"));
		digests[k] = got;
	}

	const req = createRequire(path.join(validatorDir, "package.json"));
	const Ajv = req("ajv");
	const Ajv2019 = req("ajv/dist/2019");
	const addFormats = req("ajv-formats");
	const addFormats2019 = req("ajv-formats-draft2019");
	const spdxParse = req("spdx-expression-parse");

	// SPDX 2.3.1 uses JSON Schema Draft 2019-09.
	const ajvSpdx = new Ajv2019({ allErrors: true, strict: false });
	addFormats(ajvSpdx);
	addFormats2019(ajvSpdx);
	const validateSpdx = ajvSpdx.compile(byKey.spdx_2_3);

	// CycloneDX 1.5 uses JSON Schema Draft-07 with external refs spdx.schema.json & jsf-0.82.schema.json
	// plus Draft-07 iri-reference & idn-email formats.
	const ajvCdx = new Ajv({ allErrors: true, strict: false });
	addFormats(ajvCdx);
	addFormats2019(ajvCdx, ["idn-email", "iri-reference"]);
	ajvCdx.addSchema(byKey.cyclonedx_spdx, "spdx.schema.json");
	ajvCdx.addSchema(byKey.cyclonedx_jsf, "jsf-0.82.schema.json");
	const validateCdx = ajvCdx.compile(byKey.cyclonedx_1_5);

	cachedContext = { key: cacheKey, digests, validateSpdx, validateCdx, spdxParse };
	return cachedContext;
}

export function parseSpdxExpression(expr, {
	pinPath = path.join(HERE, "PIN.json"),
	schemaDir = DEFAULT_SCHEMA_DIR,
	validatorDir = DEFAULT_VALIDATOR_DIR,
} = {}) {
	const ctx = getValidatorContext(pinPath, schemaDir, validatorDir);
	return ctx.spdxParse(expr);
}

function formatAjvErrors(errors) {
	return (errors ?? []).slice(0, 30).map((e) => {
		const p = e.instancePath || "$";
		const extra = e.params ? ` ${JSON.stringify(e.params)}` : "";
		return `${p}: ${e.message}${extra}`;
	});
}

export function validateSbomDocuments({
	spdxDoc = null,
	cdxDoc = null,
	pinPath = path.join(HERE, "PIN.json"),
	schemaDir = DEFAULT_SCHEMA_DIR,
	validatorDir = DEFAULT_VALIDATOR_DIR,
}) {
	const ctx = getValidatorContext(pinPath, schemaDir, validatorDir);
	let spdxErrors = [];
	let cdxErrors = [];

	if (spdxDoc !== null) {
		const ok = ctx.validateSpdx(spdxDoc);
		if (!ok) spdxErrors = formatAjvErrors(ctx.validateSpdx.errors);
	}
	if (cdxDoc !== null) {
		const ok = ctx.validateCdx(cdxDoc);
		if (!ok) cdxErrors = formatAjvErrors(ctx.validateCdx.errors);
	}

	return {
		validator: "ajv@8.17.1 + ajv-formats@3.0.1 + ajv-formats-draft2019@1.6.1 + spdx-expression-parse@4.0.0",
		schema_digests: ctx.digests,
		spdx_valid: spdxDoc === null ? null : spdxErrors.length === 0,
		spdx_errors: spdxErrors,
		cyclonedx_valid: cdxDoc === null ? null : cdxErrors.length === 0,
		cyclonedx_errors: cdxErrors,
		valid: (spdxDoc === null || spdxErrors.length === 0) && (cdxDoc === null || cdxErrors.length === 0),
	};
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
	const getArg = (flag) => {
		const i = process.argv.indexOf(flag);
		return i > 0 && i + 1 < process.argv.length ? process.argv[i + 1] : undefined;
	};
	const spdxPath = getArg("--spdx");
	const cdxPath = getArg("--cyclonedx");
	const res = validateSbomDocuments({
		spdxDoc: spdxPath ? JSON.parse(readFileSync(spdxPath, "utf8")) : null,
		cdxDoc: cdxPath ? JSON.parse(readFileSync(cdxPath, "utf8")) : null,
	});
	console.log(JSON.stringify(res, null, 2));
	if (!res.valid) process.exit(1);
}
