// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Runs panicProbe on one module in a worker (Node worker_threads or a
// browser module Worker) and posts the result back.
import { panicProbe } from "./poc_checks.mjs";

const probe = async ({ bytes, file }) => {
	try { return await panicProbe(bytes, file); } catch (e) { return { file, error: String(e?.stack ?? e) }; }
};
if (typeof process !== "undefined" && process.versions?.node) {
	const { parentPort, workerData } = await import("node:worker_threads");
	parentPort.postMessage(await probe(workerData));
} else {
	self.onmessage = async (e) => self.postMessage(await probe(e.data));
}
