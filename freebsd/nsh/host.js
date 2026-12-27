// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Steven Ng
// The page's host of the FreeBSD NSH app (nsh.json web.host): boots
// kernel.wasm and root.uzip, as freebsd/boot.json names them, from
// /freebsd/assets/ with the unkernel SDK (js/web.ts, served by
// freebsd/serve.ts), and carries the console between the kernel and the app's
// Terminal:
//   app -> host: call freebsd.boot {cols, rows}; post freebsd.input {data},
//                freebsd.resize {cols, rows}
//   host -> app: events freebsd.output {data}, freebsd.status {text},
//                freebsd.exit {code, reason}
// Copied into the site as it is, so it imports by absolute URL.

const OUTPUT_BATCH_MS = 4;

async function sha256(bytes) {
	const d = await crypto.subtle.digest("SHA-256", bytes);
	return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function fetchChecked(file, want) {
	const res = await fetch(new URL(`/freebsd/assets/${file}`, location.href));
	if (!res.ok) throw new Error(`${file}: HTTP ${res.status} (start freebsd/serve.ts with --assets DIR)`);
	const bytes = await res.arrayBuffer();
	const got = await sha256(bytes);
	if (got !== want) throw new Error(`${file}: sha256 ${got}, expected ${want}`);
	return bytes;
}

/** The root image as a read-only kwblk disk over a Blob. */
function blobDisk(blob, F_RO) {
	return {
		size: blob.size,
		flags: F_RO,
		readOnly: true,
		async read(off, views) {
			const len = views.reduce((n, v) => n + v.length, 0);
			const src = new Uint8Array(await blob.slice(off, off + len).arrayBuffer());
			let at = 0;
			for (const v of views) {
				v.set(src.subarray(at, at + v.length));
				at += v.length;
			}
		},
		write() {
			throw new Error("read-only disk");
		},
	};
}

export async function createHost(player) {
	const sdk = await import(new URL("/js/web.ts", location.href).href);
	let vm, booting;
	// The latest size the Terminal reported: a resize while the images load or
	// createKernel() runs is applied once the kernel is there.
	let size;
	const status = (text) => player.hostEvent("freebsd.status", { text });

	// Console output: bytes decoded as one UTF-8 stream (a character split
	// between chunks stays whole), sent in batches.
	const decoder = new TextDecoder();
	let pending = "", timer = 0;
	const flush = () => {
		timer = 0;
		if (pending) player.hostEvent("freebsd.output", { data: pending });
		pending = "";
	};
	const output = (bytes) => {
		pending += decoder.decode(bytes, { stream: true });
		timer ||= setTimeout(flush, OUTPUT_BATCH_MS);
	};

	async function boot({ cols, rows }) {
		size = { cols, rows };
		const support = await sdk.checkSupport();
		if (!support.ok) throw new Error(support.problems.join("; "));
		const conf = await (await fetch(new URL("/freebsd/boot.json", location.href))).json();
		status("loading kernel.wasm and root.uzip");
		const [kernel, root] = await Promise.all([fetchChecked(conf.kernel.file, conf.kernel.sha256), fetchChecked(conf.root.file, conf.root.sha256)]);
		status("booting");
		const initial = size;
		vm = await sdk.createKernel({
			kernel: new Uint8Array(kernel),
			initrd: null,
			cmdline: conf.cmdline,
			disks: [blobDisk(new Blob([root]), sdk.F_RO)],
			memoryMiB: conf.memoryMiB,
			memoryFallbackMiB: [],
			cpus: conf.cpus,
			vsock: conf.vsock, // no `net`: the guest has no network (boot.json "net": false)
			consoleSize: initial,
			onOutput: output,
			log: (m) => console.log(m),
		});
		if (size !== initial) vm.resize(size.cols, size.rows);
		status(`running: ${vm.memoryMiB} MiB, ${vm.memory64 ? "wasm64" : "wasm32"}`);
		vm.exited.then((r) => {
			clearTimeout(timer);
			pending += decoder.decode();
			flush();
			player.hostEvent("freebsd.exit", { code: r.code, reason: r.reason });
			vm = undefined;
		});
	}

	// Nothing here outlives the page (read-only root, no data disk).
	addEventListener("pagehide", () => void vm?.stop({ reason: "page closed" }));

	return {
		call(name, args) {
			if (name === "freebsd.boot") return (booting ??= boot(args));
			throw new Error(`no host function ${name}`);
		},
		post(name, args) {
			if (name === "freebsd.input") vm?.write(args.data);
			else if (name === "freebsd.resize") {
				size = { cols: args.cols, rows: args.rows };
				vm?.resize(size.cols, size.rows);
			}
		},
	};
}
