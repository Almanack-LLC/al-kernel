// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Almanack LLC
//
// Candidate web.host for the FreeBSD/Wasm NSH Terminal app (freebsd/nsh/App.tsx).
// Boots the candidate FreeBSD/Wasm kernel + tarfs initrd using ONLY the
// allowlisted 44-file MIT host runtime (/js/core/kernel.ts, /js/core/net.ts,
// /js/core/net-fetch.ts, /js/core/net-wisp.ts, /js/fbsd/tty-host.mjs,
// /js/fbsd/idb-disk.mjs) and /candidate-boot.json served by
// freebsd/kernel/serve_candidate.mjs (no legacy dev-control assets).
//
// The guest's network, as unkernel's page has it: a NetStack whose backend
// serves fbsd-ttyd's two ports (FbsdTtyHost), sends HTTP to the gateway's
// port 80 to this page's /pkg/ (fbsd-pkg's default repository,
// http://10.0.2.2/pkg) and the uploads below, refuses the gateway's other ports, and sends every
// other TCP connection through Wisp to this page's own /wisp/ (the bundle's
// wisp_relay.mjs: public addresses only). Names get wispBackend's fake
// addresses, which the relay resolves. ?net=0 refuses everything but the
// ttyd ports and /pkg/, so the guest reaches nothing beyond the page. The
// interactive root's /.profile starts fbsd-ttyd when it has a network; the
// minimal root never does, and has only the console.
//
// The guest also gets this browser's FreeBSD data disk (the IndexedDB store
// fbsd-disk:data-v1, held by an exclusive Web Lock), which the interactive
// root's /.profile mounts on /data; ?disk=0 boots without it, as unkernel's
// ?data=0 does. If another tab holds the disk, the guest boots without one.
// The state goes to the app as freebsd.disk {state, error?}: "off", "on",
// "locked", "unseeded" (a new disk could not be made: none), "failing" (automatic saves fail and are retried) or "unsaved"
// (the final save after the kernel exited failed). freebsd.exit is posted
// only after that final save. If it fails, the page keeps the disk open with
// the unsaved writes: freebsd.disk.retry tries again, and an export has them.
// After the kernel has exited (a halt unmounts /data clean),
// freebsd.disk.export downloads the disk whole (freebsd-data.img), and
// freebsd.disk.import replaces it with an image the user picks, then reloads
// the page; dataup checks it with fsck_ffs -p on the next boot. A disk copied
// while mounted is not consistent, so neither runs while the kernel does.
//
// With conf.system {file} (development only so far) the guest is the complete
// system instead (freebsd/system): its root is the image at `file`, read by
// ranges, and what it changes is kept in this browser (root-disk.mjs). There is
// no /data then. The states are the same, with system: true in the event; in
// "locked" nothing boots, and freebsd.boot.retry tries again. The export holds
// the changes only (freebsd-system.fbsdchg.gz), an import takes those of the same
// image, and freebsd.disk.reset drops them all.
//
// freebsd.shutdown halts the system as its user would, su root -c "shutdown -p
// now" in a hidden session. Without fbsd-ttyd, or when it has not halted in
// SHUTDOWN_MS, what it has written so far is saved and the machine is stopped;
// that is no clean halt: programs still running can write after the save.
//
// Files of the host go into the guest as unkernel's page puts them there
// (its drop.ts and upload.ts): files dropped on the page, or picked with
// freebsd.upload, land in the guest's ~/Downloads (/data/home/Downloads with
// the data disk) under their own names, or "name (2).ext" where that is
// taken. The name is reserved by creating it empty with the shell's noclobber
// (O_EXCL), so an upload does not replace a file, even one another session
// creates at the same moment; for that instant the name is an empty file.
// Each file is served to the guest from the page as
// http://10.0.2.2/upload/TOKEN (streamed, never whole in page memory), with a
// script at .../TOKEN/sh that a hidden fbsd-ttyd session runs. The token is
// a random 128-bit capability that the page serves until that session ends,
// not a single read. fetch -S checks the size into a hidden file, which is
// then renamed onto the reserved name, so a reader never sees a partial file
// and a failed upload leaves nothing. Uploads need fbsd-ttyd (freebsd.tabs
// ready) and go one at a time. Each is bounded: the session's shell must
// prompt within 30 s (a prompt ending in "# " or "$ ", or output that goes
// quiet), and the whole upload must end within 120 s plus 1 s per 256 KiB,
// or it fails and its session is closed. Each ends with
// freebsd.uploaded {name, path, bytes} or freebsd.upload.failed {name, error}.
//
// Carries the protocol expected by freebsd/nsh/App.tsx:
//   app -> host: call freebsd.boot {cols, rows}; post freebsd.input {data},
//                freebsd.resize {cols, rows}
//                call freebsd.tab.open {key, cols, rows} -> {id}; post
//                freebsd.tab.input {id, data}, freebsd.tab.resize
//                {id, cols, rows}, freebsd.tab.close {id},
//                freebsd.disk.export, freebsd.disk.retry, freebsd.disk.import,
//                freebsd.disk.reset, freebsd.boot.retry, freebsd.shutdown,
//                freebsd.restart (reloads the page, once the disk is saved),
//                freebsd.upload (a file picker)
//   host -> app: events freebsd.output {data}, freebsd.status {text},
//                freebsd.uploaded {name, path, bytes},
//                freebsd.upload.failed {name, error},
//                freebsd.exit {code, reason}, freebsd.disk {state, error?, system},
//                freebsd.tabs {ready}
//                (fbsd-ttyd connected or gone), freebsd.tab.output
//                {key, data}, freebsd.tab.exit {key, status}: `key` as the
//                open named it, as they can come before its answer

const OUTPUT_BATCH_MS = 4;

async function sha256Hex(bytes) {
	const digest = await crypto.subtle.digest("SHA-256", bytes);
	return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function fetchVerified(urlPath, expectedSha256, expectedBytes) {
	const res = await fetch(new URL(urlPath, location.href));
	if (!res.ok) throw new Error(`${urlPath}: HTTP ${res.status}`);
	const buf = await res.arrayBuffer();
	if (typeof expectedBytes === "number" && buf.byteLength !== expectedBytes) {
		throw new Error(`${urlPath}: size ${buf.byteLength}, expected ${expectedBytes}`);
	}
	const got = await sha256Hex(buf);
	if (got !== expectedSha256) {
		throw new Error(`${urlPath}: sha256 ${got}, expected ${expectedSha256}`);
	}
	return new Uint8Array(buf);
}

// Single-flight top-level preload: overlaps /js/core/kernel.ts import and
// candidate artifact fetch + SHA-256 verification + WebAssembly.compile() with
// NSH Wasm compile/mount. SHA-256 is verified BEFORE WebAssembly.compile();
// boot() consumes these promises directly (no re-fetch, no silent fallback).
const kernelModulePromise = import(new URL("/js/core/kernel.ts", location.href).href);
kernelModulePromise.catch(() => {});
const netModulesPromise = Promise.all([
	import(new URL("/js/core/net.ts", location.href).href),
	import(new URL("/js/fbsd/tty-host.mjs", location.href).href),
	import(new URL("/js/core/net-fetch.ts", location.href).href),
	import(new URL("/js/core/net-wisp.ts", location.href).href),
	import(new URL("/js/fbsd/full-sync.mjs", location.href).href),
]);
netModulesPromise.catch(() => {});

/** No route but this page's: every connection is refused, every name unknown. */
const refuseAll = {
	connect(_addr, ev) {
		queueMicrotask(() => ev.onClose(Object.assign(new Error("no route beyond this page"), { code: "ECONNREFUSED" })));
		return { write() {}, end() {}, destroy() {}, pause() {}, resume() {}, buffered: 0 };
	},
	lookup: () => Promise.reject(Object.assign(new Error("no DNS"), { code: "ENOTFOUND" })),
};

// The gateway as NetStack hands it to the backend (hostLoopback), and the
// port fbsd-pkg fetches from.
const GATEWAY_HOST = "127.0.0.1", PKG_PORT = 80, PKG_NAME = "pkg.freebsd.local";

/** Files being uploaded, by token: {file, script}. */
const uploads = new Map();

/** HTTP to this page's /pkg/, and the uploads, only. */
async function pkgRoute(req) {
	const path = new URL(req.url).pathname;
	if (req.method !== "GET" && req.method !== "HEAD") return new Response("not found\n", { status: 404 });
	const up = /^\/upload\/([0-9a-f]{32})(\/sh)?$/.exec(path);
	if (up) {
		const u = uploads.get(up[1]);
		if (!u) return new Response("not found\n", { status: 404 });
		const body = up[2] ? new Blob([u.script]) : u.file;
		return new Response(req.method === "HEAD" ? null : body.stream(), {
			headers: { "content-type": "application/octet-stream", "content-length": String(body.size) },
		});
	}
	if (!path.startsWith("/pkg/")) {
		return new Response("not found\n", { status: 404 });
	}
	return fetch(new URL(path, location.origin), { method: req.method, signal: req.signal });
}

/** The longest name kept, UTF-8 bytes (UFS's limit is 255; " (999)" and the rest still fit). */
const NAME_MAX = 200;
/** An upload's bounds: the prompt within, then the whole transfer within base + size at the slowest rate. */
const UPLOAD_PROMPT_MS = 30000, UPLOAD_QUIET_MS = 400, UPLOAD_BASE_MS = 120000, UPLOAD_MIN_BYTES_PER_S = 256 * 1024;

/** How long a shutdown may take before the machine is stopped. */
const SHUTDOWN_MS = 60000;

/** A file's name as the guest gets it: no "/" or NUL, not "." or "..", at most NAME_MAX bytes. */
function guestName(name) {
	let n = String(name).replace(/[\/\0]/g, "_").replace(/^\.{1,2}$/, "_") || "upload";
	const enc = new TextEncoder();
	while (enc.encode(n).length > NAME_MAX) n = [...n].slice(0, -1).join("");
	return n;
}

/** A word for sh: single-quoted. */
const shq = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;

/** The guest's side of one upload (its tools: sh, fetch, mkdir, chmod, mv, rm). */
function uploadScript(token, name, size) {
	return `set -e
NAME=${shq(name)}
cd ~
mkdir -p Downloads
cd Downloads
t=.upload.$$
trap 'rm -f "$t"' EXIT
trap 'exit 1' HUP INT TERM
fetch -q -S ${size} -o "$t" http://10.0.2.2/upload/${token}
chmod 644 "$t"
case "$NAME" in
	?*.*) s=\${NAME%.*} e=.\${NAME##*.} ;;
	*) s=$NAME e= ;;
esac
# The name is reserved by creating it empty with noclobber (O_EXCL), which fails if
# anything has it, even a process in another session at the same moment; the
# upload then replaces only that empty file of its own.
f=$NAME n=1
while ! (set -C; : > "./$f") 2>/dev/null; do
	n=$((n + 1))
	if [ "$n" -gt 999 ]; then echo "$NAME (2) to (999) exist" >&2; exit 1; fi
	f="$s ($n)$e"
done
mv -f "$t" "./$f"
trap - EXIT
printf 'FBSD-UPLOAD-OK %s/%s\\n' "$PWD" "$f"
`;
}

const params = new URLSearchParams(location.search);
/** ?net=0: nothing beyond the page. */
const NET_ON = params.get("net") !== "0";

/** The relay on this page's own origin. */
const wispUrl = () => new URL("/wisp/", location.href.replace(/^http/, "ws")).href;

/** fbsd-ttyd's ports, the gateway's HTTP as /pkg/, and the rest through Wisp (or nothing, ?net=0). */
async function pageBackend(tty, fetchRoutes, wispBackend) {
	const routes = fetchRoutes(refuseAll, { [PKG_NAME]: pkgRoute });
	const [pkgIp] = await routes.lookup(PKG_NAME);
	const out = NET_ON ? wispBackend(wispUrl(), { log: (m) => console.log(m) }) : refuseAll;
	return tty.backend({
		connect: (addr, ev) => addr.host === GATEWAY_HOST
			? (addr.port === PKG_PORT ? routes.connect({ host: pkgIp, port: PKG_PORT }, ev) : refuseAll.connect(addr, ev))
			: out.connect(addr, ev),
		lookup: (name) => out.lookup(name),
		udp: out.udp ? (addr, ev) => out.udp(addr, ev) : undefined,
		close: () => { routes.close?.(); out.close?.(); },
	});
}

const DATA_DISK_BYTES = 64 * 1024 * 1024;
const idbDiskModule = () => import(new URL("/js/fbsd/idb-disk.mjs", location.href).href);

/**
 * This browser's data disk (not with ?disk=0), unless another tab holds it. A
 * new one gets the bundle's template (conf.dataDisk, verified by sha256), an
 * empty UFS2 file system, in one transaction, as unkernel's page seeds its
 * disk: the guest never formats one, and a disk once made is never made again.
 * Without the template the guest boots without a disk, and the page says why.
 */
async function openDataDisk(conf) {
	if (params.get("disk") === "0") return { state: "off", disks: undefined, release: () => {} };
	const { openFbsdDataDisk } = await idbDiskModule();
	const opened = await openFbsdDataDisk({ sizeBytes: DATA_DISK_BYTES });
	if (opened.locked || !opened.disk) return { state: "locked", disks: undefined, release: () => {} };
	if (!opened.disk.initialized) {
		try {
			if (!conf.dataDisk) throw new Error("this bundle has no data disk template");
			const gz = await fetchVerified(conf.dataDisk.file, conf.dataDisk.sha256, conf.dataDisk.bytes);
			const image = new Uint8Array(await new Response(new Blob([gz]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer());
			await opened.disk.importImage(image);
		} catch (err) {
			await opened.release();
			return { state: "unseeded", error: String(err?.message ?? err), disks: undefined, release: () => {} };
		}
	}
	return { state: "on", disks: [opened.disk], release: opened.release };
}

const rootDiskModule = () => import(new URL("/js/fbsd/root-disk.mjs", location.href).href);

/** The complete system's disk, with openDataDisk()'s answer. */
async function openSystemDisk({ file }) {
	const { openRootDisk } = await rootDiskModule();
	let disk = null;
	const opened = await openRootDisk(file, { onPersistState: (err) => disk?.onPersistState?.(err), log: (m) => console.log(m) });
	if (opened.locked) return { state: "locked", disks: undefined, release: () => {} };
	disk = opened.disk;
	navigator.storage?.persist?.().catch(() => {});	// ask the browser not to evict it
	return { state: "on", disks: [disk], release: () => opened.close().then(() => ({ saved: true }), (error) => ({ saved: false, error })) };
}

async function preloadCandidate() {
	if (typeof WebAssembly.Suspending !== "function" || typeof WebAssembly.promising !== "function") {
		throw new Error("WebAssembly JSPI (WebAssembly.Suspending/promising) is required");
	}
	const confRes = await fetch(new URL("/candidate-boot.json", location.href));
	if (!confRes.ok) throw new Error(`/candidate-boot.json: HTTP ${confRes.status}`);
	const conf = await confRes.json();

	const fetches = [fetchVerified("/kernel32.wasm", conf.kernel.sha256, conf.kernel.bytes)];
	if (conf.initrd) {
		fetches.push(fetchVerified("/initrd.tar", conf.initrd.sha256, conf.initrd.bytes));
	}
	const [kernelBytes, initrdBytes = null] = await Promise.all(fetches);
	const mod = await WebAssembly.compile(kernelBytes);
	return { conf, mod, initrdBytes };
}

const preloadPromise = preloadCandidate();
preloadPromise.catch(() => {});

export async function createHost(player) {
	const [{ Kernel }, [{ NetStack }, { FbsdTtyHost }, { fetchRoutes }, { wispBackend }, { FullSync }]] = await Promise.all([kernelModulePromise, netModulesPromise]);
	const tty = new FbsdTtyHost();
	let ttyReady = false;
	tty.onReady = (ready) => {
		ttyReady = ready;
		player.hostEvent("freebsd.tabs", { ready });
		if (ready) runUploads();
	};
	const tabs = new Map();	// id -> session handle
	let kernel = null;
	let sync = null;	// the kernel's FullSync
	let booting = null;
	let size = null;
	let system = null;	// conf.system
	let stopping = false;
	let running = null;	// settles when the kernel exits
	let data = { state: "off", release: () => {} };
	let released = null;	// the disk's close, once the kernel has exited
	let kept = null;	// the disk, still open, while its last writes could not be saved
	const status = (text) => player.hostEvent("freebsd.status", { text });
	const errorText = (e) => e?.message || e?.name || String(e);
	const diskState = (state, error) => player.hostEvent("freebsd.disk", { state, error, system: !!system });
	const diskName = () => (system ? "the system" : "/data");

	const decoder = new TextDecoder();
	const encoder = new TextEncoder();
	let pending = "";
	let timer = 0;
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
		status("loading candidate kernel32.wasm and initrd.tar");
		const { conf, mod, initrdBytes } = await preloadPromise;
		system = conf.system ?? null;
		data = await (system ? openSystemDisk(system) : openDataDisk(conf));
		diskState(data.state, data.error);
		if (system && data.state === "locked") {
			booting = null;	// for freebsd.boot.retry
			return status("not started: this system is open in another tab");
		}
		let memoryMiB = conf.memoryMiB ?? 256, memoryFallbackMiB;
		if (system) {
			const m = await import(new URL("/js/web/memory.ts", location.href).href);
			memoryMiB = conf.memoryMiB ?? m.autoMemoryMiB().mib;
			memoryFallbackMiB = [...m.DEFAULT_MEMORY_FALLBACK_MIB];
		}
		const backend = await pageBackend(tty, fetchRoutes, wispBackend);
		// Automatic saves failing (quota, an aborted transaction) and recovering.
		if (data.disks?.[0]) data.disks[0].onPersistState = (err) => (err ? diskState("failing", errorText(err)) : diskState("on"));

		status("booting candidate kernel");
		const initial = size;
		kernel = new Kernel({
			module: mod,
			memoryMiB,
			memoryFallbackMiB,
			cmdline: conf.cmdline ?? (system ? "vfs.root.mountfrom=ufs:/dev/wd0" : "-s"),
			initrd: initrdBytes,
			cpus: 1,
			jit: false,
			net: new NetStack({ backend, hostLoopback: true }),
			disks: data.disks,
			write: output,
			log: (msg) => console.log("[freebsd-candidate]", msg),
		});
		if (initial && initial.cols > 0 && initial.rows > 0) {
			kernel.setConsoleSize(initial.cols, initial.rows);
		}
		if (size && size !== initial && size.cols > 0 && size.rows > 0) {
			kernel.setConsoleSize(size.cols, size.rows);
		}
		status(`running candidate: ${memoryMiB} MiB, wasm32`);

		const exited = running = kernel.boot();
		sync = new FullSync(kernel, exited);
		exited.then((r) => {
			clearTimeout(timer);
			pending += decoder.decode();
			flush();
			tty.dropAll();
			tabs.clear();
			kernel = null;
			// The disk's last writes are saved before the exit is shown (and Export offered).
			released = closeDisk();
			void released.then(() => player.hostEvent("freebsd.exit", { code: r.code, reason: r.reason }));
		});
	}

	// Close the halted system's disk. If its last writes cannot be saved it stays
	// open with them, for Export and another try.
	async function closeDisk() {
		const res = await Promise.resolve(data.release({ keep: true })).catch((error) => ({ saved: false, error }));
		if (data.state !== "on") return;
		kept = res?.saved === false ? data.disks[0] : null;
		if (kept) diskState("unsaved", errorText(res.error));
		else diskState("on");
	}

	async function retrySave() {
		if (kernel || !released) return;
		status(`saving ${diskName()}`);
		released = released.then(() => (kept ? closeDisk() : undefined));
		await released;
		status(kept ? `${diskName()} is still not saved` : `saved ${diskName()}`);
	}

	// One session's output, decoded and batched as the console's is. Its events carry
	// the page's own `key` of the tab: they can reach the page before the answer to
	// this call, which has the session's id.
	async function openTab({ key, cols, rows }) {
		const dec = new TextDecoder();
		let out = "", t = 0, id = 0;
		const flushTab = () => {
			t = 0;
			if (out) player.hostEvent("freebsd.tab.output", { key, data: out });
			out = "";
		};
		await tty.open({
			cols,
			rows,
			onOpen: (s) => {
				id = s.id;
				tabs.set(id, s);
			},
			onData: (bytes) => {
				out += dec.decode(bytes, { stream: true });
				t ||= setTimeout(flushTab, OUTPUT_BATCH_MS);
			},
			onExit: ({ status }) => {
				clearTimeout(t);
				out += dec.decode();
				flushTab();
				tabs.delete(id);
				player.hostEvent("freebsd.tab.exit", { key, status });
			},
		});
		return { id };
	}

	// This browser's data disk once the kernel has let it go, for `fn`.
	async function withHaltedDisk(fn) {
		if (kernel || data.state !== "on") throw new Error("this needs the data disk and a halted system");
		await released;
		if (kept) throw new Error("the last writes are not saved yet");
		if (system) {
			const opened = await (await rootDiskModule()).openRootDisk(system.file);
			if (opened.locked) throw new Error("the system is open in another tab");
			try { return await fn(opened.disk); } finally { await opened.close(); }
		}
		const { openFbsdDataDisk } = await idbDiskModule();
		const opened = await openFbsdDataDisk({ sizeBytes: DATA_DISK_BYTES });
		if (opened.locked || !opened.disk) throw new Error("the data disk is open in another tab");
		try { return await fn(opened.disk); } finally { await opened.release(); }
	}

	// The whole data disk, downloaded as freebsd-data.img, or the system's changes.
	async function exportDisk() {
		status(`exporting ${diskName()}`);
		await released;
		const read = system
			? async (disk) => (await (await rootDiskModule()).exportChanges(disk)).blob
			: async (disk) => new Blob([await disk.exportImage({ current: disk === kept })], { type: "application/octet-stream" });
		let image;
		if (kept) {
			const reading = read(kept);
			released = reading.then(() => {}, () => {});	// a new try to save waits for it
			image = await reading;
		} else image = await withHaltedDisk(read);
		const a = document.createElement("a");
		a.href = URL.createObjectURL(image);
		a.download = system ? "freebsd-system.fbsdchg.gz" : "freebsd-data.img";
		document.body.append(a);
		a.click();
		a.remove();
		setTimeout(() => URL.revokeObjectURL(a.href), 60000);
		player.hostEvent("freebsd.disk.exported", { bytes: image.size });
		status(`exported ${diskName()} (${image.size} bytes)`);
	}

	// After the kernel has exited: replace the disk with a picked image, then reload.
	function importDisk() {
		if (kernel || data.state !== "on") return status("import needs the data disk and a halted system");
		const input = document.createElement("input");
		input.type = "file";
		input.setAttribute("aria-label", system ? "System changes file" : "Data disk image file");
		input.style.display = "none";
		input.addEventListener("change", async () => {
			const file = input.files?.[0];
			input.remove();
			if (!file) return;
			try {
				if (system) {
					const { importChanges } = await rootDiskModule();
					await withHaltedDisk((disk) => importChanges(disk, file));
				} else {
					if (file.size !== DATA_DISK_BYTES) throw new Error(`a data disk image is ${DATA_DISK_BYTES} bytes, ${file.name} is ${file.size}`);
					const image = new Uint8Array(await file.arrayBuffer());
					await withHaltedDisk((disk) => disk.importImage(image));
				}
				status(`imported ${diskName()}: restarting`);
				player.hostEvent("freebsd.disk.imported", { bytes: file.size });
				setTimeout(() => location.reload(), 200);
			} catch (e) {
				status(`import failed: ${e.message}`);
			}
		});
		document.body.append(input);
		input.click();
	}

	// After the kernel has exited: drop everything the system has changed, then reload.
	async function resetDisk() {
		if (!system) return;
		await released;
		await (kept ? kept.reset() : withHaltedDisk((disk) => disk.reset()));
		status("reset: restarting");
		setTimeout(() => location.reload(), 200);
	}

	async function shutdown() {
		if (!kernel || stopping) return;
		stopping = true;
		status("shutting down");
		const k = kernel;
		if (ttyReady) {
			hiddenSession("exec su root -c 'shutdown -p now'", SHUTDOWN_MS).catch(() => {});	// it ends with the system
			if (await Promise.race([running.then(() => true), new Promise((r) => setTimeout(r, SHUTDOWN_MS))])) return;
		}
		const r = await sync.run();
		if (kernel !== k) return;
		if (!r.ok) console.log("[freebsd-candidate] sync before the stop:", r.reason);
		k.stop({ reason: r.ok ? "stopped without a shutdown; what was written before the stop began is saved" : `stopped without a shutdown; the last writes may be missing (${r.reason})` });
	}

	// Uploads, one at a time, each in a hidden fbsd-ttyd session.
	const queue = [];
	let uploading = false;
	function uploadFiles(files) {
		for (const file of files) queue.push(file);
		runUploads();
	}
	async function runUploads() {
		if (uploading) return;
		uploading = true;
		try {
			while (queue.length && kernel && ttyReady) {
				const file = queue.shift();
				const name = guestName(file.name);
				try {
					status(`uploading ${name} (${file.size} bytes)`);
					const path = await uploadOne(file, name);
					status(`uploaded ${path}`);
					player.hostEvent("freebsd.uploaded", { name: file.name, path, bytes: file.size });
				} catch (e) {
					status(`upload of ${name} failed: ${e.message}`);
					player.hostEvent("freebsd.upload.failed", { name: file.name, error: e.message });
				}
			}
		} finally {
			uploading = false;
		}
	}
	async function uploadOne(file, name) {
		const token = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
		uploads.set(token, { file, script: uploadScript(token, name, file.size) });
		try {
			const { status: st, out } = await hiddenSession(`exec /bin/sh -c 'fetch -q -o - http://10.0.2.2/upload/${token}/sh | /bin/sh'`,
				UPLOAD_BASE_MS + Math.ceil(file.size / UPLOAD_MIN_BYTES_PER_S) * 1000);
			const m = /FBSD-UPLOAD-OK ([^\r\n]*)\r?\n/.exec(out);
			if (st === 0 && m) return m[1];
			const last = out.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "").trim().split(/\r?\n/).filter(Boolean).pop() ?? "";
			throw new Error(`exit status ${st}${last ? `: ${last}` : ""}`);
		} finally {
			uploads.delete(token);
		}
	}

	/** Type `command` into a session of its own that no tab shows: its exit status and the end of its output. */
	function hiddenSession(command, ms) {
		return new Promise((resolve, reject) => {
			const dec = new TextDecoder();
			let out = "", session = null, sent = false, done = false, quiet = 0;
			const end = () => {
				done = true;
				clearTimeout(quiet);
				clearTimeout(promptTimer);
				clearTimeout(allTimer);
			};
			// Bounded: no prompt within PROMPT_MS, or the whole past its time, fails
			// and closes the session (the next queued upload then goes).
			const fail = (msg) => {
				if (done) return;
				end();
				try { session?.close(); } catch {}
				reject(new Error(msg));
			};
			const promptTimer = setTimeout(() => { if (!sent) fail("no shell prompt in the hidden session"); }, UPLOAD_PROMPT_MS);
			const allTimer = setTimeout(() => fail("timed out"), ms);
			// The command goes once the login shell is waiting for input: its line editor
			// discards input typed before it starts. That is a prompt ending in "# " or
			// "$ ", or, for any other prompt, output that has gone quiet.
			const send = () => {
				if (sent || done || !session) return;
				sent = true;
				clearTimeout(promptTimer);
				session.write(encoder.encode(`${command}\n`));
			};
			const maybeSend = () => {
				if (sent || !session || !out) return;
				clearTimeout(quiet);
				if (/[#$] $/.test(out)) return send();
				quiet = setTimeout(send, UPLOAD_QUIET_MS);
			};
			tty.open({
				cols: 200,
				rows: 24,
				onData: (bytes) => {
					out = (out + dec.decode(bytes, { stream: true })).slice(-8192);
					maybeSend();
				},
				onExit: ({ status }) => {
					if (done) return;
					end();
					resolve({ status, out });
				},
			}).then(
				(s) => { session = s; if (done) { try { s.close(); } catch {} } else maybeSend(); },
				(e) => fail(e.message ?? String(e)),
			);
		});
	}

	// After the kernel has started: pick files to put into ~/Downloads.
	function pickUploads() {
		if (!kernel || !ttyReady) return status("sending files needs a running system with its terminal daemon");
		const input = document.createElement("input");
		input.type = "file";
		input.multiple = true;
		input.setAttribute("aria-label", "Files to send to the guest");
		input.style.display = "none";
		input.addEventListener("change", () => {
			const files = [...(input.files ?? [])];
			input.remove();
			uploadFiles(files);
		});
		document.body.append(input);
		input.click();
	}

	// Files dropped anywhere on the page go to ~/Downloads; any other drop is
	// cancelled, so the browser does not open it over the machine.
	addEventListener("dragover", (e) => {
		e.preventDefault();
		if (e.dataTransfer) e.dataTransfer.dropEffect = [...e.dataTransfer.types].includes("Files") && kernel && ttyReady ? "copy" : "none";
	});
	addEventListener("drop", (e) => {
		e.preventDefault();
		const files = [...(e.dataTransfer?.files ?? [])];
		if (!files.length) return;
		if (!kernel || !ttyReady) return status("sending files needs a running system with its terminal daemon");
		uploadFiles(files);
	});

	// A hidden page may be closed or frozen without another event: have the
	// guest write back and its disk saved now, as unkernel's page does. The
	// machine is not stopped, so a page that comes back (also from the
	// back-forward cache) goes on with it. The disk's lock is the page's
	// until it is gone: no other page can write the disk meanwhile.
	const save = () => {
		if (!kernel) return;
		// What the guest has written already, in case there is time for no more.
		if (data.disks?.[0]) Promise.resolve(data.disks[0].flush()).catch(() => {});
		sync.run().then((r) => { if (!r.ok && r.reason !== "no-disk") console.log("[freebsd-candidate] sync:", r.reason); });
	};
	document.addEventListener("visibilitychange", () => { if (document.visibilityState === "hidden") save(); });
	addEventListener("pagehide", save);

	return {
		call(name, args) {
			if (name === "freebsd.boot") return (booting ??= boot(args));
			if (name === "freebsd.tab.open") {
				if (!kernel) return Promise.reject(new Error("the kernel is not running"));
				const cols = args?.cols > 0 ? args.cols : 80, rows = args?.rows > 0 ? args.rows : 24;
				return openTab({ key: args?.key, cols, rows });
			}
			throw new Error(`no host function ${name}`);
		},
		post(name, args) {
			if (name === "freebsd.input" && kernel && typeof args?.data === "string") {
				kernel.sendInput(encoder.encode(args.data));
			} else if (name === "freebsd.resize" && args?.cols > 0 && args?.rows > 0) {
				size = { cols: args.cols, rows: args.rows };
				kernel?.setConsoleSize(size.cols, size.rows);
			} else if (name === "freebsd.tab.input" && typeof args?.data === "string") {
				tabs.get(args.id)?.write(encoder.encode(args.data));
			} else if (name === "freebsd.tab.resize" && args?.cols > 0 && args?.rows > 0) {
				tabs.get(args.id)?.resize(args.cols, args.rows);
			} else if (name === "freebsd.tab.close") {
				tabs.get(args?.id)?.close();
			} else if (name === "freebsd.disk.export") {
				exportDisk().catch((e) => status(`export failed: ${e.message}`));
			} else if (name === "freebsd.disk.retry") {
				void retrySave();
			} else if (name === "freebsd.disk.import") {
				importDisk();
			} else if (name === "freebsd.disk.reset") {
				resetDisk().catch((e) => status(`reset failed: ${e.message}`));
			} else if (name === "freebsd.boot.retry") {
				if (size) (booting ??= boot(size)).catch((e) => status(`failed: ${e.message}`));
			} else if (name === "freebsd.shutdown") {
				shutdown().catch((e) => status(`shutdown failed: ${e.message}`));
			} else if (name === "freebsd.restart") {
				if (!kernel && released) released.then(() => { if (!kept) location.reload(); });
			} else if (name === "freebsd.upload") {
				pickUploads();
			}
		},
	};
}
