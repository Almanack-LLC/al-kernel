// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Steven Ng
// FreeBSD/Wasm console: NSH Terminals wired to the kernel that the page's
// web.host boots. The first tab is the kernel's console; the others are
// login shells on guest pseudo-terminals (fbsd-ttyd), which the host offers
// once the guest's daemon has connected (event freebsd.tabs {ready}).
// The bar also says whether /data is kept in this browser (freebsd.disk),
// and, once the system has halted (/data unmounted clean), Export (download
// the disk) and Import (replace it with a downloaded image and restart).
// When the guest is the complete system (its events say system: true), the same
// place speaks of the whole system, with Shut down while it runs, and Start
// again and Reset (a second press does it) after it has halted.
// Send files… (once the daemon is there, as unkernel's page has it) picks
// host files for the guest's ~/Downloads; files dropped on the page go there
// too (the host's drop handler). The status line says where each went.

import { host, mount, signal, Text, View } from "nsh";
import { Terminal, type TerminalRef } from "nsh/base";

type Tab = { key: number; label: string };

function App() {
	const terms = new Map<number, TerminalRef>();
	// Tab key -> host session id (OPENING until the host answers). The host's events name the key.
	const OPENING = -1;
	const idOf = new Map<number, number>();
	// A size that came while the session was opening.
	const later = new Map<number, { cols: number; rows: number }>();
	let booted = false;
	let next = 1;
	const status = signal("waiting for the terminal size");
	const ready = signal(false);
	const tabs = signal<Tab[]>([{ key: 0, label: "console" }]);
	const active = signal(0);
	const disk = signal("off");
	const diskError = signal("");
	const system = signal(false);
	const running = signal(false);
	const exited = signal(false);
	const sure = signal(false);	// Reset was pressed once
	const what = () => (system() ? "this system" : "/data");
	const label = (verb: string) => `${verb} ${system() ? "system" : "/data"}`;

	const select = (key: number) => {
		active.set(key);
		terms.get(key)?.focus();
	};
	const drop = (key: number) => {
		idOf.delete(key);
		later.delete(key);
		terms.delete(key);
		tabs.update((t) => t.filter((x) => x.key !== key));
		if (active() === key) select(0);
	};
	const close = (key: number) => {
		// A session still opening is closed when the host answers (opened()).
		const id = idOf.get(key);
		if (id !== undefined && id !== OPENING) host.post("freebsd.tab.close", { id });
		drop(key);
		// The press took the focus: give it back to the terminal shown.
		terms.get(active())?.focus();
	};
	const add = () => {
		if (!ready()) return;
		const key = next++;
		tabs.update((t) => [...t, { key, label: `sh ${key}` }]);
		active.set(key);
	};
	// A tab's first size opens its session with that size.
	const open = (key: number, cols: number, rows: number) => {
		idOf.set(key, OPENING);
		host.call<{ id: number }>("freebsd.tab.open", { key, cols, rows }, { timeout: 15000 }).then(
			({ id }) => {
				// Closed, or its shell has exited, meanwhile.
				if (!tabs().some((t) => t.key === key)) return host.post("freebsd.tab.close", { id });
				idOf.set(key, id);
				const size = later.get(key);
				later.delete(key);
				if (size) host.post("freebsd.tab.resize", { id, ...size });
			},
			(e: Error) => {
				status.set(`new terminal failed: ${e.message}`);
				drop(key);
			},
		);
	};

	host.on<{ data: string }>("freebsd.output", ({ data }) => terms.get(0)?.write(data));
	host.on<{ text: string }>("freebsd.status", ({ text }) => status.set(text));
	host.on<{ code: number; reason: string }>("freebsd.exit", ({ code, reason }) => {
		ready.set(false);
		exited.set(true);
		running.set(false);
		status.set(`exited: ${reason} (code ${code})`);
	});
	host.on<{ ready: boolean }>("freebsd.tabs", ({ ready: r }) => ready.set(r));
	host.on<{ state: string; error?: string; system?: boolean }>("freebsd.disk", ({ state, error, system: whole }) => {
		system.set(!!whole);
		if (state === "on" && !exited()) running.set(true);
		disk.set(state);
		diskError.set(error ?? "");
	});
	host.on<{ key: number; data: string }>("freebsd.tab.output", ({ key, data }) => terms.get(key)?.write(data));
	host.on<{ key: number }>("freebsd.tab.exit", ({ key }) => {
		if (idOf.has(key)) drop(key);
	});

	const Reset = () => (
		<Text
			role="button"
			accessibilityLabel="Reset system"
			onPress={() => (sure() ? host.post("freebsd.disk.reset", {}) : sure.set(true))}
			class={sure() ? "px-1 text-xs text-destructive" : "px-1 text-xs text-foreground"}
		>
			{sure() ? "Press again to delete all changes" : "Reset"}
		</Text>
	);

	return (
		<View class="flex-1 bg-background">
			<View role="tablist" class="flex-row items-center gap-1 border-b border-border px-2 py-1">
				<Each of={tabs()} key={(t) => t.key}>
					{(tab) => (
						<View
							role="tab"
							accessibilityLabel={tab().label}
							accessibilityState={{ selected: active() === tab().key }}
							onPress={() => select(tab().key)}
							class="flex-row items-center gap-1 rounded-(--radius) px-2 py-0.5"
							classList={{ "bg-muted": active() === tab().key }}
						>
							<Text class={active() === tab().key ? "text-xs text-foreground" : "text-xs text-muted-foreground"}>{tab().label}</Text>
							{tab().key !== 0 ? (
								<Text role="button" accessibilityLabel={`Close ${tab().label}`} onPress={() => close(tab().key)} class="px-1 text-xs text-muted-foreground">
									×
								</Text>
							) : null}
						</View>
					)}
				</Each>
				<Text
					role="button"
					accessibilityLabel="New terminal"
					disabled={!ready()}
					onPress={add}
					class="px-2 text-sm text-foreground disabled:text-muted-foreground disabled:opacity-50"
				>
					+
				</Text>
				<Text
					role="button"
					accessibilityLabel="Send files"
					disabled={!ready()}
					onPress={() => host.post("freebsd.upload", {})}
					class="px-2 text-xs text-foreground disabled:text-muted-foreground disabled:opacity-50"
				>
					Send files…
				</Text>
				{system() && running() ? (
					<Text role="button" accessibilityLabel="Shut down" onPress={() => host.post("freebsd.shutdown", {})} class="px-2 text-xs text-foreground">
						Shut down
					</Text>
				) : null}
				{system() && exited() && disk() !== "unsaved" ? (
					<Text role="button" accessibilityLabel="Start again" onPress={() => host.post("freebsd.restart", {})} class="px-2 text-xs text-foreground">
						Start again
					</Text>
				) : null}
				{disk() === "on" ? (
					<View class="ml-auto flex-row items-center gap-2">
						<Text accessibilityLabel="Data disk" class="text-xs text-muted-foreground">
							{what()} is kept in this browser
						</Text>
						{exited() ? (
							<View class="flex-row items-center gap-2">
								<Text role="button" accessibilityLabel={label("Export")} onPress={() => host.post("freebsd.disk.export", {})} class="px-1 text-xs text-foreground">
									Export
								</Text>
								<Text role="button" accessibilityLabel={label("Import")} onPress={() => host.post("freebsd.disk.import", {})} class="px-1 text-xs text-foreground">
									Import…
								</Text>
								{system() ? <Reset /> : null}
							</View>
						) : null}
					</View>
				) : disk() === "failing" ? (
					<Text accessibilityLabel="Data disk" class="ml-auto text-xs text-destructive">
						{what()} is not being saved (retrying): {diskError()}
					</Text>
				) : disk() === "unsaved" ? (
					<View class="ml-auto flex-row items-center gap-2">
						<Text accessibilityLabel="Data disk" class="text-xs text-destructive">
							{what()}: the last writes are not saved and only this page has them: {diskError()}
						</Text>
						<Text role="button" accessibilityLabel={`Save ${system() ? "system" : "/data"} again`} onPress={() => host.post("freebsd.disk.retry", {})} class="px-1 text-xs text-foreground">
							Save again
						</Text>
						<Text role="button" accessibilityLabel={label("Export")} onPress={() => host.post("freebsd.disk.export", {})} class="px-1 text-xs text-foreground">
							Export with them
						</Text>
						{system() ? <Reset /> : null}
					</View>
				) : disk() === "unseeded" ? (
					<Text accessibilityLabel="Data disk" class="ml-auto text-xs text-destructive">
						no /data, nothing is saved: {diskError()}
					</Text>
				) : disk() === "locked" && system() ? (
					<View class="ml-auto flex-row items-center gap-2">
						<Text accessibilityLabel="Data disk" class="text-xs text-destructive">
							this system is open in another tab
						</Text>
						<Text role="button" accessibilityLabel="Try again" onPress={() => host.post("freebsd.boot.retry", {})} class="px-1 text-xs text-foreground">
							Try again
						</Text>
					</View>
				) : disk() === "locked" ? (
					<Text accessibilityLabel="Data disk" class="ml-auto text-xs text-destructive">
						/data is open in another tab: not saved here
					</Text>
				) : null}
			</View>
			<View class="flex-1">
				<Each of={tabs()} key={(t) => t.key}>
					{(tab) => {
						const key = tab().key;
						return (
							<Terminal
								ref={(r) => {
									terms.set(key, r);
									if (active() === key) r.focus();
								}}
								onData={({ data }) => {
									if (key === 0) return host.post("freebsd.input", { data });
									const id = idOf.get(key);
									if (id !== undefined && id !== OPENING) host.post("freebsd.tab.input", { id, data });
								}}
								onResize={({ cols, rows }) => {
									if (key !== 0) {
										const id = idOf.get(key);
										if (id === undefined) open(key, cols, rows);
										else if (id === OPENING) later.set(key, { cols, rows });
										else host.post("freebsd.tab.resize", { id, cols, rows });
										return;
									}
									if (booted) return host.post("freebsd.resize", { cols, rows });
									booted = true;
									// The first size boots the kernel with it; no timeout, a cold boot takes a while.
									host.call("freebsd.boot", { cols, rows }, { timeout: 0 }).catch((e: Error) => status.set(`failed: ${e.message}`));
								}}
								// Background and default foreground both from the theme (the Terminal's
								// foreground is the theme's `foreground`), so they contrast in light and dark.
								accessibilityLabel={key === 0 ? "FreeBSD console" : `FreeBSD ${tab().label}`}
								scrollback={5000}
								// Every tab stays laid out (its size is kept); only the active one is drawn.
								class="absolute inset-0 bg-background px-2 py-1"
								classList={{ invisible: active() !== key }}
							/>
						);
					}}
				</Each>
			</View>
			<Text class="px-2 py-1 text-xs text-muted-foreground">{status()}</Text>
		</View>
	);
}

mount(App);
