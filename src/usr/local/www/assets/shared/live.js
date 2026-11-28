/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// One shared live-statistics socket for every widget. subscribe(types, handler) joins the connection (opened on the first
// subscriber, closed after the last), sends the union of the wanted types, reconnects with back-off and re-sends the
// subscription. While the socket is down, types with a REST equivalent are polled so the widget keeps moving.
// The shell supplies the ticket call, the address check and the REST reader once, in configureLive().

export const LIVE_TYPES = ['interfaces', 'system'];
const POLL_MS = 3000;
let config = null;
const subscribers = new Set();
let socket = null;
let open = false;
let down = false;
let retryTimer = 0;
let pollTimer = 0;
let attempts = 0;
let generation = 0;
let denied = new Set();
let controller = null;

/** @param {{ticket: (signal: AbortSignal) => Promise<object>, address: (ticket: object) => string, read: (path: string, signal: AbortSignal) => Promise<object>, pollMs?: number}} settings */
export function configureLive(settings) {
	config = settings;
}

/** The REST system read in the shape of the live 'system' message. */
export function systemFromRest(data) {
	const cpu = data?.cpu ?? {};
	const used = typeof cpu.usage === 'number' ? cpu.usage : null;
	return {
		cpu: used === null ? null : {user: cpu.user ?? 0, nice: 0, system: cpu.system ?? 0, interrupt: cpu.interrupt ?? 0,
			idle: Math.max(0, Math.round((100 - used) * 10) / 10), cores: Array.isArray(cpu.cores) ? cpu.cores : []},
		load: Array.isArray(cpu.load) ? cpu.load : null, memory: data?.memory ?? null, swap: data?.swap ?? null, states: null, mbufs: null,
	};
}

const pollers = {
	system: async (signal) => systemFromRest((await config.read('/api/v1/status/system', signal)).data ?? {}),
};

function wanted() {
	const types = new Set();
	for (const entry of subscribers) for (const type of entry.types) types.add(type);
	return LIVE_TYPES.filter(type => types.has(type));
}

function deliver(message) {
	for (const entry of [...subscribers]) {
		if (entry.types.has(message.type)) entry.handler(message);
	}
}

function state(name) {
	for (const entry of [...subscribers]) entry.onState?.(name);
}

function sendSubscription() {
	if (open) socket.send(JSON.stringify({subscribe: wanted()}));
}

function stopPolling() {
	clearInterval(pollTimer);
	pollTimer = 0;
}

function pollTypes() {
	return wanted().filter(type => pollers[type] && (!open || denied.has(type)));
}

async function pollOnce(mine) {
	for (const type of pollTypes()) {
		try {
			const data = await pollers[type](controller.signal);
			if (mine === generation) deliver({type, at: Math.floor(Date.now() / 1000), data});
		} catch { /* The next interval retries. */ }
	}
}

function startPolling() {
	if (pollTimer || !config || pollTypes().length === 0) return;
	const mine = generation;
	pollOnce(mine);
	pollTimer = setInterval(() => pollOnce(mine), config.pollMs ?? POLL_MS);
}

function closeAll() {
	generation++;
	clearTimeout(retryTimer);
	stopPolling();
	controller?.abort();
	controller = null;
	if (socket) { socket.onclose = null; socket.close(); }
	socket = null;
	open = false;
	down = false;
	attempts = 0;
}

function retry(mine) {
	if (mine !== generation) return;
	open = false;
	down = true;
	socket = null;
	state('polling');
	startPolling();
	retryTimer = setTimeout(() => connect(mine), Math.min(30000, 1500 * 2 ** Math.min(attempts++, 5)));
}

async function connect(mine) {
	if (mine !== generation || !config) return;
	state('connecting');
	try {
		const info = await config.ticket(controller.signal);
		if (mine !== generation) return;
		const ws = new WebSocket(config.address(info), [info.protocol, 'ticket.' + info.ticket]);
		socket = ws;
		ws.onopen = () => {
			if (mine !== generation) return;
			open = true;
			down = false;
			attempts = 0;
			denied = new Set();
			stopPolling();
			sendSubscription();
			state('live');
		};
		ws.onmessage = (event) => {
			if (mine !== generation) return;
			let message;
			try { message = JSON.parse(event.data); } catch { ws.close(1000); return; }
			if (message.type === 'denied' && Array.isArray(message.types)) {
				denied = new Set(message.types);
				startPolling();
			} else if (LIVE_TYPES.includes(message.type)) {
				denied.delete(message.type);
				deliver(message);
			}
		};
		ws.onclose = () => retry(mine);
	} catch {
		retry(mine);
	}
}

/**
 * Receive live messages {type, at, data} of the given types. Returns the function that ends the subscription.
 * @param {string[]} types members of LIVE_TYPES
 * @param {(message: {type: string, at: number, data: any}) => void} handler
 * @param {{onState?: (state: 'connecting'|'live'|'polling') => void}} [options]
 */
export function subscribe(types, handler, options = {}) {
	if (!Array.isArray(types) || types.length === 0 || types.some(type => !LIVE_TYPES.includes(type))) {
		throw new Error('Unknown live message type.');
	}
	const entry = {types: new Set(types), handler, onState: options.onState};
	const first = subscribers.size === 0;
	subscribers.add(entry);
	if (first) {
		controller = new AbortController();
		connect(generation);
	} else {
		sendSubscription();
	}
	if (down) startPolling();
	return () => {
		if (!subscribers.delete(entry)) return;
		if (subscribers.size === 0) closeAll();
		else sendSubscription();
	};
}
