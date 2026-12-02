/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message as translated} from './language.js';
// Thin bar along the top of the window while the page loads data or a request is in flight. Several overlapping jobs share one bar.
// Width changes go through the style object (allowed by the page's style-src 'self'); the look is in theme.css (#fs-progress).
let bar = null;
let jobs = 0;
let ticker = 0;
let hider = 0;
let width = 0;

function element() {
	if (!bar) {
		bar = document.createElement('div');
		bar.id = 'fs-progress';
		bar.setAttribute('role', 'progressbar');
		bar.setAttribute('aria-label', translated('Loading'));
		bar.setAttribute('aria-hidden', 'true');
		bar.append(document.createElement('div'));
		document.body.append(bar);
	}
	return bar;
}

function paint(value) {
	width = value;
	element().firstElementChild.style.width = value + '%';
}

export function startProgress() {
	jobs++;
	if (jobs > 1) return;
	clearTimeout(hider);
	const node = element();
	node.dataset.state = 'running';
	node.setAttribute('aria-hidden', 'false');
	paint(8);
	// Ease toward 90% and wait there until the work finishes.
	ticker = setInterval(() => paint(width + (90 - width) * 0.12), 160);
}

export function endProgress() {
	if (jobs === 0) return;
	jobs--;
	if (jobs > 0) return;
	clearInterval(ticker);
	paint(100);
	hider = setTimeout(() => {
		const node = element();
		node.dataset.state = 'idle';
		node.setAttribute('aria-hidden', 'true');
		paint(0);
	}, 260);
}

// Run a promise-returning job under the bar.
export async function withProgress(job) {
	startProgress();
	try {
		return await job();
	} finally {
		endProgress();
	}
}
