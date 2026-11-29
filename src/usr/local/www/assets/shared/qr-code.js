/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// A small QR Code encoder (ISO/IEC 18004), written for FreeSense: byte mode, error correction level M, versions 1 to 10
// (up to 213 bytes), which holds any otpauth URI of this appliance. It runs in the browser so that a secret is never
// sent to another service to be drawn, and it builds SVG elements, so the content security policy needs no exception.

// Per version 1-10 at level M: error correction codewords per block, and the number of blocks.
const ECC_PER_BLOCK = [10, 16, 26, 18, 24, 16, 18, 22, 22, 26];
const BLOCKS = [1, 1, 1, 2, 2, 4, 4, 4, 5, 5];

function rawModules(version) {
	let result = (16 * version + 128) * version + 64;
	if (version >= 2) {
		const align = Math.floor(version / 7) + 2;
		result -= (25 * align - 10) * align - 55;
		if (version >= 7) result -= 36;
	}
	return result;
}

const dataCodewords = version => Math.floor(rawModules(version) / 8) - ECC_PER_BLOCK[version - 1] * BLOCKS[version - 1];

// GF(256) with the QR polynomial x^8 + x^4 + x^3 + x^2 + 1.
function multiply(x, y) {
	let z = 0;
	for (let i = 7; i >= 0; i--) {
		z = (z << 1) ^ ((z >>> 7) * 0x11d);
		z ^= ((y >>> i) & 1) * x;
	}
	return z & 0xff;
}

function generator(degree) {
	const result = new Array(degree).fill(0);
	result[degree - 1] = 1;
	let root = 1;
	for (let i = 0; i < degree; i++) {
		for (let j = 0; j < degree; j++) {
			result[j] = multiply(result[j], root);
			if (j + 1 < degree) result[j] ^= result[j + 1];
		}
		root = multiply(root, 2);
	}
	return result;
}

function remainder(data, divisor) {
	const result = new Array(divisor.length).fill(0);
	for (const byte of data) {
		const factor = byte ^ result.shift();
		result.push(0);
		divisor.forEach((coefficient, i) => { result[i] ^= multiply(coefficient, factor); });
	}
	return result;
}

function codewords(bytes, version) {
	const bits = [];
	const push = (value, length) => { for (let i = length - 1; i >= 0; i--) bits.push((value >>> i) & 1); };
	push(4, 4);
	push(bytes.length, version < 10 ? 8 : 16);
	for (const byte of bytes) push(byte, 8);
	const capacity = dataCodewords(version) * 8;
	push(0, Math.min(4, capacity - bits.length));
	push(0, (8 - bits.length % 8) % 8);
	for (let pad = 0xec; bits.length < capacity; pad ^= 0xec ^ 0x11) push(pad, 8);
	const data = [];
	for (let i = 0; i < bits.length; i += 8) data.push(bits.slice(i, i + 8).reduce((byte, bit) => (byte << 1) | bit, 0));

	// Split into blocks, append each block's error correction and interleave.
	const count = BLOCKS[version - 1], eccLength = ECC_PER_BLOCK[version - 1];
	const total = Math.floor(rawModules(version) / 8);
	const shortCount = count - total % count;
	const shortData = Math.floor(total / count) - eccLength;
	const divisor = generator(eccLength);
	const blocks = [];
	for (let i = 0, at = 0; i < count; i++) {
		const length = shortData + (i < shortCount ? 0 : 1);
		const part = data.slice(at, at + length);
		at += length;
		blocks.push({data: part, ecc: remainder(part, divisor)});
	}
	const result = [];
	for (let i = 0; i <= shortData; i++) for (const block of blocks) if (i < block.data.length) result.push(block.data[i]);
	for (let i = 0; i < eccLength; i++) for (const block of blocks) result.push(block.ecc[i]);
	return result;
}

function alignmentPositions(version) {
	if (version === 1) return [];
	const count = Math.floor(version / 7) + 2;
	const step = Math.ceil((version * 4 + 4) / (count * 2 - 2)) * 2;
	const result = [6];
	for (let position = version * 4 + 10; result.length < count; position -= step) result.splice(1, 0, position);
	return result;
}

const MASKS = [
	(x, y) => (x + y) % 2 === 0, (x, y) => y % 2 === 0, x => x % 3 === 0, (x, y) => (x + y) % 3 === 0,
	(x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0, (x, y) => x * y % 2 + x * y % 3 === 0,
	(x, y) => (x * y % 2 + x * y % 3) % 2 === 0, (x, y) => ((x + y) % 2 + x * y % 3) % 2 === 0,
];

function penalty(modules) {
	const size = modules.length;
	let score = 0, dark = 0;
	const finder = [true, false, true, true, true, false, true];
	const line = get => {
		let run = 1;
		for (let i = 1; i < size; i++) {
			if (get(i) === get(i - 1)) {
				run++;
				if (run === 5) score += 3;
				else if (run > 5) score += 1;
			} else run = 1;
		}
		// A finder-like pattern with four light modules on one side.
		for (let i = 0; i + 7 <= size; i++) {
			if (!finder.every((value, j) => get(i + j) === value)) continue;
			const light = from => [0, 1, 2, 3].every(j => from + j < 0 || from + j >= size || !get(from + j));
			if (light(i - 4) || light(i + 7)) score += 40;
		}
	};
	for (let i = 0; i < size; i++) {
		line(x => modules[i][x]);
		line(y => modules[y][i]);
	}
	for (let y = 0; y < size; y++) {
		for (let x = 0; x < size; x++) {
			if (modules[y][x]) dark++;
			if (x + 1 < size && y + 1 < size && modules[y][x] === modules[y][x + 1] && modules[y][x] === modules[y + 1][x]
				&& modules[y][x] === modules[y + 1][x + 1]) score += 3;
		}
	}
	return score + (Math.ceil(Math.abs(dark * 20 - size * size * 10) / (size * size)) - 1) * 10;
}

/** The module matrix (rows of booleans, true is dark) of the smallest version that holds the text. */
export function qrMatrix(text) {
	const bytes = [...new TextEncoder().encode(text)];
	let version = 1;
	while (version <= 10 && bytes.length > dataCodewords(version) - (version < 10 ? 2 : 3)) version++;
	if (version > 10) throw new Error('The text is too long for the QR code.');
	const size = version * 4 + 17;
	const modules = Array.from({length: size}, () => new Array(size).fill(false));
	const fixed = Array.from({length: size}, () => new Array(size).fill(false));
	const set = (x, y, dark) => { modules[y][x] = Boolean(dark); fixed[y][x] = true; };

	for (let i = 0; i < size; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
	for (const [cx, cy] of [[3, 3], [size - 4, 3], [3, size - 4]]) {
		for (let dy = -4; dy <= 4; dy++) {
			for (let dx = -4; dx <= 4; dx++) {
				const x = cx + dx, y = cy + dy, ring = Math.max(Math.abs(dx), Math.abs(dy));
				if (x >= 0 && x < size && y >= 0 && y < size) set(x, y, ring !== 2 && ring !== 4);
			}
		}
	}
	const align = alignmentPositions(version);
	align.forEach((cx, i) => align.forEach((cy, j) => {
		const last = align.length - 1;
		if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) return;
		for (let dy = -2; dy <= 2; dy++) for (let dx = -2; dx <= 2; dx++) set(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
	}));
	const format = mask => {
		// Level M has the format value 0, so the data is the mask number.
		let rest = mask;
		for (let i = 0; i < 10; i++) rest = (rest << 1) ^ ((rest >>> 9) * 0x537);
		const bits = ((mask << 10) | rest) ^ 0x5412;
		const bit = i => (bits >>> i) & 1;
		for (let i = 0; i <= 5; i++) set(8, i, bit(i));
		set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
		for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
		for (let i = 0; i < 8; i++) set(size - 1 - i, 8, bit(i));
		for (let i = 8; i < 15; i++) set(8, size - 15 + i, bit(i));
		set(8, size - 8, true);
	};
	format(0);
	if (version >= 7) {
		let rest = version;
		for (let i = 0; i < 12; i++) rest = (rest << 1) ^ ((rest >>> 11) * 0x1f25);
		const bits = (version << 12) | rest;
		for (let i = 0; i < 18; i++) {
			const dark = (bits >>> i) & 1, a = size - 11 + i % 3, b = Math.floor(i / 3);
			set(a, b, dark);
			set(b, a, dark);
		}
	}

	const data = codewords(bytes, version);
	let index = 0;
	for (let right = size - 1; right >= 1; right -= 2) {
		if (right === 6) right = 5;
		for (let step = 0; step < size; step++) {
			for (let column = 0; column < 2; column++) {
				const x = right - column;
				const y = ((right + 1) & 2) === 0 ? size - 1 - step : step;
				if (!fixed[y][x] && index < data.length * 8) {
					modules[y][x] = Boolean((data[index >>> 3] >>> (7 - (index & 7))) & 1);
					index++;
				}
			}
		}
	}

	const apply = mask => {
		for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (!fixed[y][x] && MASKS[mask](x, y)) modules[y][x] = !modules[y][x];
	};
	let best = 0, lowest = Infinity;
	for (let mask = 0; mask < 8; mask++) {
		apply(mask);
		format(mask);
		const score = penalty(modules);
		if (score < lowest) { best = mask; lowest = score; }
		apply(mask);
	}
	apply(best);
	format(best);
	return modules;
}

/** The text as an SVG image with the quiet zone, dark on white in every theme so that a camera can read it. */
export function qrSvg(text, label) {
	const modules = qrMatrix(text);
	const size = modules.length + 8;
	const ns = 'http://www.w3.org/2000/svg';
	const svg = document.createElementNS(ns, 'svg');
	svg.setAttribute('viewBox', '0 0 ' + size + ' ' + size);
	svg.setAttribute('role', 'img');
	svg.setAttribute('aria-label', label);
	svg.setAttribute('shape-rendering', 'crispEdges');
	const background = document.createElementNS(ns, 'rect');
	background.setAttribute('width', size);
	background.setAttribute('height', size);
	background.setAttribute('fill', '#fff');
	const path = document.createElementNS(ns, 'path');
	let d = '';
	modules.forEach((row, y) => row.forEach((dark, x) => { if (dark) d += 'M' + (x + 4) + ' ' + (y + 4) + 'h1v1h-1z'; }));
	path.setAttribute('d', d);
	path.setAttribute('fill', '#000');
	svg.append(background, path);
	return svg;
}
