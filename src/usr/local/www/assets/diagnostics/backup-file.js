/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Save a backup the appliance returned as base64 ({name, data}) through the browser's own download.
export function saveFile({name, data}) {
	const bytes = Uint8Array.from(atob(data), character => character.charCodeAt(0));
	const url = URL.createObjectURL(new Blob([bytes], {type: 'application/octet-stream'}));
	const link = document.createElement('a');
	link.download = name;
	link.href = url;
	link.click();
	setTimeout(() => URL.revokeObjectURL(url), 0);
}
