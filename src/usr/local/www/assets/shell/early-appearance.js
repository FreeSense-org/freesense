/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Classic script, loaded before the stylesheets: paints the signed-in account's look from the copy kept for this tab, so a
// reload never shows the wrong theme, accent, menu or width before the profile is read again. Only listed values are used.
(function () {
	const allowed = {
		mode: ['light', 'dark', 'auto'], accent: ['blue', 'teal', 'green', 'violet', 'amber'], density: ['compact'],
		nav: ['top', 'side'], topnav: ['fixed'], menuIcons: ['auto', 'icons'], pageWidth: ['wide', 'full']
	};
	try {
		const saved = JSON.parse(sessionStorage.getItem('freesense.appearance') || 'null');
		if (saved === null || typeof saved !== 'object') return;
		const root = document.documentElement;
		for (const name of Object.keys(allowed)) {
			if (typeof saved[name] === 'string' && allowed[name].includes(saved[name])) root.dataset[name] = saved[name];
		}
		const mode = root.dataset.mode;
		root.dataset.bsTheme = mode === 'light' || (mode === 'auto' && !matchMedia('(prefers-color-scheme: dark)').matches) ? 'light' : 'dark';
	} catch (error) {
		// No saved look: the defaults apply.
	}
}());
