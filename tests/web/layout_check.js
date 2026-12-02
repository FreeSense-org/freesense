// The layout rules of the 2.0 WebUI as one function: returns a list of {rule, where}. Used by test_layout_rules.py (fixture pages)
// and by the lab crawl. Tokens come from theme.css: --fs-block-gap between sibling blocks, 0.5rem minimum inset of text in a panel.
() => {
	const found = [];
	const content = document.querySelector('#content');
	if (!content) return found;
	const visible = element => element.getClientRects().length > 0 && !element.closest('[hidden], dialog:not([open])');
	const name = element => (element.id ? '#' + element.id : element.localName + (element.dataset ? Object.keys(element.dataset).slice(0, 1).map(key => '[data-' + key.replace(/[A-Z]/g, c => '-' + c.toLowerCase()) + ']').join('') : '') + (typeof element.className === 'string' && element.className ? '.' + element.className.split(' ')[0] : ''));
	const probe = document.createElement('div');
	probe.style.cssText = 'position:absolute;visibility:hidden;height:var(--fs-block-gap)';
	document.body.append(probe);
	const gap = probe.getBoundingClientRect().height;
	probe.remove();
	const block = '[data-form-panel], [data-card], [data-fs-record-panel], section, form, .account-form, [data-table-wrap], [data-fs-accordion], [data-accordion]';
	// 1. Equal vertical rhythm: sibling blocks of the page are one block gap apart.
	const children = [...content.children].filter(child => visible(child) && !child.matches('dialog'));
	const blocks = children.filter(child => child.matches(block));
	for (let index = 1; index < blocks.length; index++) {
		if (children.indexOf(blocks[index]) !== children.indexOf(blocks[index - 1]) + 1) continue; // something else sits between them
		const above = blocks[index - 1].getBoundingClientRect(), below = blocks[index].getBoundingClientRect();
		const between = below.top - above.bottom;
		if (Math.abs(between - gap) > 3 && between > -1) found.push({rule: 'uneven gap (' + Math.round(between) + 'px, want ' + Math.round(gap) + 'px)', where: name(blocks[index - 1]) + ' / ' + name(blocks[index])});
	}
	// 2. Controls of one toolbar row share a centre line.
	for (const bar of content.querySelectorAll('.fs-toolbar:not([data-pager])')) {
		if (!visible(bar)) continue;
		const controls = [...bar.querySelectorAll(':scope > :is(button, a, input, select, label, .fs-select, [data-search])')].filter(visible);
		const boxes = controls.map(control => control.getBoundingClientRect());
		if (boxes.length < 2) continue;
		const rows = new Set(boxes.map(box => Math.round(box.top / 10)));
		if (rows.size > 1) continue; // wrapped onto several rows (narrow screens)
		const centres = boxes.map(box => box.top + box.height / 2);
		if (Math.max(...centres) - Math.min(...centres) > 4) found.push({rule: 'toolbar controls not on one line', where: name(bar)});
	}
	// 3. Text never sits against the edge of its panel.
	for (const panel of content.querySelectorAll('[data-form-panel], [data-card], [data-fs-record-panel], .account-form')) {
		if (!visible(panel) || panel.closest('dialog')) continue;
		const left = panel.getBoundingClientRect().left;
		for (const text of panel.querySelectorAll(':scope > p, :scope > small, :scope > span, :scope > legend, :scope > div > p:first-child')) {
			if (!visible(text) || !text.textContent.trim() || text.closest('[data-table-wrap], summary, table')) continue;
			const range = document.createRange();
			range.selectNodeContents(text);
			if (range.getBoundingClientRect().left - left < 8) found.push({rule: 'text flush against the panel edge', where: name(panel) + ' > ' + name(text) + ' "' + text.textContent.trim().slice(0, 30) + '"'});
		}
	}
	// 4. Pills, chips and badges are the shared badge (.fs-badge, status pill, panel note), never a page's own.
	for (const item of content.querySelectorAll('[class*="badge"], [class*="chip"], [class*="pill"]')) {
		if (!visible(item) || item.matches('.fs-badge, [data-status-pill], [data-panel-note], [data-icon-chip], .fs-icon-btn') || item.closest('dialog')) continue;
		if (item.closest('[data-pill-tabs]')) continue;
		found.push({rule: 'custom pill or chip', where: name(item) + ' "' + item.textContent.trim().slice(0, 20) + '"'});
	}
	// 5. Every action control has an icon: a button or link-button shows one, and a row action is the icon-only button (with a name
	//    that includes the row). Text links in a sentence and the page menu are not actions.
	const skip = '.route-sort, [data-chip], [aria-pressed], [aria-expanded], [aria-haspopup], [aria-current], th, [data-rest-api-explorer], [role="tab"], [role="menuitem"], [role="option"], [role="combobox"], .fs-select, [data-tabs-more], [data-pill-tabs], [data-tabs], [data-page-tabs], [data-help-popover], summary, nav, .popover, [data-unstyled]';
	for (const control of content.querySelectorAll('button, a.btn, a.btn-solid, a.btn-outline, td a')) {
		if (!visible(control) || control.closest(skip) || control.closest('dialog')) continue;
		const text = control.textContent.trim();
		if (control.matches('a') && control.closest('td') === control.closest('tr')?.cells[0]) continue; // the row's name stays a link
		if (control.matches('td a') && !control.matches('.fs-icon-btn') && !/^(edit|delete|remove|copy|duplicate|enable|disable|view|download|review|reject|approve|move|test)/i.test(text)) continue;
		const hasIcon = control.querySelector(':scope > i, :scope > svg');
		if (!hasIcon) found.push({rule: 'action without an icon', where: name(control) + ' "' + (text || control.getAttribute('aria-label') || '').slice(0, 30) + '"'});
		else if (control.closest('td') && text && !control.closest('[data-form-actions]') && control.matches('button, a')) found.push({rule: 'row action shows text next to its icon', where: '"' + text.slice(0, 30) + '"'});
		if (control.matches('.fs-icon-btn') && !control.getAttribute('aria-label') && !text) found.push({rule: 'icon button without a name', where: name(control)});
		if (control.matches('.fs-icon-btn')) {
			const box = control.getBoundingClientRect();
			if (box.width < 31 || box.height < 31) found.push({rule: 'icon button smaller than 32px', where: Math.round(box.width) + 'x' + Math.round(box.height) + ' ' + (control.getAttribute('aria-label') || '').slice(0, 30)});
		}
	}
	// 6. The actions of one row sit in one line: edit first, delete (the danger action) last.
	for (const group of content.querySelectorAll('.fs-actions')) {
		if (!visible(group)) continue;
		const items = [...group.children].filter(visible);
		const tops = items.map(item => Math.round(item.getBoundingClientRect().top / 4));
		if (new Set(tops).size > 1) found.push({rule: 'row actions stacked', where: name(group.closest('tr') ?? group)});
		const isDanger = item => item.matches('[data-danger]') || Boolean(item.querySelector('[data-danger]'));
		const danger = items.findIndex(isDanger);
		if (danger >= 0 && items.slice(danger).some(item => !isDanger(item))) found.push({rule: 'delete is not the last action of its row', where: name(group.closest('tr') ?? group)});
	}
	// 7. The form row (theme.css section 7): help and notes sit in the control column, their left edge the control's, close under it.
	if (innerWidth >= 900) {
		for (const row of content.querySelectorAll('[data-form-panel] [data-field]:not([data-switch])')) {
			if (!visible(row) || row.closest('dialog, [data-repeat]')) continue;
			const control = [...row.children].find(child => child.matches('input:not([type=checkbox]):not([type=radio]), select, .fs-select, [data-inline-controls], [data-input-group], textarea') && visible(child));
			if (!control) continue;
			const box = control.getBoundingClientRect();
			for (const help of row.querySelectorAll(':scope > .form-text, :scope > [data-note]')) {
				if (!visible(help)) continue;
				const edge = help.getBoundingClientRect();
				if (Math.abs(edge.left - box.left) > 1.5) found.push({rule: 'help not aligned with its control', where: name(row) + ' "' + help.textContent.trim().slice(0, 30) + '"'});
				if (help.previousElementSibling === control && edge.top - box.bottom > 10) found.push({rule: 'help too far under its control (' + Math.round(edge.top - box.bottom) + 'px)', where: name(row)});
			}
		}
		for (const orphan of content.querySelectorAll('[data-form-panel] > :is(.form-text, [data-note])')) {
			if (!visible(orphan) || orphan.closest('dialog')) continue;
			let before = orphan.previousElementSibling;
			while (before && before.matches('.form-text, [data-note]')) before = before.previousElementSibling;
			const control = before?.matches('[data-field]:not([data-switch])') ? [...before.children].find(child => child.matches('input, select, .fs-select, [data-inline-controls], [data-input-group]') && visible(child)) : null;
			if (!control) continue;
			const range = document.createRange();
			range.selectNodeContents(orphan);
			const text = [...range.getClientRects()].find(rect => rect.width > 0);
			const icon = getComputedStyle(orphan, '::before').content !== 'none' ? 0 : 0;
			if (text && Math.abs(text.left - control.getBoundingClientRect().left) > 22 && Math.abs(orphan.getBoundingClientRect().left + parseFloat(getComputedStyle(orphan).paddingLeft) - control.getBoundingClientRect().left) > 1.5) {
				found.push({rule: 'note outside the control column', where: name(orphan) + ' "' + orphan.textContent.trim().slice(0, 30) + '"'});
			}
		}
	}
	return found;
}
