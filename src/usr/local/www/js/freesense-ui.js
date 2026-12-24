/*
 * freesense-ui.js
 *
 * part of FreeSense (https://www.freesense.org)
 * Copyright (c) 2026 The FreeSense Project
 * All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * WebUI component behavior (docs/webui/03-components.md). Progressive
 * enhancement only: every page works without this file.
 *
 *   fsConfirm()        shared confirmation modal (#fs-confirm in foot.inc)
 *   [data-fs-confirm]  buttons / anchors that confirm before acting
 *   .fs-tabs           tabs that do not fit move into a "More" menu
 *   .fs-table          search, filters, paging, count, no-results row, bulk selection
 *                      (FreeSenseUI.initTables(root) for lists loaded later)
 *   [data-fs-copy]     copy an element's text to the clipboard
 */

(function () {
	"use strict";

	/* translated strings from foot.inc (data-fs-i18n on this script tag) */
	var I18N = {};
	try {
		I18N = JSON.parse((document.currentScript && document.currentScript.getAttribute('data-fs-i18n')) || '{}');
	} catch (e) {
		I18N = {};
	}

	function fmt(format, values) {
		var i = 0;
		return String(format || '').replace(/%(?:(\d+)\$)?s/g, function (m, pos) {
			var v = pos ? values[parseInt(pos, 10) - 1] : values[i++];
			return (v === undefined) ? '' : String(v);
		});
	}

	/* ------------------------------------------------------------ confirm modal */

	/*
	 * fsConfirm({title, detail, action, returnFocus}) -> Promise<boolean>
	 * Cancel is the default (focused) button; Esc and the backdrop cancel.
	 */
	window.fsConfirm = function (opts) {
		opts = opts || {};
		var el = document.getElementById('fs-confirm');

		if (!el || !window.bootstrap || !window.bootstrap.Modal) {
			return Promise.resolve(window.confirm(opts.title || ''));
		}

		var title = el.querySelector('.modal-title');
		var detail = el.querySelector('.fs-confirm-detail');
		var ok = el.querySelector('[data-fs-confirm-ok]');
		var cancel = el.querySelector('.modal-footer [data-bs-dismiss="modal"]');

		title.textContent = opts.title || '';
		detail.textContent = opts.detail || '';
		detail.hidden = !opts.detail;
		ok.textContent = opts.action || ok.getAttribute('data-default-label');

		return new Promise(function (resolve) {
			var confirmed = false;
			var shown = false;
			var escPending = false;
			var modal = window.bootstrap.Modal.getOrCreateInstance(el);

			function onOk() {
				confirmed = true;
				modal.hide();
			}
			function onShown() {
				shown = true;
				if (escPending) {
					modal.hide();
					return;
				}
				cancel.focus();
			}
			/*
			 * Esc cancels from the moment the dialog opens. Bootstrap only
			 * listens on the modal itself and ignores keys during the fade-in,
			 * while focus is still on the trigger; listen on the document
			 * (capture) instead, and stop the key here so an underlying modal
			 * or list search does not react to it as well.
			 */
			function onKey(e) {
				if (e.key !== 'Escape' && e.key !== 'Esc') {
					return;
				}
				e.preventDefault();
				e.stopPropagation();
				if (confirmed) {
					return;    // already closing after Confirm
				}
				if (shown) {
					modal.hide();
				} else {
					escPending = true;
				}
			}
			function onHidden() {
				ok.removeEventListener('click', onOk);
				el.removeEventListener('shown.bs.modal', onShown);
				el.removeEventListener('hidden.bs.modal', onHidden);
				document.removeEventListener('keydown', onKey, true);
				if (opts.returnFocus && opts.returnFocus.focus) {
					opts.returnFocus.focus();
				}
				resolve(confirmed);
			}

			ok.addEventListener('click', onOk);
			el.addEventListener('shown.bs.modal', onShown);
			el.addEventListener('hidden.bs.modal', onHidden);
			document.addEventListener('keydown', onKey, true);
			modal.show();
		});
	};

	/*
	 * Buttons (and plain links) with data-fs-confirm ask first. Runs in the
	 * capture phase so no other click handler sees an unconfirmed click.
	 * usepost anchors are confirmed by interceptGET() in FreeSenseHelpers.js.
	 */
	document.addEventListener('click', function (e) {
		var el = e.target.closest ? e.target.closest('[data-fs-confirm], [data-fs-confirm-legacy]') : null;

		if (!el || el.hasAttribute('usepost') || el.disabled) {
			return;
		}
		if (el.getAttribute('data-fs-confirmed') === '1') {
			el.removeAttribute('data-fs-confirmed');
			return;
		}

		e.preventDefault();
		e.stopImmediatePropagation();

		var legacy = !el.hasAttribute('data-fs-confirm');
		var words = (el.getAttribute('title') || el.textContent || el.value || '').trim();

		window.fsConfirm({
			title: legacy ? 'Are you sure you wish to ' + words.toLowerCase() + '?' : el.getAttribute('data-fs-confirm'),
			detail: el.getAttribute('data-fs-confirm-detail'),
			action: el.getAttribute('data-fs-confirm-action') || (el.textContent || '').trim() || (legacy ? words : '') || null,
			returnFocus: el.closest('a, button') || el
		}).then(function (yes) {
			if (!yes) {
				return;
			}
			if (!legacy && el.tagName === 'A' && el.href) {
				window.location.href = el.href;
				return;
			}
			el.setAttribute('data-fs-confirmed', '1');
			el.click();
		});
	}, true);

	/*
	 * A saved setting needs a reboot: offer it now. message is plain text,
	 * translated by the page.
	 */
	window.fsRebootPrompt = function (message) {
		window.fsConfirm({
			title: I18N.rebootTitle || 'Reboot now?',
			detail: message,
			action: I18N.rebootAction || 'Reboot now'
		}).then(function (yes) {
			if (yes) {
				window.postSubmit({rebootmode: 'reboot', Submit: 'Yes'}, 'diag_reboot.php');
			}
		});
	};

	/*
	 * Submit buttons with data-fs-busy show a spinner and mark the form busy
	 * while the request runs (Tool pages). The button stays enabled so its
	 * name/value is still posted; a second submit is ignored.
	 */
	document.addEventListener('submit', function (e) {
		var btn = e.submitter;
		var form = e.target;

		if (!btn || !btn.hasAttribute('data-fs-busy')) {
			return;
		}
		if (form.getAttribute('aria-busy') === 'true') {
			e.preventDefault();
			return;
		}
		form.setAttribute('aria-busy', 'true');
		var icon = btn.querySelector('i');
		if (icon) {
			icon.setAttribute('data-fs-icon', icon.className);
			icon.className = 'fa-solid fa-spinner fa-spin icon-embed-btn';
		}
	});

	// restored from the back/forward cache: clear the busy state
	window.addEventListener('pageshow', function (e) {
		if (!e.persisted) {
			return;
		}
		document.querySelectorAll('form[aria-busy="true"]').forEach(function (f) {
			f.removeAttribute('aria-busy');
		});
		document.querySelectorAll('i[data-fs-icon]').forEach(function (i) {
			i.className = i.getAttribute('data-fs-icon');
			i.removeAttribute('data-fs-icon');
		});
	});

	/*
	 * Modal forms (fs_modal_form_begin/end): a trigger with data-fs-modal="#id"
	 * opens the modal, pre-fills fields from data-fs-fill (JSON, by field name)
	 * and can set the title with data-fs-modal-title. Fields not named in
	 * data-fs-fill are reset, so a modal never shows the previous row's values.
	 */
	function openModalForm(modal, trigger) {

		var form = modal.querySelector('form');
		var fill = {};
		try {
			fill = JSON.parse(trigger.getAttribute('data-fs-fill') || '{}');
		} catch (err) {
			fill = {};
		}
		if (form) {
			form.reset();
			Object.keys(fill).forEach(function (name) {
				/* namedItem: a field called "length" or "item" must not hit the collection itself */
				var field = form.elements.namedItem(name);
				if (Array.isArray(fill[name])) {
					/* a list: checkboxes sharing the name, or a multiple select */
					var want = fill[name].map(String);
					if (field && field.tagName === 'SELECT') {
						Array.prototype.forEach.call(field.options, function (o) {
							o.selected = want.indexOf(o.value) !== -1;
						});
						field.dispatchEvent(new Event('change', {bubbles: true}));
					} else if (field) {
						Array.prototype.forEach.call(field.length !== undefined ? field : [field], function (f) {
							f.checked = want.indexOf(f.value) !== -1;
						});
					}
				} else if (field && field.type === 'checkbox') {
					field.checked = !!fill[name];
				} else if (field) {
					field.value = fill[name];
				}
			});
		}
		/* a step-by-step guide in the modal starts at its first (or chosen) step */
		modal.querySelectorAll('[data-fs-steps]').forEach(function (s) {
			if (s._fsSteps) {
				s._fsSteps.reset();
			}
		});
		var title = trigger.getAttribute('data-fs-modal-title');
		var titleEl = modal.querySelector('.modal-title');
		if (title && titleEl) {
			if (!titleEl.hasAttribute('data-fs-default-title')) {
				titleEl.setAttribute('data-fs-default-title', titleEl.textContent);
			}
			titleEl.textContent = title;
		} else if (titleEl && titleEl.hasAttribute('data-fs-default-title')) {
			titleEl.textContent = titleEl.getAttribute('data-fs-default-title');
		}

		modal.addEventListener('shown.bs.modal', function onShown() {
			modal.removeEventListener('shown.bs.modal', onShown);
			var first = modal.querySelector('.modal-body input:not([type=hidden]):not([readonly]), .modal-body select, .modal-body textarea');
			if (first) {
				first.focus();
				if (first.select && first.type === 'text') {
					first.select();
				}
			}
		});
		window.bootstrap.Modal.getOrCreateInstance(modal).show();
	}

	document.addEventListener('click', function (e) {
		var trigger = e.target.closest ? e.target.closest('[data-fs-modal]') : null;
		if (!trigger || !window.bootstrap || !window.bootstrap.Modal) {
			return;
		}
		var modal = document.querySelector(trigger.getAttribute('data-fs-modal'));
		if (!modal) {
			return;
		}
		e.preventDefault();
		openModalForm(modal, trigger);
	});

	/* fs_modal_form_begin(..., $reopen): reopen with the posted values after a failed save */
	function reopenModalForm() {
		var modal = document.querySelector('.fs-modal-form[data-fs-open]');
		if (modal && window.bootstrap && window.bootstrap.Modal) {
			openModalForm(modal, modal);
		}
	}
	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', reopenModalForm);
	} else {
		setTimeout(reopenModalForm, 0);
	}

	/* ------------------------------------------------------- step-by-step guides */

	/*
	 * A guide in one form (fs_steps_begin): one step at a time with Back and
	 * Next. Next checks the step's own fields first; the submit buttons
	 * (data-fs-step-submit, or the modal footer's) show on the last step only.
	 * A done step in the stepper can be clicked to go back to it.
	 */
	function initSteps(root) {
		var panels = Array.prototype.slice.call(root.querySelectorAll('[data-fs-step]'));
		if (!panels.length) {
			return;
		}
		var T = {};
		try {
			T = JSON.parse(root.getAttribute('data-strings') || '{}');
		} catch (err) {
			T = {};
		}
		var form = root.closest('form');
		var footer = root.closest('.modal-content') ? root.closest('.modal-content').querySelector('.modal-footer') : null;
		var nav = footer || root.querySelector('[data-fs-step-nav]');
		var submits = form ? form.querySelectorAll('[data-fs-step-submit]' + (footer ? ', .modal-footer [type=submit]' : '')) : [];
		var items = root.querySelectorAll('.fs-stepper [data-step]');
		var back = document.createElement('button');
		back.type = 'button';
		back.className = 'btn btn-outline-secondary fs-step-back';
		back.innerHTML = '<i class="fa-solid fa-arrow-left icon-embed-btn" aria-hidden="true"></i>';
		back.appendChild(document.createTextNode(T.back || 'Back'));
		var next = document.createElement('button');
		next.type = 'button';
		next.className = 'btn btn-primary';
		next.appendChild(document.createTextNode(T.next || 'Next'));
		next.insertAdjacentHTML('beforeend', '<i class="fa-solid fa-arrow-right ms-2" aria-hidden="true"></i>');
		if (nav) {
			nav.insertBefore(next, footer ? nav.querySelector('[type=submit]') : null);
			nav.insertBefore(back, next);
			/* On a page the last step's button joins Back in the same row (it is in the same form). */
			if (!footer) {
				Array.prototype.forEach.call(submits, function (b) {
					if (!nav.contains(b)) {
						nav.appendChild(b);
					}
				});
			}
		}
		var cur = 0;

		function show(i, focus) {
			cur = Math.max(0, Math.min(panels.length - 1, i));
			panels.forEach(function (p, j) {
				p.hidden = (j !== cur);
			});
			var key = panels[cur].getAttribute('data-fs-step');
			var seen = false;
			Array.prototype.forEach.call(items, function (li) {
				var k = li.getAttribute('data-step');
				var state = (k === key) ? 'current' : (seen ? 'todo' : 'done');
				if (k === key) {
					seen = true;
				}
				li.className = 'fs-step is-' + state;
				if (state === 'current') {
					li.setAttribute('aria-current', 'step');
				} else {
					li.removeAttribute('aria-current');
				}
				var num = li.querySelector('.fs-step-num');
				num.innerHTML = (state === 'done') ? '<i class="fa-solid fa-check"></i>' : String(Array.prototype.indexOf.call(items, li) + 1);
				var st = li.querySelector('[data-step-status]');
				if (st) {
					st.textContent = ' (' + (T[state] || state) + ')';
				}
			});
			back.hidden = (cur === 0);
			next.hidden = (cur === panels.length - 1);
			Array.prototype.forEach.call(submits, function (b) {
				b.hidden = (cur !== panels.length - 1);
			});
			if (focus) {
				var title = panels[cur].querySelector('.fs-step-title');
				if (title) {
					title.focus();
				}
			}
		}

		function valid() {
			var fields = panels[cur].querySelectorAll('input, select, textarea');
			for (var k = 0; k < fields.length; k++) {
				if (!fields[k].disabled && !fields[k].checkValidity()) {
					fields[k].reportValidity();
					return false;
				}
			}
			var ev = new CustomEvent('fs:step-next', {bubbles: true, cancelable: true, detail: {step: panels[cur].getAttribute('data-fs-step')}});
			return root.dispatchEvent(ev);
		}

		next.addEventListener('click', function () {
			if (valid()) {
				show(cur + 1, true);
			}
		});
		back.addEventListener('click', function () {
			show(cur - 1, true);
		});
		Array.prototype.forEach.call(items, function (li, j) {
			li.addEventListener('click', function () {
				if (li.classList.contains('is-done')) {
					show(j, true);
				}
			});
		});
		/* Enter in a field moves on, it does not submit half a guide. */
		root.addEventListener('keydown', function (e) {
			if (e.key === 'Enter' && e.target.tagName === 'INPUT' && cur < panels.length - 1) {
				e.preventDefault();
				next.click();
			}
		});

		function reset() {
			var start = root.getAttribute('data-fs-steps-start');
			var at = panels.findIndex(function (p) { return p.getAttribute('data-fs-step') === start; });
			show(at < 0 ? 0 : at, false);
		}
		root._fsSteps = {show: show, reset: reset};
		reset();
	}

	/* --------------------------------------------------------------------- tabs */

	function layoutTabs(nav) {
		var ul = nav.querySelector(':scope > ul');
		if (!ul) {
			return;
		}

		// restore any tabs moved into "More" by a previous layout
		var more = ul.querySelector(':scope > li.fs-tabs-more');
		if (more) {
			more.querySelectorAll('.dropdown-menu > li').forEach(function (li) {
				var a = li.querySelector('a');
				a.classList.remove('dropdown-item', 'active');
				li.classList.remove('fs-moved');
				ul.insertBefore(li, more);
			});
			more.remove();
		}
		nav.classList.remove('fs-tabs--measured');

		if (ul.scrollWidth <= ul.clientWidth + 1) {
			return;
		}

		more = document.createElement('li');
		more.className = 'dropdown fs-tabs-more';
		more.setAttribute('role', 'presentation');
		more.innerHTML = '<a href="#" class="dropdown-toggle" data-bs-toggle="dropdown" role="button" aria-expanded="false"></a>' +
		    '<ul class="dropdown-menu dropdown-menu-end"></ul>';
		more.firstChild.textContent = nav.getAttribute('data-fs-more-label') || 'More';
		ul.appendChild(more);
		nav.classList.add('fs-tabs--measured');

		var menu = more.querySelector('.dropdown-menu');
		var items = Array.prototype.slice.call(ul.querySelectorAll(':scope > li:not(.fs-tabs-more)'));

		var overflows = function () {
			return more.getBoundingClientRect().right > ul.getBoundingClientRect().right + 1;
		};

		// move tabs from the end into "More" until the bar fits; the active tab stays visible
		for (var i = items.length - 1; i >= 0 && overflows(); i--) {
			if (items[i].classList.contains('active')) {
				continue;
			}
			var a = items[i].querySelector('a');
			a.classList.add('dropdown-item');
			items[i].classList.add('fs-moved');
			menu.insertBefore(items[i], menu.firstChild);
		}
		more.classList.toggle('fs-has-active', !!menu.querySelector('li.active'));
		if (!menu.children.length) {
			more.remove();
			nav.classList.remove('fs-tabs--measured');
		}
	}

	/* --------------------------------------------------------------- data table */

	function FsTable(root) {
		this.root = root;
		this.table = root.querySelector('table');
		this.toolbar = root.querySelector('.fs-toolbar');
		this.search = root.querySelector('[data-fs-search-input]');
		this.filters = Array.prototype.slice.call(root.querySelectorAll('[data-fs-filter]'));
		this.countEl = root.querySelector('[data-fs-count]');
		this.selAll = root.querySelector('[data-fs-select-all]');
		this.selCount = root.querySelector('[data-fs-selected-count]');

		if (!this.table) {
			return;
		}

		var head = this.table.tHead ? this.table.tHead.rows[this.table.tHead.rows.length - 1] : null;
		this.columns = head ? head.cells.length : 1;
		this.searchCols = [];
		if (head) {
			for (var i = 0; i < head.cells.length; i++) {
				if (head.cells[i].hasAttribute('data-fs-search')) {
					this.searchCols.push(i);
				}
			}
		}

		var self = this;
		var timer = null;
		var params = new URLSearchParams(window.location.search);

		/* the first list of a page has the plain parameter names, later ones a number (q, q-2) */
		var n = Array.prototype.indexOf.call(document.querySelectorAll('.fs-table'), root);
		this.suffix = (n > 0) ? '-' + (n + 1) : '';
		this.size = PAGE_SIZES.indexOf(parseInt(params.get('rows' + this.suffix), 10)) !== -1 ?
		    parseInt(params.get('rows' + this.suffix), 10) : PAGE_SIZES[0];
		this.page = Math.max(1, parseInt(params.get('p' + this.suffix), 10) || 1);

		if (this.search) {
			var q = params.get('q' + this.suffix);
			if (q) {
				this.search.value = q;
			}
			var last = this.search.value;
			this.search.addEventListener('input', function () {
				clearTimeout(timer);
				timer = setTimeout(function () {
					/* a page that added rows asks for a recount with the same term: stay where we are */
					if (self.search.value !== last) {
						last = self.search.value;
						self.page = 1;
					}
					self.apply(true);
				}, 150);
			});
			this.search.addEventListener('keydown', function (e) {
				if (e.key === 'Escape' && self.search.value !== '') {
					e.preventDefault();
					self.search.value = '';
					self.page = 1;
					self.apply(true);
				}
			});
		}
		this.filters.forEach(function (sel) {
			var v = params.get('f_' + sel.getAttribute('data-fs-filter') + self.suffix);
			if (v !== null && Array.prototype.some.call(sel.options, function (o) { return o.value === v; })) {
				sel.value = v;
			}
			sel.addEventListener('change', function () {
				self.page = 1;
				self.apply(true);
			});
		});

		if (this.selAll) {
			this.selAll.addEventListener('change', function () {
				self.rows().forEach(function (tr) {
					var cb = tr.querySelector('[data-fs-select]');
					if (cb && !tr.hidden && !cb.disabled) {
						cb.checked = self.selAll.checked;
					}
				});
				self.updateSelection();
			});
		}
		root.addEventListener('change', function (e) {
			if (e.target.matches && e.target.matches('[data-fs-select]')) {
				self.updateSelection();
			}
		});
		var clear = root.querySelector('[data-fs-clear-selection]');
		if (clear) {
			clear.addEventListener('click', function () {
				self.rows().forEach(function (tr) {
					var cb = tr.querySelector('[data-fs-select]');
					if (cb) {
						cb.checked = false;
					}
				});
				self.updateSelection();
			});
		}

		if (this.selAll) {
			this.selAllLabel = this.selAll.getAttribute('aria-label') || '';
		}
		this.apply(false);
		this.watchRows();
		/* sorting moves the rows: show the first page of the new order */
		this.table.addEventListener('Sortable.sorted', function () {
			self.page = 1;
			self.apply(true);
		});
		/* pages set up dragging in their own ready handlers, after this */
		window.addEventListener('load', function () {
			if (self.pager && !self.canPage()) {
				self.apply(false);
			}
		});
	}

	var PAGE_SIZES = [50, 100, 250, 0];    // 0 = all rows

	/*
	 * Lists whose order is edited (drag, "move here") always show every row, as
	 * does a table marked data-fs-paging="off".
	 */
	FsTable.prototype.canPage = function () {
		return !this.isOrdered() && this.root.getAttribute('data-fs-paging') !== 'off' &&
		    this.table.getAttribute('data-fs-paging') !== 'off';
	};

	FsTable.prototype.isOrdered = function () {
		return this.table.hasAttribute('data-fs-rowselect') ||
		    !!this.table.querySelector(':scope > tbody.user-entries, :scope > tbody.ui-sortable');
	};

	/* Rows that a page adds, removes or replaces (live refresh) are filtered and paged again. */
	FsTable.prototype.watchRows = function () {
		var self = this;
		var observer = new MutationObserver(function (records) {
			if (records.some(function (r) { return r.target === self.table; })) {
				observe();
			}
			if (!self.isOrdered()) {
				self.apply(false);
			}
		});
		function observe() {
			observer.disconnect();
			observer.observe(self.table, {childList: true});
			Array.prototype.forEach.call(self.table.tBodies, function (tb) {
				observer.observe(tb, {childList: true});
			});
		}
		observe();
	};

	/* Show the page a row is on, e.g. for a field the browser refuses to submit. */
	FsTable.prototype.reveal = function (tr) {
		if (!this.matches(tr, this.criteria())) {
			if (this.search) {
				this.search.value = '';
			}
			this.filters.forEach(function (s) {
				s.value = '';
			});
		}
		var criteria = this.criteria();
		var self = this;
		var at = this.rows().filter(function (r) { return self.matches(r, criteria); }).indexOf(tr);
		if (at !== -1 && this.size) {
			this.page = Math.floor(at / this.size) + 1;
		}
		this.apply(true);
	};

	FsTable.prototype.rows = function () {
		var out = [];
		Array.prototype.forEach.call(this.table.tBodies, function (tb) {
			Array.prototype.forEach.call(tb.rows, function (tr) {
				// rule separators (filter.inc display_separator) are static like data-fs-static rows
				if (!tr.classList.contains('fs-empty') && !tr.classList.contains('separator') &&
				    !tr.hasAttribute('data-fs-static')) {
					out.push(tr);
				}
			});
		});
		return out;
	};

	FsTable.prototype.rowText = function (tr) {
		if (tr._fsText === undefined) {
			var cells = tr.cells;
			var parts = [];
			var cols = this.searchCols;
			for (var i = 0; i < cells.length; i++) {
				if (!cols.length || cols.indexOf(i) !== -1) {
					parts.push(cells[i].textContent);
				}
			}
			tr._fsText = parts.join(' ').replace(/\s+/g, ' ').toLowerCase();
		}
		return tr._fsText;
	};

	FsTable.prototype.criteria = function () {
		return {
			q: this.search ? this.search.value.trim().toLowerCase() : '',
			active: this.filters.filter(function (s) {
				return s.value !== '';
			})
		};
	};

	FsTable.prototype.matches = function (tr, criteria) {
		var ok = (criteria.q === '') || (this.rowText(tr).indexOf(criteria.q) !== -1);
		for (var i = 0; ok && i < criteria.active.length; i++) {
			ok = (tr.getAttribute('data-fs-filter-' + criteria.active[i].getAttribute('data-fs-filter')) === criteria.active[i].value);
		}
		return ok;
	};

	FsTable.prototype.apply = function (updateUrl) {
		var self = this;
		var criteria = this.criteria();
		var q = criteria.q;
		var rows = this.rows();
		var matching = rows.filter(function (tr) {
			return self.matches(tr, criteria);
		});
		var shown = matching.length;
		var paged = this.canPage() && shown > PAGE_SIZES[0];
		var size = paged ? this.size : 0;
		var pages = size ? Math.ceil(shown / size) : 1;

		this.page = Math.min(this.page, pages);
		var visible = new Set(size ? matching.slice((this.page - 1) * size, this.page * size) : matching);
		var cleared = false;

		rows.forEach(function (tr) {
			var hide = !visible.has(tr);
			if (tr.hidden !== hide) {
				tr.hidden = hide;
			}
			if (!hide) {
				return;
			}
			/* a row that is not on screen is never selected: Delete must not reach it */
			var cb = tr.querySelector('[data-fs-select], input[type=checkbox][name="rule[]"]');
			if (cb && cb.checked) {
				cb.checked = false;
				tr.classList.remove('active');
				cleared = true;
			}
		});
		if (cleared && this.table.hasAttribute('data-fs-rowselect') && window.buttonsmode) {
			window.buttonsmode('frc', ['del_x', 'toggle_x', 'copy_x']);    // the rule lists' own buttons
		}
		this.updatePager(paged, pages, shown);

		var filtered = (q !== '') || criteria.active.length > 0;
		var tb = this.toolbar;

		if (this.countEl && rows.length) {
			this.countEl.textContent = filtered
			    ? fmt(tb.getAttribute('data-fs-count-format'), [shown, rows.length])
			    : fmt(tb.getAttribute((rows.length === 1) ? 'data-fs-total-format-one' : 'data-fs-total-format'), [rows.length]);
		}

		var nr = this.table.querySelector('tr.fs-noresults');
		if (filtered && rows.length && !shown) {
			if (!nr) {
				nr = document.createElement('tr');
				nr.className = 'fs-empty fs-noresults';
				nr.innerHTML = '<td><span class="fs-empty-message"></span><button type="button" class="btn btn-sm btn-outline-secondary"></button></td>';
				nr.firstChild.colSpan = this.columns;
				nr.querySelector('button').addEventListener('click', function () {
					if (self.search) {
						self.search.value = '';
					}
					self.filters.forEach(function (s) {
						s.value = '';
					});
					self.page = 1;
					self.apply(true);
					if (self.search) {
						self.search.focus();
					}
				});
				this.table.tBodies[this.table.tBodies.length - 1].appendChild(nr);
			}
			nr.querySelector('.fs-empty-message').textContent = (q !== '')
			    ? fmt(tb.getAttribute('data-fs-noresults'), [this.search.value.trim()])
			    : tb.getAttribute('data-fs-noresults-filtered');
			nr.querySelector('button').textContent = tb.getAttribute('data-fs-clear-label');
		} else if (nr) {
			nr.remove();
		}

		if (updateUrl && window.history.replaceState) {
			var url = new URL(window.location.href);
			var keep = function (name, value) {
				if (value === '') {
					url.searchParams.delete(name + self.suffix);
				} else {
					url.searchParams.set(name + self.suffix, value);
				}
			};
			if (this.search) {
				keep('q', this.search.value.trim());
			}
			this.filters.forEach(function (s) {
				keep('f_' + s.getAttribute('data-fs-filter'), s.value);
			});
			keep('p', this.page > 1 ? String(this.page) : '');
			keep('rows', this.size !== PAGE_SIZES[0] ? String(this.size) : '');
			window.history.replaceState(window.history.state, '', url.toString());
		}

		this.updateSelection();
	};

	/* The pager under a long list; its controls have no name, so a form around the list does not post them. */
	FsTable.prototype.buildPager = function () {
		var self = this;
		var el = document.createElement('nav');
		el.className = 'fs-pager';
		el.setAttribute('aria-label', I18N.pagerLabel || 'Pages');

		var label = document.createElement('label');
		label.className = 'fs-pager-size';
		label.appendChild(document.createTextNode((I18N.pagerRows || 'Rows per page') + ' '));
		var size = document.createElement('select');
		size.className = 'form-select form-select-sm';
		PAGE_SIZES.forEach(function (n) {
			size.appendChild(new Option(n ? String(n) : (I18N.pagerAll || 'All'), String(n)));
		});
		size.addEventListener('change', function (e) {
			e.stopPropagation();
			self.size = parseInt(size.value, 10);
			self.page = 1;
			self.apply(true);
		});
		label.appendChild(size);
		el.appendChild(label);

		var range = document.createElement('span');
		range.className = 'fs-pager-range';
		range.setAttribute('aria-live', 'polite');
		el.appendChild(range);

		function step(icon, text, by) {
			var btn = document.createElement('button');
			btn.type = 'button';
			btn.className = 'btn btn-sm btn-outline-secondary';
			btn.title = text;
			btn.setAttribute('aria-label', text);
			btn.innerHTML = '<i class="fa-solid ' + icon + '" aria-hidden="true"></i>';
			/* aria-disabled, not disabled: the button keeps the focus on the first and last page */
			btn.addEventListener('click', function () {
				if (btn.getAttribute('aria-disabled') === 'true') {
					return;
				}
				self.page += by;
				self.apply(true);
				if (self.root.getBoundingClientRect().top < 0) {
					self.root.scrollIntoView({block: 'start'});
				}
			});
			el.appendChild(btn);
			return btn;
		}
		this.pager = {
			el: el, size: size, range: range,
			prev: step('fa-chevron-left', I18N.pagerPrev || 'Previous page', -1),
			next: step('fa-chevron-right', I18N.pagerNext || 'Next page', 1)
		};

		/* below the part of the card that holds the table */
		var part = this.table;
		while (part.parentNode && part.parentNode !== this.root) {
			part = part.parentNode;
		}
		this.root.insertBefore(el, part.nextSibling);
	};

	FsTable.prototype.updatePager = function (paged, pages, shown) {
		if (paged && !this.pager) {
			this.buildPager();
		}
		if (this.selAll) {
			this.selAll.setAttribute('aria-label', (pages > 1) ? (I18N.selectPage || 'Select all on this page') : this.selAllLabel);
			this.selAll.title = (pages > 1) ? this.selAll.getAttribute('aria-label') : '';
		}
		if (!this.pager) {
			return;
		}
		this.pager.el.hidden = !paged;
		if (!paged) {
			return;
		}
		var from = this.size ? (this.page - 1) * this.size + 1 : 1;
		var to = this.size ? Math.min(shown, this.page * this.size) : shown;
		var text = fmt(I18N.pagerRange || '%1$s–%2$s of %3$s', [from, to, shown]);
		if (this.pager.range.textContent !== text) {
			this.pager.range.textContent = text;
		}
		this.pager.size.value = String(this.size);
		this.pager.prev.setAttribute('aria-disabled', this.page <= 1 ? 'true' : 'false');
		this.pager.next.setAttribute('aria-disabled', this.page >= pages ? 'true' : 'false');
	};

	FsTable.prototype.updateSelection = function () {
		var visible = 0;
		var checked = 0;

		this.rows().forEach(function (tr) {
			var cb = tr.querySelector('[data-fs-select]');
			if (!cb) {
				return;
			}
			tr.classList.toggle('fs-selected', cb.checked);
			if (!tr.hidden) {
				visible++;
				checked += cb.checked ? 1 : 0;
			}
		});

		if (this.selAll) {
			this.selAll.checked = (visible > 0) && (checked === visible);
			this.selAll.indeterminate = (checked > 0) && (checked < visible);
		}
		this.root.classList.toggle('fs-has-selection', checked > 0);
		if (this.selCount && this.toolbar) {
			this.selCount.textContent = fmt(this.toolbar.getAttribute('data-fs-selected-format'), [checked]);
		}
	};

	/* --------------------------------------------------------------- navigation */

	function filterMegamenu(input) {
		var menu = input.closest('.fs-megamenu');
		var q = input.value.trim().toLowerCase();
		var any = false;

		menu.querySelectorAll('.fs-megamenu-group').forEach(function (group) {
			var shown = 0;
			group.querySelectorAll('li').forEach(function (li) {
				var ok = (q === '') || (li.textContent.toLowerCase().indexOf(q) !== -1);
				li.hidden = !ok;
				shown += ok ? 1 : 0;
			});
			group.hidden = (shown === 0);
			any = any || (shown > 0);
		});
		var empty = menu.querySelector('.fs-megamenu-empty');
		if (empty) {
			empty.hidden = any;
		}
	}

	/*
	 * A top bar menu opens centered under its name, but never past the edges of
	 * the page: the menus at either end line up with the content below them.
	 */
	function placeMenu(toggle, menu) {
		menu.style.left = '';
		menu.style.right = '';
		if (window.innerWidth < 992 || document.body.classList.contains('fs-nav-side')) {
			return;
		}
		var row = toggle.closest('.fs-page').querySelector('.fs-topbar-row').getBoundingClientRect();
		var name = toggle.getBoundingClientRect();
		var width = menu.offsetWidth;
		var left = name.left + (name.width - width) / 2;
		left = Math.max(row.left, Math.min(left, row.right - width));
		// a panel wider than the page stays inside the window
		left = Math.max(8, Math.min(left, document.documentElement.clientWidth - width - 8));
		menu.style.left = Math.round(left - menu.offsetParent.getBoundingClientRect().left) + 'px';
		menu.style.right = 'auto';
	}

	function initNavigation() {
		document.addEventListener('input', function (e) {
			if (e.target.matches && e.target.matches('[data-fs-menu-filter]')) {
				filterMegamenu(e.target);
			}
		});

		// Enter in the filter opens the first visible item
		document.addEventListener('keydown', function (e) {
			if (e.key !== 'Enter' || !e.target.matches || !e.target.matches('[data-fs-menu-filter]')) {
				return;
			}
			var first = e.target.closest('.fs-megamenu').querySelector('.fs-megamenu-group:not([hidden]) li:not([hidden]) a');
			if (first) {
				e.preventDefault();
				first.click();
			}
		});

		document.addEventListener('shown.bs.dropdown', function (e) {
			var menu = e.target.nextElementSibling;
			if (menu && e.target.closest('.fs-topbar-menu')) {
				placeMenu(e.target, menu);
			}
			if (!menu || !menu.classList.contains('fs-megamenu')) {
				return;
			}
			var input = menu.querySelector('[data-fs-menu-filter]');
			if (input && window.matchMedia('(pointer: fine)').matches) {
				input.focus();
			}
		});

		document.addEventListener('hidden.bs.dropdown', function (e) {
			var input = e.target.nextElementSibling ? e.target.nextElementSibling.querySelector('[data-fs-menu-filter]') : null;
			if (input && input.value !== '') {
				input.value = '';
				filterMegamenu(input);
			}
		});
	}

	/* command palette: search every menu (Ctrl+K or the navbar search button) */
	var palette = null;

	function paletteEntries() {
		var out = [];
		document.querySelectorAll('#topmenu .navbar-nav > .nav-item > a.navlnk').forEach(function (a) {
			var label = a.textContent.trim();
			out.push({link: a, label: label, path: '', text: label.toLowerCase()});
		});
		document.querySelectorAll('#topmenu .nav-item.dropdown').forEach(function (li) {
			var toggle = li.querySelector(':scope > .dropdown-toggle');
			var menuName = toggle ? toggle.textContent.trim() : '';
			li.querySelectorAll('.dropdown-menu a.navlnk').forEach(function (a) {
				var section = a.closest('.fs-megamenu-group');
				var group = section ? section.querySelector('.fs-megamenu-group-title').textContent.trim() : '';
				var label = a.textContent.trim();
				out.push({
					link: a,
					label: label,
					path: group ? menuName + ' › ' + group : menuName,
					text: (label + ' ' + menuName + ' ' + group).toLowerCase()
				});
			});
		});
		return out;
	}

	function buildPalette() {
		var el = document.createElement('div');
		el.className = 'modal';    // no fade: typing right after Ctrl+K must reach the input
		el.id = 'fs-palette';
		el.tabIndex = -1;
		el.setAttribute('aria-label', 'Search menus');
		el.innerHTML = '<div class="modal-dialog"><div class="modal-content">' +
		    '<div class="position-relative"><i class="fa-solid fa-magnifying-glass fs-palette-icon" aria-hidden="true"></i>' +
		    '<input type="search" class="form-control fs-palette-input" autocomplete="off" role="combobox"' +
		    ' aria-expanded="true" aria-controls="fs-palette-list" aria-autocomplete="list"></div>' +
		    '<ul class="fs-palette-list" id="fs-palette-list" role="listbox"></ul>' +
		    '<div class="fs-palette-none" hidden></div></div></div>';
		document.body.appendChild(el);

		var btn = document.querySelector('[data-fs-palette-open]');
		var input = el.querySelector('input');
		var list = el.querySelector('ul');
		var none = el.querySelector('.fs-palette-none');
		input.placeholder = btn ? btn.getAttribute('aria-label') + '…' : 'Search menus…';
		none.textContent = (btn && btn.getAttribute('data-fs-palette-empty')) || 'No matching pages.';

		var entries = [];
		var shown = [];
		var sel = 0;

		function render() {
			var words = input.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
			var q = words.join(' ');
			var rank = function (en) {
				var l = en.label.toLowerCase();
				return (l.indexOf(q) === 0) ? 0 : ((l.indexOf(q) !== -1) ? 1 : 2);
			};
			shown = entries.filter(function (en) {
				return words.every(function (w) { return en.text.indexOf(w) !== -1; });
			});
			if (q !== '') {
				// stable: label prefix, then label match, then path match; menu order within each
				shown = shown.map(function (en, i) { return [rank(en), i, en]; })
				    .sort(function (a, b) { return (a[0] - b[0]) || (a[1] - b[1]); })
				    .map(function (x) { return x[2]; });
			}
			shown = shown.slice(0, 50);
			sel = 0;
			list.innerHTML = '';
			shown.forEach(function (en, i) {
				var li = document.createElement('li');
				var a = document.createElement('a');
				a.href = en.link.getAttribute('href');
				a.id = 'fs-palette-opt-' + i;
				a.setAttribute('role', 'option');
				a.innerHTML = '<span></span><span class="fs-palette-path"></span>';
				a.firstChild.textContent = en.label;
				a.lastChild.textContent = en.path;
				a.addEventListener('click', function (ev) {
					ev.preventDefault();
					go(i);
				});
				li.appendChild(a);
				list.appendChild(li);
			});
			none.hidden = shown.length > 0;
			mark();
		}

		function mark() {
			list.querySelectorAll('a').forEach(function (a, i) {
				a.setAttribute('aria-selected', i === sel ? 'true' : 'false');
				if (i === sel) {
					a.scrollIntoView({block: 'nearest'});
					input.setAttribute('aria-activedescendant', a.id);
				}
			});
		}

		function go(i) {
			var en = shown[i];
			if (!en) {
				return;
			}
			window.bootstrap.Modal.getInstance(el).hide();
			en.link.click();    // keeps usepost (Logout) and target (Help) behavior
		}

		input.addEventListener('input', render);
		input.addEventListener('keydown', function (e) {
			if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
				e.preventDefault();
				if (shown.length) {
					sel = (sel + (e.key === 'ArrowDown' ? 1 : shown.length - 1)) % shown.length;
					mark();
				}
			} else if (e.key === 'Enter') {
				e.preventDefault();
				go(sel);
			}
		});
		el.addEventListener('show.bs.modal', function () {
			entries = paletteEntries();
			input.value = '';
			render();
		});
		el.addEventListener('shown.bs.modal', function () {
			input.focus();
		});

		return el;
	}

	function openPalette() {
		if (!window.bootstrap || !window.bootstrap.Modal || !document.getElementById('topmenu')) {
			return;
		}
		palette = palette || buildPalette();
		window.bootstrap.Modal.getOrCreateInstance(palette).show();
	}

	document.addEventListener('keydown', function (e) {
		if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key === 'k' || e.key === 'K')) {
			e.preventDefault();
			openPalette();
		}
	});
	document.addEventListener('click', function (e) {
		if (e.target.closest && e.target.closest('[data-fs-palette-open]')) {
			e.preventDefault();
			openPalette();
		}
	});

	/* --------------------------------------------------------------- entry grid */

	/*
	 * Repeatable Form groups (.form-group.repeatable, FreeSenseHelpers.js add_row /
	 * delete_row) shown as a grid (docs/webui/03-components.md "Entry grid"):
	 * one header row built from the column help titles (or placeholders), per-row
	 * help hidden and its explanations shown once under the grid, an icon-only
	 * delete button and the Add button directly under the rows. The rows, field
	 * names and the add/delete code are unchanged.
	 */
	/*
	 * Split a column's help at its first <br>: the text before it is the column
	 * title, the nodes after it (cloned, links kept) are the explanation.
	 */
	function splitHelp(help) {
		var title = '';
		var rest = null;
		Array.prototype.forEach.call(help.childNodes, function (node) {
			if (rest) {
				rest.appendChild(node.cloneNode(true));
			} else if (node.nodeName === 'BR') {
				rest = document.createDocumentFragment();
			} else {
				title += node.textContent;
			}
		});
		return {title: title.replace(/\s+/g, ' ').trim(), rest: rest};
	}

	function cellTitle(cell) {
		var help = cell.querySelector('.help-block');
		if (help) {
			var first = splitHelp(help).title;
			if (first && first.length <= 40) {
				return first;
			}
		}
		var field = cell.querySelector('input:not([type=hidden]):not([type=checkbox]), select, textarea');
		return (field && field.getAttribute('placeholder')) ? field.getAttribute('placeholder') : '';
	}

	/* {title, nodes} for the note under the grid, or null */
	function cellNote(cell) {
		var help = cell.querySelector('.help-block');
		if (!help) {
			return null;
		}
		var parts = splitHelp(help);
		if (parts.rest && parts.title.length <= 40) {
			return parts.rest.textContent.trim() ? {title: parts.title, nodes: parts.rest} : null;
		}
		if (parts.title.length > 40) {
			var all = document.createDocumentFragment();
			Array.prototype.forEach.call(help.childNodes, function (node) {
				all.appendChild(node.cloneNode(true));
			});
			return {title: '', nodes: all};
		}
		return null;
	}

	function cellHidden(cell) {
		return cell.classList.contains('hidden') || window.getComputedStyle(cell).display === 'none';
	}

	function initEntryGrid() {
		var rows = document.querySelectorAll('.form-group.repeatable');
		if (!rows.length) {
			return;
		}
		var first = rows[0];
		var last = rows[rows.length - 1];
		var label = first.querySelector(':scope > label');
		var cells = Array.prototype.filter.call(first.children, function (c) {
			return c.tagName === 'DIV';
		});
		/* help titles live on the last row (or on every row with retainhelp) */
		var lastCells = Array.prototype.filter.call(last.children, function (c) {
			return c.tagName === 'DIV';
		});

		var head = document.createElement('div');
		head.className = 'form-group fs-entrygrid-head';
		head.setAttribute('aria-hidden', 'true');
		var headLabel = document.createElement('div');
		/* the row label stays on the first row: pages rewrite it (firewall_aliases_edit.php) */
		headLabel.className = label ? label.className.replace('control-label', '').trim() : 'col-sm-2';
		head.appendChild(headLabel);
		var any = false;
		var notes = [];
		var fromPlaceholder = [];
		cells.forEach(function (cell, i) {
			var h = document.createElement('div');
			h.className = cell.className;
			h.classList.toggle('hidden', cellHidden(cell));
			var src = lastCells[i] || cell;
			if (!cell.querySelector('[id^=deleterow]')) {
				h.textContent = cellTitle(src) || cellTitle(cell);
				fromPlaceholder[i] = !src.querySelector('.help-block');
				any = any || (h.textContent !== '');
				var note = cellNote(src);
				if (note) {
					notes.push(note);
				}
			}
			head.appendChild(h);
		});
		if (!any) {
			return;
		}
		first.parentNode.insertBefore(head, first);
		rows.forEach(function (r) {
			r.classList.add('fs-entrygrid-row');
		});

		/* column visibility and placeholder titles follow the page (alias type, IPsec PRF) */
		function syncHead() {
			var row = document.querySelector('.form-group.repeatable');
			if (!row) {
				return;
			}
			var now = Array.prototype.filter.call(row.children, function (c) {
				return c.tagName === 'DIV';
			});
			now.forEach(function (cell, i) {
				var h = head.children[i + 1];
				if (!h) {
					return;
				}
				h.classList.toggle('hidden', cellHidden(cell));
				if (fromPlaceholder[i]) {
					h.textContent = cellTitle(cell);
				}
			});
		}
		var form = first.closest('form');
		if (form) {
			form.addEventListener('change', function () {
				setTimeout(syncHead, 0);
			});
			form.addEventListener('click', function () {
				setTimeout(syncHead, 0);
			});
		}
		/* pages adjust their rows in their own ready handlers */
		window.addEventListener('load', function () {
			setTimeout(syncHead, 0);
		});

		/* addrow, or a page's own name for it (vpn_ipsec_phase1.php: algoaddrow) */
		var section = first.closest('.panel') || document;
		var add = section.querySelector('button[id$=addrow]') || document.querySelector('[id^=addrow]');
		var anchor = last;
		if (add) {
			var addGroup = add.closest('.form-group');
			if (!addGroup || addGroup.classList.contains('repeatable') || addGroup.parentNode !== last.parentNode) {
				addGroup = document.createElement('div');
				addGroup.className = 'form-group';
				var spacer = document.createElement('div');
				spacer.className = headLabel.className;
				var col = document.createElement('div');
				col.className = 'col-sm-10';
				addGroup.appendChild(spacer);
				addGroup.appendChild(col);
				col.appendChild(add);
				last.parentNode.insertBefore(addGroup, last.nextSibling);
			} else {
				var addLabel = addGroup.querySelector(':scope > label');
				if (addLabel) {
					addLabel.textContent = '';
				}
				if (addGroup.previousElementSibling !== last) {
					last.parentNode.insertBefore(addGroup, last.nextSibling);
				}
			}
			/* restyled in CSS (.fs-entrygrid-add [id$=addrow]); found by its addrow id, never by colour class */
			addGroup.classList.add('fs-entrygrid-add');
			anchor = addGroup;
		}

		if (notes.length) {
			var noteGroup = document.createElement('div');
			noteGroup.className = 'form-group fs-entrygrid-notes';
			var nSpacer = document.createElement('div');
			nSpacer.className = headLabel.className;
			var nCol = document.createElement('div');
			nCol.className = 'col-sm-10';
			notes.forEach(function (n) {
				var p = document.createElement('p');
				if (n.title) {
					var strong = document.createElement('strong');
					strong.textContent = n.title + ':';
					p.appendChild(strong);
					p.appendChild(document.createTextNode(' '));
				}
				p.appendChild(n.nodes);
				nCol.appendChild(p);
			});
			noteGroup.appendChild(nSpacer);
			noteGroup.appendChild(nCol);
			anchor.parentNode.insertBefore(noteGroup, anchor.nextSibling);
		}

		if (rows.length > ENTRYGRID_FILTER_MIN) {
			initEntryGridFilter(head, headLabel.className);
		}
	}

	var ENTRYGRID_FILTER_MIN = 20;

	/*
	 * Long grids (aliases with hundreds of entries) get a filter above the header.
	 * Rows are only hidden, never removed, so the page still posts every row.
	 * Empty rows (just added) always stay visible.
	 */
	function initEntryGridFilter(head, labelClass) {
		var group = document.createElement('div');
		group.className = 'form-group fs-entrygrid-filter';
		var spacer = document.createElement('div');
		spacer.className = labelClass;
		var col = document.createElement('div');
		col.className = 'col-sm-10';
		var input = document.createElement('input');
		input.type = 'search';
		input.className = 'form-control';
		input.placeholder = I18N.filterEntries || 'Filter entries';
		input.setAttribute('aria-label', input.placeholder);
		input.setAttribute('data-fs-entrygrid-filter', '');
		var count = document.createElement('span');
		count.className = 'fs-entrygrid-count';
		count.setAttribute('aria-live', 'polite');
		col.appendChild(input);
		col.appendChild(count);
		group.appendChild(spacer);
		group.appendChild(col);
		head.parentNode.insertBefore(group, head);

		function rowText(row) {
			return Array.prototype.map.call(row.querySelectorAll('input:not([type=hidden]):not([type=checkbox]), select, textarea'), function (el) {
				if (el.tagName === 'SELECT') {
					return Array.prototype.map.call(el.selectedOptions, function (o) {
						return o.textContent;
					}).join(' ');
				}
				return el.value;
			}).join(' ').trim();
		}
		/* a fresh row: its text fields are empty (selects such as a subnet mask keep a default) */
		function isBlank(row) {
			return Array.prototype.every.call(row.querySelectorAll('input:not([type=hidden]):not([type=checkbox]), textarea'), function (el) {
				return el.value === '';
			});
		}
		function apply() {
			var q = input.value.trim().toLowerCase();
			var all = document.querySelectorAll('.form-group.repeatable');
			var shown = 0;
			all.forEach(function (row) {
				var show = !q || isBlank(row) || rowText(row).toLowerCase().indexOf(q) !== -1;
				row.classList.toggle('fs-entrygrid-filtered', !show);
				if (show) {
					shown++;
				}
			});
			count.textContent = q ? (I18N.entriesShown || '%1$s of %2$s shown').replace('%1$s', shown).replace('%2$s', all.length) : '';
		}
		input.addEventListener('input', apply);
		/* Enter must not submit the page's form */
		input.addEventListener('keydown', function (e) {
			if (e.key === 'Enter') {
				e.preventDefault();
			}
		});
		var form = input.closest('form');
		if (form) {
			form.addEventListener('click', function (e) {
				var btn = input.value && e.target.closest ? e.target.closest('[id$=addrow], [id^=deleterow]') : null;
				if (btn) {
					setTimeout(function () {
						apply();
						/* a row the user just added stays in view, whatever the filter */
						if (/addrow$/.test(btn.id)) {
							var all = document.querySelectorAll('.form-group.repeatable');
							all[all.length - 1].classList.remove('fs-entrygrid-filtered');
						}
					}, 0);
				}
			});
		}
	}

	/* ------------------------------------------------------------ advanced toggles */

	/*
	 * The pages' "Display Advanced" / "Hide Advanced" buttons (a gear icon in a
	 * btn-info or data-fs-advanced button, or a btn*adv* / btn*toggle* id; each
	 * page shows / hides its own fields and flips the text) become quiet
	 * disclosure buttons with a chevron and aria-expanded. Open = the page has set
	 * a translated "Hide Advanced (Options)" text.
	 */
	function initAdvancedToggles() {
		var hide = [].concat(I18N.hideAdvanced || ['Hide Advanced', 'Hide Advanced Options']).map(function (t) {
			return String(t).trim();
		});
		// legacy pattern (btn-info + gear) or a neutral button marked by id / data-fs-advanced
		var sel = '.fs-main button.btn-info, .fs-main button[data-fs-advanced], ' +
			'.fs-main button[id^="btn"][id*="adv"], .fs-main button[id^="btn"][id*="toggle"]';
		document.querySelectorAll(sel).forEach(function (btn) {
			var icon = btn.querySelector('i.fa-gear');
			if (!icon || btn.classList.contains('fs-disclosure')) {
				return;
			}
			btn.classList.remove('btn-info', 'btn-outline-secondary', 'btn-secondary');
			btn.classList.add('fs-disclosure');
			icon.classList.remove('fa-gear');
			icon.classList.add('fa-chevron-right');
			function sync() {
				var open = hide.indexOf(btn.textContent.trim()) !== -1;
				btn.classList.toggle('is-open', open);
				btn.setAttribute('aria-expanded', open ? 'true' : 'false');
			}
			sync();
			new MutationObserver(sync).observe(btn, {childList: true, characterData: true, subtree: true});
		});
	}

	/* ------------------------------------------------------------ multi-select dropdown */

	/*
	 * <select multiple data-fs-multiselect> shown as a dropdown like the single
	 * selects: chips in the closed control, a popup with search, optgroup
	 * headers and checkmarks. The real <select> stays in the form (hidden) and
	 * is what posts. Optional: data-fs-exclusive="value" (an option such as
	 * "All firewalls" that clears the others and is cleared by them),
	 * data-fs-text-search / -empty / -none / -more for the words.
	 */
	var multiOpen = null;

	function initMultiSelect(select) {
		var t = function (key, fallback) {
			return select.getAttribute('data-fs-text-' + key) || fallback;
		};
		var exclusive = select.getAttribute('data-fs-exclusive');
		var uid = (select.id || 'fs-ms') + '-ms';

		var root = document.createElement('div');
		root.className = 'fs-multiselect';
		var control = document.createElement('button');
		control.type = 'button';
		control.className = 'form-select fs-multiselect-control';
		control.setAttribute('aria-haspopup', 'listbox');
		control.setAttribute('aria-expanded', 'false');
		control.setAttribute('aria-controls', uid + '-pop');
		var label = select.id ? document.querySelector('label[for="' + select.id + '"]') : null;
		if (label) {
			label.htmlFor = uid + '-control';
			control.id = uid + '-control';
		} else if (select.getAttribute('aria-label')) {
			control.setAttribute('aria-label', select.getAttribute('aria-label'));
		} else if (select.getAttribute('aria-labelledby')) {
			control.id = uid + '-control';
			/* the label and the chosen items (the button's own text) */
			control.setAttribute('aria-labelledby', select.getAttribute('aria-labelledby') + ' ' + control.id);
		}
		if (select.getAttribute('aria-describedby')) {
			control.setAttribute('aria-describedby', select.getAttribute('aria-describedby'));
		}
		var chips = document.createElement('span');
		chips.className = 'fs-multiselect-chips';
		control.appendChild(chips);
		var icon = document.createElement('span');
		icon.className = 'fs-multiselect-icon';
		icon.setAttribute('aria-hidden', 'true');
		control.appendChild(icon);

		var pop = document.createElement('div');
		pop.className = 'fs-multiselect-pop';
		pop.id = uid + '-pop';
		pop.hidden = true;
		var search = document.createElement('input');
		search.type = 'search';
		search.className = 'form-control form-control-sm fs-multiselect-search';
		search.setAttribute('autocomplete', 'off');
		search.setAttribute('placeholder', t('search', 'Search…'));
		search.setAttribute('aria-label', t('search', 'Search…'));
		var list = document.createElement('div');
		list.className = 'fs-multiselect-list';
		list.setAttribute('role', 'listbox');
		list.setAttribute('aria-multiselectable', 'true');
		var empty = document.createElement('div');
		empty.className = 'fs-multiselect-empty';
		empty.textContent = t('empty', 'Nothing matches the search.');
		empty.hidden = true;
		pop.appendChild(search);
		pop.appendChild(list);
		pop.appendChild(empty);

		var items = [];
		var heads = [];
		var add = function (opt, group) {
			var row = document.createElement('div');
			row.className = 'fs-multiselect-item';
			row.setAttribute('role', 'option');
			row.id = uid + '-o' + items.length;
			row.textContent = opt.text;
			row.addEventListener('mousedown', function (e) {
				e.preventDefault();
			});
			row.addEventListener('click', function () {
				toggle(items.indexOf(it));
			});
			var it = {opt: opt, row: row, head: group, text: opt.text.toLowerCase()};
			items.push(it);
			list.appendChild(row);
		};
		Array.prototype.forEach.call(select.children, function (node) {
			if (node.tagName === 'OPTGROUP') {
				var h = document.createElement('div');
				h.className = 'fs-multiselect-group';
				h.textContent = node.label;
				list.appendChild(h);
				heads.push(h);
				Array.prototype.forEach.call(node.children, function (o) {
					add(o, h);
				});
			} else if (node.tagName === 'OPTION') {
				add(node, null);
			}
		});

		var active = -1;
		function visible() {
			return items.filter(function (it) {
				return !it.row.hidden;
			});
		}
		function setActive(i) {
			items.forEach(function (it, n) {
				it.row.classList.toggle('fs-active', n === i);
			});
			active = i;
			if (i >= 0) {
				search.setAttribute('aria-activedescendant', items[i].row.id);
				items[i].row.scrollIntoView({block: 'nearest'});
			}
		}
		function render() {
			items.forEach(function (it) {
				it.row.setAttribute('aria-selected', it.opt.selected ? 'true' : 'false');
			});
			chips.textContent = '';
			var on = items.filter(function (it) {
				return it.opt.selected;
			});
			if (on.length === 0) {
				var none = document.createElement('span');
				none.className = 'fs-multiselect-placeholder';
				none.textContent = t('none', 'Choose…');
				chips.appendChild(none);
			}
			on.slice(0, 3).forEach(function (it) {
				var c = document.createElement('span');
				c.className = 'fs-multiselect-chip';
				c.textContent = it.opt.text;
				chips.appendChild(c);
			});
			if (on.length > 3) {
				var more = document.createElement('span');
				more.className = 'fs-multiselect-more';
				more.textContent = t('more', '+%d more').replace('%d', on.length - 3);
				chips.appendChild(more);
			}
		}
		function toggle(i) {
			if (i < 0) {
				return;
			}
			var it = items[i];
			it.opt.selected = !it.opt.selected;
			if (exclusive !== null && it.opt.selected) {
				items.forEach(function (o) {
					if (o !== it && ((it.opt.value === exclusive) || (o.opt.value === exclusive))) {
						o.opt.selected = false;
					}
				});
			}
			render();
			select.dispatchEvent(new Event('change', {bubbles: true}));
		}
		function filter() {
			var q = search.value.trim().toLowerCase();
			items.forEach(function (it) {
				it.row.hidden = q !== '' && it.text.indexOf(q) === -1;
			});
			heads.forEach(function (h) {
				h.hidden = !items.some(function (it) {
					return it.head === h && !it.row.hidden;
				});
			});
			var v = visible();
			empty.hidden = v.length > 0;
			setActive(v.length ? items.indexOf(v[0]) : -1);
		}
		function open() {
			if (multiOpen && multiOpen !== close) {
				multiOpen();
			}
			pop.hidden = false;
			root.classList.add('fs-open');
			control.setAttribute('aria-expanded', 'true');
			search.value = '';
			filter();
			search.focus();
			multiOpen = close;
		}
		function close(refocus) {
			pop.hidden = true;
			root.classList.remove('fs-open');
			control.setAttribute('aria-expanded', 'false');
			if (multiOpen === close) {
				multiOpen = null;
			}
			if (refocus) {
				control.focus();
			}
		}
		control.addEventListener('click', function () {
			if (pop.hidden) {
				open();
			} else {
				close(true);
			}
		});
		control.addEventListener('keydown', function (e) {
			if ((e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ') && pop.hidden) {
				e.preventDefault();
				open();
			}
		});
		search.addEventListener('input', filter);
		search.addEventListener('keydown', function (e) {
			var v = visible();
			var pos = v.indexOf(items[active]);
			if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
				e.preventDefault();
				if (v.length) {
					pos = (e.key === 'ArrowDown') ? Math.min(v.length - 1, pos + 1) : Math.max(0, pos - 1);
					setActive(items.indexOf(v[pos]));
				}
			} else if (e.key === 'Enter') {
				e.preventDefault();
				toggle(active);
			} else if (e.key === 'Escape') {
				/* close only the list: a surrounding modal stays open */
				e.preventDefault();
				e.stopPropagation();
				close(true);
			} else if (e.key === 'Tab') {
				close(false);
			}
		});
		document.addEventListener('mousedown', function (e) {
			if (!pop.hidden && !root.contains(e.target)) {
				close(false);
			}
		});
		select.addEventListener('change', render);
		if (select.form) {
			/* form.reset() changes the options without a change event */
			select.form.addEventListener('reset', function () {
				setTimeout(render, 0);
			});
		}

		root.appendChild(control);
		root.appendChild(pop);
		select.hidden = true;
		select.parentNode.insertBefore(root, select.nextSibling);
		render();
	}

	/* ---------------------------------------------------------- searchable checklist */

	/*
	 * <select multiple data-fs-checklist> shown as a searchable checklist grouped by
	 * the label prefix before " - " (privileges: "WebCfg - …", "REST API - …").
	 * Ticking an item selects its option, so the form posts exactly as before.
	 * Optional: data-fs-descs (JSON value → description), data-fs-warn (JSON list
	 * of values flagged as administrator-level).
	 */
	function initChecklist(select) {
		var descs = {};
		var warn = [];
		try {
			descs = JSON.parse(select.getAttribute('data-fs-descs') || '{}');
			warn = JSON.parse(select.getAttribute('data-fs-warn') || '[]');
		} catch (e) {
			descs = {};
			warn = [];
		}
		var t = function (key, fallback) {
			return select.getAttribute('data-fs-text-' + key) || fallback;
		};

		var root = document.createElement('div');
		root.className = 'fs-checklist';
		root.innerHTML =
		    '<div class="fs-checklist-toolbar">' +
		    '<div class="fs-checklist-search"><i class="fa-solid fa-magnifying-glass" aria-hidden="true"></i>' +
		    '<input type="search" class="form-control form-control-sm" autocomplete="off"></div>' +
		    '<label class="fs-checklist-only"><input type="checkbox" class="form-check-input"> <span></span></label>' +
		    '<span class="fs-checklist-count" aria-live="polite"></span></div>' +
		    '<div class="fs-checklist-list" role="group"></div>' +
		    '<div class="fs-checklist-empty" hidden></div>';
		var search = root.querySelector('input[type=search]');
		var only = root.querySelector('.fs-checklist-only input');
		var count = root.querySelector('.fs-checklist-count');
		var list = root.querySelector('.fs-checklist-list');
		var empty = root.querySelector('.fs-checklist-empty');
		search.setAttribute('placeholder', t('search', 'Search…'));
		search.setAttribute('aria-label', t('search', 'Search…'));
		root.querySelector('.fs-checklist-only span').textContent = t('only', 'Selected only');
		empty.textContent = t('empty', 'Nothing matches the search.');
		if (select.getAttribute('aria-labelledby')) {
			list.setAttribute('aria-labelledby', select.getAttribute('aria-labelledby'));
		} else {
			list.setAttribute('aria-label', select.getAttribute('aria-label') || t('search', ''));
		}

		var groups = {};
		var items = [];
		Array.prototype.forEach.call(select.options, function (opt, i) {
			var label = opt.text;
			var cut = label.indexOf(' - ');
			var group = (cut > 0) ? label.slice(0, cut) : '';
			var name = (cut > 0) ? label.slice(cut + 3) : label;
			if (!groups[group]) {
				var g = document.createElement('div');
				g.className = 'fs-checklist-group';
				if (group) {
					var h = document.createElement('div');
					h.className = 'fs-checklist-group-title';
					h.textContent = group;
					g.appendChild(h);
				}
				list.appendChild(g);
				groups[group] = g;
			}
			var id = (select.id || 'fs-checklist') + '-item-' + i;
			var row = document.createElement('div');
			row.className = 'fs-checklist-item form-check';
			var box = document.createElement('input');
			box.type = 'checkbox';
			box.className = 'form-check-input';
			box.id = id;
			box.checked = opt.selected;
			var lab = document.createElement('label');
			lab.className = 'form-check-label';
			lab.htmlFor = id;
			var strong = document.createElement('span');
			strong.className = 'fs-checklist-name';
			strong.textContent = name;
			lab.appendChild(strong);
			if (warn.indexOf(opt.value) !== -1) {
				var b = document.createElement('span');
				b.className = 'fs-badge fs-badge--warn';
				b.textContent = t('warn', 'Admin-level');
				lab.appendChild(document.createTextNode(' '));
				lab.appendChild(b);
			}
			if (descs[opt.value]) {
				var d = document.createElement('span');
				d.className = 'fs-checklist-desc';
				d.textContent = descs[opt.value];
				lab.appendChild(d);
			}
			box.addEventListener('change', function () {
				opt.selected = box.checked;
				update();
			});
			row.appendChild(box);
			row.appendChild(lab);
			groups[group].appendChild(row);
			items.push({row: row, box: box, text: (label + ' ' + (descs[opt.value] || '')).toLowerCase()});
		});

		function update() {
			var q = search.value.trim().toLowerCase();
			var shown = 0;
			var selected = 0;
			items.forEach(function (it) {
				var show = (!q || it.text.indexOf(q) !== -1) && (!only.checked || it.box.checked);
				it.row.hidden = !show;
				shown += show ? 1 : 0;
				selected += it.box.checked ? 1 : 0;
			});
			Object.keys(groups).forEach(function (k) {
				groups[k].hidden = !groups[k].querySelector('.fs-checklist-item:not([hidden])');
			});
			empty.hidden = (shown !== 0);
			count.textContent = t('count', '%d selected').replace('%d', selected);
		}
		search.addEventListener('input', update);
		search.addEventListener('keydown', function (e) {
			if (e.key === 'Enter') {
				e.preventDefault();
			}
		});
		only.addEventListener('change', update);

		select.hidden = true;
		select.parentNode.insertBefore(root, select.nextSibling);
		update();
	}

	/* ---------------------------------------------------------------- utilities */

	function copyText(btn) {
		var src = document.querySelector(btn.getAttribute('data-fs-copy'));
		if (!src || !navigator.clipboard) {
			return;
		}
		navigator.clipboard.writeText(src.textContent).then(function () {
			var icon = btn.querySelector('i');
			if (!icon) {
				return;
			}
			var old = icon.className;
			icon.className = 'fa-solid fa-check icon-embed-btn';
			setTimeout(function () {
				icon.className = old;
			}, 1200);
		});
	}

	function init() {
		initNavigation();
		initEntryGrid();
		initAdvancedToggles();
		document.querySelectorAll('[data-fs-steps]').forEach(initSteps);

		// a field the browser rejects inside a closed section: open the section so it can be shown
		document.addEventListener('invalid', function (e) {
			var body = e.target.closest ? e.target.closest('.panel-body.collapse:not(.show)') : null;
			if (body && window.bootstrap && window.bootstrap.Collapse) {
				window.bootstrap.Collapse.getOrCreateInstance(body, {toggle: false}).show();
			}
			// or in a list row that a filter or the pager hides
			var row = e.target.closest ? e.target.closest('tr[hidden]') : null;
			var list = row ? row.closest('.fs-table') : null;
			if (list && list._fsTable && list._fsTable.table) {
				list._fsTable.reveal(row);
			}
		}, true);
		initErrors();
		document.querySelectorAll('select[multiple][data-fs-checklist]').forEach(initChecklist);
		document.querySelectorAll('select[multiple][data-fs-multiselect]').forEach(initMultiSelect);

		// icon-only header links: give them an accessible name
		document.querySelectorAll('.context-links a[title]:not([aria-label])').forEach(function (a) {
			a.setAttribute('aria-label', a.getAttribute('title'));
		});
		document.querySelectorAll('.context-links a > i[title]').forEach(function (i) {
			if (!i.parentNode.hasAttribute('aria-label')) {
				i.parentNode.setAttribute('aria-label', i.getAttribute('title'));
			}
		});

		// status icons in tables carry their meaning in the tooltip: say it to screen readers too
		document.querySelectorAll('td > i[title]:not([aria-hidden]):not([role])').forEach(function (i) {
			i.setAttribute('role', 'img');
			i.setAttribute('aria-label', i.getAttribute('title'));
		});

		// anchors that act as buttons (no href) react to Enter and Space; Shift is passed on
		document.addEventListener('keydown', function (e) {
			var a = (e.key === 'Enter' || e.key === ' ') && e.target.matches ? e.target : null;
			if (a && a.matches('a[role="button"]:not([href])')) {
				e.preventDefault();
				a.dispatchEvent(new MouseEvent('click', {bubbles: true, cancelable: true, shiftKey: e.shiftKey}));
			}
		});

		var navs = document.querySelectorAll('nav.fs-tabs');
		navs.forEach(layoutTabs);
		var rt = null;
		window.addEventListener('resize', function () {
			clearTimeout(rt);
			rt = setTimeout(function () {
				navs.forEach(layoutTabs);
			}, 120);
		});

		document.querySelectorAll('.fs-table').forEach(function (root) {
			root._fsTable = new FsTable(root);
		});

		document.addEventListener('click', function (e) {
			var btn = e.target.closest ? e.target.closest('[data-fs-copy]') : null;
			if (btn) {
				e.preventDefault();
				copyText(btn);
			}
		});

		// "/" focuses the first list search, unless the user is typing
		document.addEventListener('keydown', function (e) {
			if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) {
				return;
			}
			var t = e.target;
			if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) {
				return;
			}
			var s = document.querySelector('.fs-table [data-fs-search-input]');
			if (s) {
				e.preventDefault();
				s.focus();
			}
		});

		// keep aria-sort in step with sortable.js (data-sorted-direction on th)
		document.querySelectorAll('table[data-sortable] th').forEach(watchSortHeader);
	}

	/*
	 * sortable.js sorts on a click on the header cell. A button around the
	 * heading makes that reachable with the keyboard; its click bubbles up.
	 */
	function sortButton(th) {
		if (th.getAttribute('data-sortable') === 'false' || th.closest('table').getAttribute('data-sortable') === 'false' ||
		    th.querySelector('a, button, input, select') || th.matches('.fs-col-actions, .fs-col-select')) {
			return;
		}
		var text = Array.prototype.some.call(th.childNodes, function (n) {
			return n.textContent.trim() !== '' && !(n.classList && n.classList.contains('visually-hidden'));
		});
		if (!text) {
			return;
		}
		var btn = document.createElement('button');
		btn.type = 'button';
		btn.className = 'fs-sort';
		while (th.firstChild) {
			btn.appendChild(th.firstChild);
		}
		th.appendChild(btn);
	}

	/*
	 * After a failed save: the summary gets the focus, each message links to its
	 * field when the server named it, and the field is marked.
	 */
	function initErrors() {
		var box = document.querySelector('.input-errors');
		if (!box) {
			return;
		}
		box.querySelectorAll('a[data-fs-error-field]').forEach(function (a) {
			var name = a.getAttribute('data-fs-error-field');
			var field = document.getElementById(name) || document.getElementsByName(name)[0];
			if (!field || field.type === 'hidden') {
				a.replaceWith(document.createTextNode(a.textContent));
				return;
			}
			field.classList.add('is-invalid');
			field.setAttribute('aria-invalid', 'true');
			a.addEventListener('click', function (e) {
				e.preventDefault();
				var body = field.closest('.panel-body.collapse:not(.show)');
				if (body && window.bootstrap && window.bootstrap.Collapse) {
					body.addEventListener('shown.bs.collapse', function () { field.focus(); }, {once: true});
					window.bootstrap.Collapse.getOrCreateInstance(body, {toggle: false}).show();
				} else {
					field.focus();
				}
			});
		});
		/* a form that reopens in a dialog takes the focus itself */
		if (!document.querySelector('[data-fs-open]')) {
			box.focus();
		}
	}

	function watchSortHeader(th) {
		if (th._fsSortWatch) {
			return;
		}
		th._fsSortWatch = true;
		sortButton(th);
		new MutationObserver(function () {
			var dir = th.getAttribute('data-sorted') === 'true' ? th.getAttribute('data-sorted-direction') : null;
			if (dir === 'ascending' || dir === 'descending') {
				th.setAttribute('aria-sort', dir);
			} else {
				th.removeAttribute('aria-sort');
			}
		}).observe(th, {attributes: true, attributeFilter: ['data-sorted', 'data-sorted-direction']});
	}

	/*
	 * Public re-init hook for lists whose <table> is inserted after page load
	 * (e.g. loaded over AJAX into a .fs-table card): enhances every .fs-table
	 * in root (or root itself) that has a table and is not enhanced yet, and
	 * makes a data-sortable table sortable. Safe to call more than once.
	 *   $('#pkgtbl').html(data); FreeSenseUI.initTables(document.getElementById('pkg-list'));
	 */
	function initTables(root) {
		root = root || document;
		var roots = root.querySelectorAll ? Array.prototype.slice.call(root.querySelectorAll('.fs-table')) : [];
		if (root.classList && root.classList.contains('fs-table')) {
			roots.unshift(root);
		}
		roots.forEach(function (el) {
			var table = el.querySelector('table');
			if (!table || (el._fsTable && el._fsTable.table)) {
				return;
			}
			if (table.hasAttribute('data-sortable')) {
				if (window.Sortable && window.Sortable.initTable) {
					window.Sortable.initTable(table);
				}
				table.querySelectorAll('th').forEach(watchSortHeader);
			}
			el._fsTable = new FsTable(el);
		});
	}

	window.FreeSenseUI = window.FreeSenseUI || {};
	window.FreeSenseUI.initTables = initTables;

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', init);
	} else {
		init();
	}

	/* Sidebar navigation: collapse to an icon rail, remembered in this browser. */
	(function () {
		var body = document.body, KEY = 'fs-side-rail';
		if (!body || !body.classList.contains('fs-nav-side')) {
			return;
		}
		var btn = document.querySelector('[data-fs-side-toggle]');
		function apply(rail) {
			body.classList.toggle('fs-side-rail', rail);
			if (btn) {
				btn.setAttribute('aria-pressed', rail ? 'true' : 'false');
				btn.querySelector('i').className = 'fa-solid ' + (rail ? 'fa-angles-right' : 'fa-angles-left') + ' fs-menu-icon';
			}
		}
		var saved = false;
		try { saved = localStorage.getItem(KEY) === '1'; } catch (e) { /* storage unavailable */ }
		apply(saved);
		/* A menu icon in the rail opens the full sidebar with that menu expanded. */
		var menu = document.querySelector('.fs-topbar-menu');
		var wide = window.matchMedia('(min-width: 992px)');
		function setOpen(toggle, open) {
			toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
			toggle.classList.toggle('show', open);
			var panel = toggle.parentNode.querySelector('.dropdown-menu');
			if (panel) {
				panel.classList.toggle('show', open);
			}
		}
		if (menu) {
			/* On a wide screen the groups open inline and stay open until closed; the group of the
			 * current page is open when the page loads. Phones keep the Bootstrap dropdowns. */
			menu.addEventListener('click', function (e) {
				var toggle = e.target.closest('.dropdown-toggle');
				if (!toggle || !wide.matches) {
					return;
				}
				e.preventDefault();
				e.stopPropagation();
				if (body.classList.contains('fs-side-rail')) {
					apply(false);
					try { localStorage.setItem(KEY, '0'); } catch (err) { /* storage unavailable */ }
					setOpen(toggle, true);
					return;
				}
				setOpen(toggle, toggle.getAttribute('aria-expanded') !== 'true');
			}, true);
			/* Bootstrap must not also toggle them on a wide screen. */
			var syncToggles = function () {
				menu.querySelectorAll(':scope > .nav-item > .dropdown-toggle').forEach(function (t) {
					if (wide.matches) {
						t.removeAttribute('data-bs-toggle');
					} else {
						t.setAttribute('data-bs-toggle', 'dropdown');
					}
				});
			};
			syncToggles();
			wide.addEventListener('change', syncToggles);
			if (wide.matches) {
				var current = menu.querySelector('.dropdown-toggle.active');
				if (current) {
					setOpen(current, true);
				}
			}
		}
		if (btn) {
			btn.addEventListener('click', function () {
				var rail = !body.classList.contains('fs-side-rail');
				apply(rail);
				try { localStorage.setItem(KEY, rail ? '1' : '0'); } catch (e) { /* storage unavailable */ }
			});
		}
	})();
})();

/*
 * Top-bar items from packages (fs_nav_plugin_html() in fs_menu.inc): an
 * item with data-fs-nav-poll asks its page every 15 s (60 s in a hidden
 * tab) for { hidden, badge, kind, busy, label } and updates in place.
 * The answer may carry notices (toasts) and a cursor: the cursor is kept
 * per item in localStorage, shared by every tab, so a notice shows once.
 */
(function () {
	'use strict';

	var KINDS = ['info', 'pass', 'warn', 'block', 'neutral'];
	var TOAST_KINDS = { info: 'fa-circle-info', pass: 'fa-circle-check', warn: 'fa-triangle-exclamation', block: 'fa-circle-xmark' };
	var LOCAL = /^\/(?!\/)[A-Za-z0-9_.\/?=&%-]*$/;

	function store(key, value) {
		try {
			if (value === undefined) {
				return localStorage.getItem(key);
			}
			localStorage.setItem(key, value);
		} catch (e) {
		}
		return null;
	}

	function toastHost() {
		var host = document.getElementById('fs-toasts');
		if (!host) {
			host = document.createElement('div');
			host.id = 'fs-toasts';
			host.className = 'fs-toasts';
			host.setAttribute('aria-live', 'polite');
			host.setAttribute('role', 'status');
			document.body.appendChild(host);
		}
		return host;
	}

	/* Same rules as fs_nav_toasts() in fs_menu.inc. */
	function toast(t) {
		var text = typeof t.text === 'string' ? t.text.trim() : '';
		if (text === '' || text.length > 200 || /[\x00-\x1f\x7f]/.test(text)) {
			return;
		}
		var kind = TOAST_KINDS[t.kind] ? t.kind : 'info';
		var box = document.createElement('div');
		box.className = 'fs-toast fs-toast--' + kind;
		var icon = document.createElement('i');
		icon.className = 'fa-solid ' + TOAST_KINDS[kind];
		icon.setAttribute('aria-hidden', 'true');
		box.appendChild(icon);
		var body = document.createElement(typeof t.href === 'string' && LOCAL.test(t.href) ? 'a' : 'span');
		body.className = 'fs-toast-text';
		body.textContent = text;
		if (body.tagName === 'A') {
			body.href = t.href;
		}
		box.appendChild(body);
		var close = document.createElement('button');
		close.type = 'button';
		close.className = 'btn-close fs-toast-close';
		close.setAttribute('aria-label', 'Close');
		close.addEventListener('click', function () { box.remove(); });
		box.appendChild(close);
		toastHost().appendChild(box);
		if (!t.sticky) {
			setTimeout(function () { box.classList.add('fs-toast--out'); }, 8000);
			setTimeout(function () { box.remove(); }, 8600);
		}
	}

	function update(link, d) {
		var li = link.parentNode;
		var badge = link.querySelector('.fs-nav-badge');
		li.hidden = !!d.hidden;
		link.setAttribute('data-busy', d.busy ? 'true' : 'false');
		var n = Math.max(0, parseInt(d.badge, 10) || 0);
		badge.textContent = String(n);
		badge.hidden = n === 0;
		var kind = KINDS.indexOf(d.kind) >= 0 ? d.kind : 'info';
		badge.className = 'badge fs-nav-badge fs-nav-badge--' + kind;
		link.setAttribute('data-kind', kind);
		if (typeof d.label === 'string' && d.label !== '') {
			link.title = d.label;
			link.setAttribute('aria-label', d.label);
		}
	}

	function watch(link) {
		var url = link.getAttribute('data-fs-nav-poll');
		var key = 'fs-nav-cursor:' + link.parentNode.id;
		function poll() {
			var since = store(key);
			var q = url + (url.indexOf('?') >= 0 ? '&' : '?') + 'since=' + encodeURIComponent(since || '');
			fetch(q, { credentials: 'same-origin', cache: 'no-store', headers: { 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' } })
				.then(function (r) { return r.ok ? r.json() : null; })
				.then(function (d) {
					if (d) {
						update(link, d);
						/* Another tab may have shown these already: only the tab that moves the cursor shows them. */
						if (d.cursor !== undefined && String(d.cursor) !== store(key)) {
							if (since !== null && store(key) === since && Array.isArray(d.toasts)) {
								d.toasts.slice(0, 5).forEach(toast);
							}
							store(key, String(d.cursor));
						}
					}
				})
				.catch(function () {})
				.then(function () {
					setTimeout(poll, document.hidden ? 60000 : 15000);
				});
		}
		/* The first poll at once: it only sets the cursor, so old news never pops up. */
		setTimeout(poll, store(key) === null ? 0 : 15000);
	}

	/* A package item with a panel: its page fills the dropdown each time it opens. */
	document.addEventListener('show.bs.dropdown', function (ev) {
		var link = ev.target, url = link && link.getAttribute && link.getAttribute('data-fs-nav-panel');
		var body = url && link.parentNode.querySelector('.fs-navpanel-body');
		if (!body) {
			return;
		}
		fetch(url, { credentials: 'same-origin', cache: 'no-store' })
			.then(function (r) { return r.ok ? r.text() : Promise.reject(r.status); })
			.then(function (html) { body.innerHTML = html; })
			.catch(function () {
				var p = document.createElement('p');
				p.className = 'fs-navpanel-wait';
				p.textContent = link.getAttribute('aria-label') || '';
				body.replaceChildren(p);
			});
	});

	function init() {
		Array.prototype.forEach.call(document.querySelectorAll('.fs-nav-plugin[data-fs-nav-poll]'), watch);
	}
	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', init);
	} else {
		init();
	}
})();

/* Sidebar layout: tell the CSS when the page has scrolled, so the top bar can float above the content. */
(function () {
	'use strict';
	var body = document.body;
	if (!body || !body.classList.contains('fs-nav-side')) {
		return;
	}
	var tick = false;
	function sync() {
		tick = false;
		body.classList.toggle('fs-scrolled', window.scrollY > 4);
		/* the bar follows the page away unless the user chose a fixed top navigation */
		var bar = document.querySelector('.fs-topbar-tools');
		if (bar && !document.querySelector('#topmenu.fixed-top')) {
			body.style.setProperty('--fs-bar-shift', Math.min(Math.max(window.scrollY, 0), bar.offsetHeight) + 'px');
		}
	}
	window.addEventListener('scroll', function () {
		if (!tick) {
			tick = true;
			window.requestAnimationFrame(sync);
		}
	}, { passive: true });
	sync();
})();
