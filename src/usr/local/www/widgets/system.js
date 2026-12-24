/*
 * system.js — dashboard widget "System"
 *
 * part of FreeSense (https://www.freesense.org)
 * Copyright (c) 2026 The FreeSense Project
 * Licensed under the Apache License, Version 2.0.
 *
 * Name, version and uptime, CPU load, memory, swap, states and mbufs, the
 * last configuration change, and tabs with the facts of the hardware, the
 * software and the protection of the system.
 *
 * Data: GET /api/v1/status/system (each tick), /system/info (every minute)
 * and /system/version (every 15 minutes; needs the Update Center privilege,
 * otherwise left out). The parts are drawn on their own, so a tick never
 * takes the focus from a tab.
 */
(function ($, FS, D) {
	'use strict';

	var T = FS.t, F = FS.fmt, el = D.el;
	var VERSION_EVERY = 900000, INFO_EVERY = 60000;

	function updateTag(w) {
		var v = w.state.version;
		if (v === undefined) return D.tag(T('Checking for updates'), '', 'fa-rotate');
		if (v === null) return null;
		if (v.error) return D.tag(T('Could not check for updates'), 'warn');
		if (v.update_available) {
			return $('<a class="text-decoration-none" href="/pkg_mgr_install.php?id=firmware"></a>').attr('title', T('Update Center'))
				.append(D.tag(T('Update available') + (v.latest ? ' ' + v.latest : ''), 'info', 'fa-cloud-arrow-down'));
		}
		return D.tag(T('Up to date'), 'ok', 'fa-check');
	}

	/* ------------------------------------------------------------ parts */

	function hero(w) {
		var d = w.state.info, s = w.state.stats;
		var $id = el('div', 'fs-sys-id').append(el('div', 'fs-sys-name', d.hostname + (d.domain ? '.' + d.domain : '')));
		var $ver = el('div', 'fs-sys-ver').append(el('span', '', d.product + ' ' + d.version + ' · ' + d.arch));
		var tag = updateTag(w);
		if (tag) $ver.append(tag);
		$id.append($ver);
		var up = (s && s.uptime_seconds) ? s.uptime_seconds : d.uptime_seconds;
		w.$body.find('.fs-sys-hero').empty().append($id,
			el('div', 'fs-sys-up').append(el('span', 'fs-sys-cap', T('Uptime')), el('b', '', F.uptime(up))));
	}

	function cores(list) {
		var $c = el('div', 'fs-syscores' + (list.length > 24 ? ' is-many' : '')).attr({ role: 'img', 'aria-label': T('Per core') + ': ' + list.map(function (v) { return Math.round(v) + '%'; }).join(', ') });
		list.forEach(function (v, i) {
			$c.append(el('span', 'fs-syscore' + (v >= 90 ? ' is-crit' : (v >= 75 ? ' is-warn' : ''))).attr('title', T('Core %s', i) + ': ' + Math.round(v) + '%')
				.append(el('i', '').css('height', Math.max(4, Math.min(100, v)) + '%')));
		});
		return $c;
	}

	function cpu(c) {
		var $card = el('div', 'fs-sys-card fs-sys-cpu');
		var $use = el('div', 'fs-sys-use').append(el('span', 'fs-sys-cap', T('CPU') + (c.count ? ' · ' + (c.count === 1 ? T('1 core') : T('%s cores', c.count)) : '')));
		$use.append(el('b', 'fs-sys-big', c.usage == null ? F.dash : c.usage.toFixed(1)).append(c.usage == null ? null : el('small', '', '%')));
		var $top = el('div', 'fs-sys-cputop').append($use);
		if ((c.cores || []).length > 1) $top.append(cores(c.cores));
		$card.append($top);
		if (c.load) {
			var $load = el('div', 'fs-sys-loads');
			[T('Load 1 m'), T('5 m'), T('15 m')].forEach(function (label, i) {
				$load.append(el('div', '').append(el('span', '', label), el('b', '', Number(c.load[i]).toFixed(2))));
			});
			$card.append($load);
		}
		var $split = el('div', 'fs-sys-split');
		function part(label, value) { $split.append(el('span', '', label + ' ').append(el('b', '', value))); }
		if (c.user != null) {
			part(T('user'), F.pct(c.user, 1));
			part(T('system'), F.pct(c.system, 1));
			part(T('interrupt'), F.pct(c.interrupt, 1));
		}
		if (c.freq_mhz) part(T('clock'), c.freq_mhz + (c.freq_max_mhz ? ' / ' + c.freq_max_mhz : '') + ' MHz');
		if ($split.children().length) $card.append($split);
		return $card;
	}

	function tile(label, used, total, sub) {
		var pct = (total > 0 && used != null) ? used / total * 100 : null;
		return el('div', 'fs-sys-card fs-sys-tile').append(
			el('div', 'fs-sys-tilehead').append(el('span', 'fs-sys-cap', label), el('b', '', F.pct(pct))),
			FS.chart.meter(pct, { label: label }), el('small', '', sub));
	}

	function load(w) {
		var s = w.state.stats, $tiles = el('div', 'fs-sys-tiles');
		var bytes = function (o) { return T('%s of %s', F.bytes(o.used_bytes), F.bytes(o.total_bytes)); };
		$tiles.append(tile(T('Memory'), s.memory.used_bytes, s.memory.total_bytes, bytes(s.memory)));
		if (s.swap && s.swap.total_bytes > 0) $tiles.append(tile(T('Swap'), s.swap.used_bytes, s.swap.total_bytes, bytes(s.swap)));
		$tiles.append(tile(T('States'), s.states.current, s.states.max, T('%s of %s', F.num(s.states.current), F.num(s.states.max))));
		$tiles.append(tile(T('MBUFs'), s.mbuf.used, s.mbuf.max, T('%s of %s', F.num(s.mbuf.used), F.num(s.mbuf.max))));
		w.$body.find('.fs-sysload').empty().append(cpu(s.cpu), $tiles);
	}

	/* "(system): text" or "admin@192.0.2.1 (Local Database): text" -> [text, who] */
	function change(text) {
		var m = /^(\([^)]*\)\S*|\S+@\S+(?: \([^)]*\))?): ([\s\S]+)$/.exec(text || '');
		return m ? [m[2], m[1].replace(/^\(([^)]*)\)/, '$1')] : [text || '', ''];
	}

	function changed(w) {
		var r = w.state.info.config_revision, $c = w.$body.find('.fs-sys-change').empty();
		$c.prop('hidden', !(r && r.time));
		if (!r || !r.time) return;
		var c = change(r.description);
		var $t = el('div', '').append(el('div', 'fs-sys-changehead').append(el('strong', '', T('Config changed')),
			el('span', '', F.ago(new Date(r.time * 1000).toISOString()))));
		if (c[0]) $t.append(el('div', 'fs-sys-changetext', c[0] + ' ').append(c[1] ? el('span', 'fs-muted', '(' + c[1] + ')') : null));
		$c.append('<i class="fa-regular fa-clock" aria-hidden="true"></i>', $t);
	}

	/* ------------------------------------------------------------- tabs */

	function row($dl, label, value, small, dot) {
		if (value == null || value === '' || (Array.isArray(value) && !value.length)) return;
		var $dd = el('dd', '');
		if (dot) $dd.append(el('span', 'fs-dot').attr({ 'data-status': dot, 'aria-hidden': 'true' }));
		$dd.append(document.createTextNode(Array.isArray(value) ? value.join(', ') : String(value)));
		if (small) $dd.append(el('small', '', small));
		$dl.append(el('div', '').append(el('dt', '', label), $dd));
	}

	/* "1 package(s) x 8 core(s)" -> "1 package × 8 cores" */
	function topology(text) {
		return (text || '').replace(/(\d+) ([a-z ]+)\(s\)/g, function (m, n, word) { return n + ' ' + word + (n === '1' ? '' : 's'); }).replace(/ x /g, ' × ');
	}

	var TABS = [
		['hw', T('Hardware'), function ($dl, d) {
			row($dl, T('Platform'), d.hardware, d.serial ? T('Serial') + ' ' + d.serial : '');
			row($dl, T('CPU'), d.cpu, topology(d.cpu_packages) || T('%s CPUs', d.cpu_count));
			row($dl, T('BIOS'), [d.bios.vendor, d.bios.version].filter(Boolean).join(' '), [d.bios.date, d.boot_method].filter(Boolean).join(' · '));
			row($dl, T('Microcode'), d.microcode);
		}],
		['sw', T('Software'), function ($dl, d) {
			row($dl, T('Version'), d.product + ' ' + d.version, d.arch);
			row($dl, T('Kernel'), d.kernel, d.build_time ? T('Built') + ' ' + F.datetime(d.build_time) : '');
			row($dl, T('DNS servers'), d.dns_servers);
			row($dl, T('Time zone'), d.timezone);
		}],
		['sec', T('Security'), function ($dl, d) {
			if (d.pti !== null) row($dl, T('Kernel PTI'), d.pti ? T('Enabled') : T('Disabled'), '', d.pti ? 'ok' : 'off');
			if (d.mds) row($dl, T('MDS mitigation'), d.mds, '', d.mds === 'inactive' ? 'off' : 'ok');
			var active = (d.crypto || []).filter(function (c) { return c.active; }).map(function (c) { return c.name; });
			row($dl, T('Crypto'), active.length ? active.join(', ') : T('none active'), (d.crypto_instructions || []).join(', '));
		}]
	];

	function showTab(w, key, focus) {
		w.state.tab = key;
		w.$body.find('.fs-sys-tabs [role=tab]').each(function () {
			var on = $(this).attr('data-tab') === key;
			$(this).attr({ 'aria-selected': on ? 'true' : 'false', tabindex: on ? 0 : -1 });
			if (on && focus) this.focus();
		});
		w.$body.find('.fs-sys-panel').each(function () { this.classList.toggle('is-current', $(this).attr('data-tab') === key); });
	}

	function tabs(w) {
		var $list = el('div', 'fs-sys-tabs').attr({ role: 'tablist', 'aria-label': T('System details') }), $panels = el('div', 'fs-sys-panels');
		TABS.forEach(function (t) {
			var id = 'fs-sys-' + w.id + '-' + t[0];
			$list.append(el('button', '', t[1]).attr({ type: 'button', role: 'tab', id: id + '-tab', 'data-tab': t[0], 'aria-controls': id }));
			$panels.append(el('div', 'fs-sys-panel').attr({ role: 'tabpanel', id: id, 'data-tab': t[0], 'aria-labelledby': id + '-tab' }).append(el('dl', 'fs-kv')));
		});
		$list.on('click', '[role=tab]', function () { showTab(w, $(this).attr('data-tab')); });
		$list.on('keydown', '[role=tab]', function (e) {
			var keys = TABS.map(function (t) { return t[0]; }), i = keys.indexOf($(this).attr('data-tab'));
			var to = { ArrowRight: (i + 1) % keys.length, ArrowLeft: (i + keys.length - 1) % keys.length, Home: 0, End: keys.length - 1 }[e.key];
			if (to === undefined) return;
			e.preventDefault();
			showTab(w, keys[to], true);
		});
		return el('div', 'fs-sys-more').append($list, $panels);
	}

	function facts(w) {
		TABS.forEach(function (t) {
			t[2](w.$body.find('.fs-sys-panel[data-tab=' + t[0] + '] .fs-kv').empty(), w.state.info);
		});
	}

	function render(w) {
		if (!w.state.info || !w.$body.find('.fs-sys-hero').length) return;
		hero(w);
		changed(w);
		if (w.state.stats) load(w);
	}

	D.define('system', {
		mount: function (w) {
			w.state.verAt = 0;
			w.state.infoAt = 0;
			w.$body.append(el('div', 'fs-sys').append(el('div', 'fs-sys-hero'), el('div', 'fs-sysload'),
				el('div', 'fs-sys-change').prop('hidden', true), tabs(w)));
			showTab(w, TABS[0][0]);
		},
		load: function (w) {
			var jobs = [FS.api.get('/status/system').then(function (r) { w.state.stats = r.data; })];
			var info = Promise.resolve();
			if (Date.now() - w.state.infoAt > INFO_EVERY) {
				w.state.infoAt = Date.now();
				info = FS.api.get('/system/info').then(function (r) {
					w.state.info = r.data;
					facts(w);
				});
				jobs.push(info);
			}
			/* The update check asks the internet, so the widget does not wait for it: the tag says "Checking for updates" until then. */
			if (Date.now() - w.state.verAt > VERSION_EVERY) {
				w.state.verAt = Date.now();
				info.then(function () {
					/* System > Update > Update Settings > Dashboard Check is off: never ask */
					if (w.state.info && w.state.info.update_check === false) {
						w.state.version = null;
						return;
					}
					return FS.api.get('/system/version').then(function (r) {
						w.state.version = r.data;
					}, function (e) {
						/* no Update Center privilege: leave the tag out */
						w.state.version = (e.status === 403 || e.status === 404) ? null : { error: e.message };
					});
				}).then(function () { render(w); }, function () { w.state.verAt = 0; });
			}
			return Promise.all(jobs).then(function () { render(w); });
		}
	});
})(jQuery, window.FS, window.FSDashboard);
