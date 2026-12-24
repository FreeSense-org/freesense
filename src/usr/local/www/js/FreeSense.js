/*
 * FreeSense.js
 *
 * part of FreeSense (https://www.freesense.org)
 * Copyright (c) 2004-2013 BSD Perimeter
 * Copyright (c) 2013-2016 Electric Sheep Fencing
 * Copyright (c) 2014-2026 Rubicon Communications, LLC (Netgate)
 * Copyright (c) 2025-2026 The FreeSense Project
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
 * This file should only contain functions that will be used on more than 2 pages
 */

$(function() {
	// Attach collapsable behaviour to select options
	(function()
	{
		var selects = $('select[data-bs-toggle="collapse"]');

		selects.on('change', function(){
			var options = $(this).find('option');
			var selectedValue = $(this).find(':selected').val();

			options.each(function(){
				if ($(this).val() == selectedValue)
					return;

				targets = $('.toggle-'+ $(this).val() +'.show:not(.toggle-'+ selectedValue +')');

				// Hide related collapsables which are visible (BS5 .show)
				targets.each(function() {
					bootstrap.Collapse.getOrCreateInstance(this, {toggle: false}).hide();
				});

				// Disable all invisible inputs
				targets.find(':input').prop('disabled', true);
			});

			var shownTargets = $('.toggle-' + selectedValue);
			shownTargets.each(function() {
				bootstrap.Collapse.getOrCreateInstance(this, {toggle: false}).show();
			});
			shownTargets.find(':input').prop('disabled', false);
		});

		// Trigger change to open currently selected item
		selects.trigger('change');
	})();


	// Add +/- buttons to certain Groups; to allow adding multiple entries
	// This time making the buttons col-2 wide so they can fit on the same line as the
	// rest of the group (providing the total width of the group is col-8 or less)
	(function()
	{
		var groups = $('div.form-group.user-duplication-horiz');
		var controlsContainer = $('<div class="col-sm-2"></div>');
		var plus = $('<a class="btn btn-sm btn-outline-secondary"><i class="fa-solid fa-plus icon-embed-btn"></i>Add</a>');
		var minus = $('<a class="btn btn-sm btn-outline-danger"><i class="fa-solid fa-trash-can icon-embed-btn"></i>Delete</a>');

		minus.on('click', function(){
			$(this).parents('div.form-group').remove();
		});

		plus.on('click', function(){
			var group = $(this).parents('div.form-group');

			var clone = group.clone(true);
			clone.find('*').val('');
			clone.appendTo(group.parent());
		});

		groups.each(function(idx, group){
			var controlsClone = controlsContainer.clone(true).appendTo(group);
			minus.clone(true).appendTo(controlsClone);

			if (group == group.parentNode.lastElementChild)
				plus.clone(true).appendTo(controlsClone);
		});
	})();

	// Add +/- buttons to certain Groups; to allow adding multiple entries
	(function()
	{
		var groups = $('div.form-group.user-duplication');
		var controlsContainer = $('<div class="col-sm-10 col-sm-offset-2 controls"></div>');
		var plus = $('<a class="btn btn-sm btn-outline-secondary"><i class="fa-solid fa-plus icon-embed-btn"></i>Add</a>');
		var minus = $('<a class="btn btn-sm btn-outline-danger"><i class="fa-solid fa-trash-can icon-embed-btn"></i>Delete</a>');

		minus.on('click', function(){
			$(this).parents('div.form-group').remove();
		});

		plus.on('click', function(){
			var group = $(this).parents('div.form-group');

			var clone = group.clone(true);
			clone.find('*').removeAttr('value');
			clone.appendTo(group.parent());
		});

		groups.each(function(idx, group){
			var controlsClone = controlsContainer.clone(true).appendTo(group);
			minus.clone(true).appendTo(controlsClone);

			if (group == group.parentNode.lastElementChild)
				plus.clone(true).appendTo(controlsClone);
		});
	})();

	// Add +/- buttons to certain Groups; to allow adding multiple entries
	(function()
	{
		var groups = $('div.form-listitem.user-duplication');
		var fg = $('<div class="form-group"></div>');
		var controlsContainer = $('<div class="col-sm-10 col-sm-offset-2 controls"></div>');
		var plus = $('<a class="btn btn-sm btn-outline-secondary"><i class="fa-solid fa-plus icon-embed-btn"></i>Add</a>');
		var minus = $('<a class="btn btn-sm btn-outline-danger"><i class="fa-solid fa-trash-can icon-embed-btn"></i>Delete</a>');

		minus.on('click', function(){
			var groups = $('div.form-listitem.user-duplication');
			if (groups.length > 1) {
				$(this).parents('div.form-listitem').remove();
			}
		});

		plus.on('click', function(){
			var group = $(this).parents('div.form-listitem');
			var clone = group.clone(true);
			bump_input_id(clone);
			clone.appendTo(group.parent());
		});

		groups.each(function(idx, group){
			var fgClone = fg.clone(true).appendTo(group);
			var controlsClone = controlsContainer.clone(true).appendTo(fgClone);
			minus.clone(true).appendTo(controlsClone);
			plus.clone(true).appendTo(controlsClone);
		});
	})();

	// Automatically change IpAddress mask selectors to 128/32 options for IPv6/IPv4 addresses
	$('span.pfIpMask + select').each(function (idx, select){
		var input = $(select).prevAll('input[type=text]');

		input.on('change', function(e){
			var isV6 = (input.val().indexOf(':') != -1), min = 0, max = 128;

			if (!isV6)
				max = 32;

			if (input.val() == "") {
				return;
			}

			var attr = $(select).attr('disabled');

			// Don't do anything if the mask selector is disabled
			if (typeof attr === typeof undefined || attr === false) {
				// Eat all of the options with a value greater than max. We don't want them to be available
				while (select.options[0].value > max)
					select.remove(0);

				if (select.options.length < max) {
					for (var i=select.options.length; i<=max; i++)
						select.options.add(new Option(i, i), 0);

					if (isV6) {
						// Make sure index 0 is selected otherwise it will stay in "32" for V6
						select.options.selectedIndex = "0";
					}
				}
			}
		});

		// Fire immediately
		input.change();
	});

	// Add confirm to all btn-danger buttons and fa-trash-can icons
	// Use element title in the confirmation message, or if not available
	// the element value
	$('.btn-danger, .fa-trash-can').on('click', function(e){
		if (($(this).hasClass('no-confirm')) || ($(this).hasClass('icon-embed-btn'))) {
			return;
		}

		// Anchors using the automatic get2post system (FreeSenseHelpers.js) perform the confirmation dialog
		// in those functions, including icons nested inside such an anchor. Elements with
		// data-fs-confirm use the shared confirmation modal (freesense-ui.js).
		if ($(this).closest('[usepost], [data-fs-confirm]').length) {
			return;
		}

		var msg = (this.textContent || '').trim().toLowerCase();

		if (!msg)
			var msg = (this.value || '').trim().toLowerCase();

		var q = 'Are you sure you wish to '+ msg +'?';

		if ($(this).attr('title') != undefined)
			q = 'Are you sure you wish to '+ $(this).attr('title').toLowerCase() + '?';

		if (!confirm(q)) {
			e.preventDefault();
			e.stopPropagation();	// Don't leave ancestor(s) selected.
		}
	});

	// Add toggle-all when there are multiple checkboxes
	$('.control-label + .checkbox.multi').each(function() {
		var a = $('<a name="btntoggleall" class="btn btn-sm btn-outline-secondary"><i class="fa-regular fa-square-check icon-embed-btn"></i>Toggle All</a>');

		a.on('click', function() {
			var wrap = $(this).parents('.form-group').find('.checkbox.multi'),
				all = wrap.find('input[type=checkbox]'),
				checked = wrap.find('input[type=checkbox]:checked');

			all.prop('checked', (all.length != checked.length));
		});

		if ( ! $(this).parent().hasClass("notoggleall")) {
			a.appendTo($(this));
		}
	});

	// The need to NOT hide the advanced options if the elements therein are not set to the system
	// default values makes it better to handle advanced option hiding in each PHP file so this is being
	// disabled for now by changing the class name it acts on to "auto-advanced"

	// Hide advanced inputs by default
	if ($('.auto-advanced').length > 0)
	{
		var advButt = $('<a id="toggle-advanced" class="btn btn-secondary">toggle advanced options</a>');
		advButt.on('click', function() {
			$('.advanced').parents('.form-group').each(function() {
				bootstrap.Collapse.getOrCreateInstance(this, {toggle: false}).toggle();
			});
		});

		var bar = $('#save').closest('.fs-actionbar');
		if (bar.length) {
			advButt.prependTo(bar);	// Save stays last
		} else {
			advButt.insertAfter($('#save'));
		}

		$('.auto-advanced').parents('.form-group').each(function() {
			bootstrap.Collapse.getOrCreateInstance(this, {toggle: true});
		});
	}

	// Enable popovers globally + allow table markup through the sanitizer
	// (native Bootstrap 5). The [data-toggle=...] legacy selector is kept only
	// for package pages that still ship pre-sweep BS3 markup.
	if (window.bootstrap && window.bootstrap.Popover) {
		var allow = window.bootstrap.Tooltip.Default.allowList;
		allow.table = []; allow.thead = []; allow.tbody = [];
		allow.tr = ['class']; allow.th = ['style']; allow.td = ['style'];

		document.querySelectorAll('[data-toggle="popover"], [data-bs-toggle="popover"]').forEach(function(el){
			window.bootstrap.Popover.getOrCreateInstance(el, { delay: {show: 50, hide: 400}, html: true });
		});
	}

	// Force correct initial state for toggleable checkboxes
	$('input[type=checkbox][data-bs-toggle="collapse"]:not(:checked)').each(function() {
		$( $(this).data('bs-target') ).addClass('collapse');
	});

	$('input[type=checkbox][data-toggle="disable"]:not(:checked)').each(function() {
		$( $(this).data('target') ).prop('disabled', true);
	});

	$('.table-rowdblclickedit>tbody>tr').dblclick(function () {
		// fs_row_actions() edit link (icon inside the anchor) or a legacy pencil anchor;
		// rows without one (empty state, separators) do nothing
		var edit = $(this).find('a.fa-pencil, a:has(> .fa-pencil)').first();
		if (edit.length) {
			edit[0].click();
		}
	});

	// Focus the first text field of a form page
	// (page content only: not buttons, selects, checkboxes or list search boxes,
	// which would show a focus ring on load; "/" focuses list search).
	// Not on touch / coarse-pointer devices: focusing pops up the on-screen
	// keyboard and scrolls the page on phones and tablets.
	var coarsePointer = window.matchMedia &&
		(window.matchMedia('(pointer: coarse)').matches || window.matchMedia('(hover: none)').matches);
	if (!coarsePointer) {
		$('.fs-main').find('input:enabled:visible, textarea:enabled:visible')
			.not('[type=button], [type=submit], [type=reset], [type=checkbox], [type=radio], [type=search], [type=file], [readonly]')
			// never a field inside a dashboard widget: it would scroll the dashboard to that widget
			.filter(function () { return !$(this).closest('[id^="widgets-col"]').length; })
			.first().trigger('focus');
	} else if (document.activeElement && document.activeElement.matches('.fs-main [autofocus]')) {
		// same for fields that carry the autofocus attribute (diagnostic tools)
		document.activeElement.blur();
	}

	/*
	 * Automatic top bar (body.fs-menu-auto): names while they fit, then a
	 * tighter bar (fs-menu-tight), then icons only (fs-menu-icons). Measured,
	 * so it holds for every page width, zoom level and language.
	 */
	(function () {
		var body = document.body, bar = document.getElementById('pf-navbar');
		var menu = bar && bar.querySelector('.fs-topbar-menu');
		if (!body.classList.contains('fs-menu-auto') || !menu) {
			return;
		}
		/* The menu has its own row: it fits when its items fit that row. */
		var fits = function () {
			return menu.scrollWidth <= bar.clientWidth;
		};
		var fit = function () {
			body.classList.remove('fs-menu-tight', 'fs-menu-icons');
			if (window.innerWidth < 992 || fits()) {
				return;
			}
			body.classList.add('fs-menu-tight');
			if (!fits()) {
				body.classList.add('fs-menu-icons');
			}
		};
		var t;
		fit();
		window.addEventListener('resize', function () { clearTimeout(t); t = setTimeout(fit, 120); });
		if (document.fonts && document.fonts.ready) {
			document.fonts.ready.then(fit);
		}
	}());

	/* Notifications panel: dismiss one, or all; the bell turns green when nothing is left. */
	$(document).on('click', '[data-fs-notice-close]', function (ev) {
		ev.preventDefault();
		var btn = $(this), id = String(btn.attr('data-fs-notice-close')), panel = btn.closest('.fs-notif');
		btn.prop('disabled', true);
		$.post('/index.php', {closenotice: id}).done(function () {
			var items = (id === 'all') ? panel.find('.fs-notif-item') : btn.closest('.fs-notif-item');
			items.remove();
			var left = panel.find('.fs-notif-item').length, toggle = $('#fs-notif-toggle');
			toggle.find('.badge').text(left).prop('hidden', left === 0);
			if (left === 0) {
				toggle.addClass('is-clear');
				panel.find('.fs-notif-list, .fs-notif-clear').remove();
				panel.append($('<div class="fs-notif-empty"><i class="fa-solid fa-circle-check" aria-hidden="true"></i><span></span></div>')
				    .find('span').text(panel.attr('data-empty') || 'No notifications.').end());
			}
		}).fail(function () { btn.prop('disabled', false); });
	});

	$(".resizable").each(function() {
		$(this).css('height', 80).resizable({minHeight: 80, minWidth: 200}).parent().css('padding-bottom', 0);
		$(this).css('height', 78);
	});

	// Modern queue-tree (replaces vendor/tree/tree.js, retired 2026-07):
	// carets on nodes with children, a leaf dot otherwise, current node marked.
	document.querySelectorAll('ul.tree').forEach(function(tree) {
		tree.querySelectorAll('li').forEach(function(li) {
			var childList = li.querySelector(':scope > ul');
			var link = li.querySelector(':scope > a');
			if (link && link.getAttribute('href') ===
			    (window.location.pathname.split('/').pop() + window.location.search)) {
				li.classList.add('active');
			}
			var marker;
			if (childList) {
				li.classList.add('has-children');
				marker = document.createElement('button');
				marker.type = 'button';
				marker.className = 'tree-caret';
				marker.setAttribute('aria-label', 'Toggle branch');
				marker.setAttribute('aria-expanded', 'true');
				marker.addEventListener('click', function(e) {
					e.preventDefault();
					e.stopPropagation();
					li.classList.toggle('closed');
					marker.setAttribute('aria-expanded', String(!li.classList.contains('closed')));
				});
			} else {
				marker = document.createElement('span');
				marker.className = 'tree-leaf';
			}
			li.insertBefore(marker, li.firstChild);
		});
	});

	// Run in-page defined events
	while (func = window.events.shift())
		func();
});

// Implement data-toggle=disable
// Source: https://github.com/visionappscz/bootstrap-ui/blob/master/src/js/disable.js
;(function($, window, document) {
	'use strict';

	var Disable = function($element) {
		this.$element = $element;
	};

	Disable.prototype.toggle = function() {
		this.$element.prop('disabled', !this.$element.prop('disabled'));
	};

	function Plugin(options) {
		$(document).trigger('toggle.sui.disable');

		this.each(function() {
			var $this = $(this);
			var data = $this.data('sui.disable');

			if (!data) {
				$this.data('sui.disable', (data = new Disable($this)));
			}

			if (options === 'toggle') {
				data.toggle();
			}
		});

		$(document).trigger('toggled.sui.disable');

		return this;
	}

	var old = $.fn.disable;

	$.fn.disable = Plugin;
	$.fn.disable.Constructor = Disable;

	$.fn.disable.noConflict = function() {
		$.fn.disable = old;
		return this;
	};

	(function(Plugin, $, window) {
		$(window).on("load", function() {
			var $controls = $('[data-toggle=disable]');

			$controls.each(function() {
				var $this = $(this);
				var eventType = $this.data('disable-event');
				if (!eventType) {
					eventType = 'change';
				}
				$this.on(eventType + '.sui.disable.data-api', function() {
					Plugin.call($($this.data('target')), 'toggle');
				});
			});
		});
	}(Plugin, $, window, document));
}(jQuery, window, document));
