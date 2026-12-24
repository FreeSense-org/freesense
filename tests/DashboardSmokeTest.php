<?php
/*
 * Standalone CI regression test for the dashboard (index.php,
 * src/usr/local/FreeSense/include/www/dashboard.inc, the widgets in
 * src/usr/local/www/widgets/); run with `php tests/DashboardSmokeTest.php`.
 */

$root = dirname(__DIR__);
$www = "{$root}/src/usr/local/www";
$inc = file_get_contents("{$root}/src/usr/local/FreeSense/include/www/dashboard.inc");

function check($condition, $message) {
	if (!$condition) {
		fwrite(STDERR, "FAIL: {$message}\n");
		exit(1);
	}
}

function fn_source($code, $name) {
	$start = strpos($code, "function {$name}(");
	check($start !== false, "function {$name}() exists");
	return substr($code, $start, strpos($code, "\n}\n", $start) - $start) . "\n}\n";
}

define('DASHBOARD_SIZES', ['sm', 'md', 'lg', 'xl', 'full']);
define('DASHBOARD_SETTING_TYPES', ['select', 'checkbox', 'number', 'text', 'interface', 'interfaces']);
eval(fn_source($inc, 'dashboard_manifest_parse'));
eval(fn_source($inc, 'dashboard_default_layout'));

/* Manifest parsing */
check(dashboard_manifest_parse('{"title":"X","page":"index.php"}', 'x') !== null, 'a minimal manifest');
check(dashboard_manifest_parse('{"title":"X","page":"index.php"}', '../x') === null, 'the type must be a plain name');
check(dashboard_manifest_parse('{"type":"y","title":"X","page":"index.php"}', 'x') === null, 'the type must match the file');
check(dashboard_manifest_parse('{"title":"X"}', 'x') === null, 'a manifest needs the page whose privilege it uses');
check(dashboard_manifest_parse('{"title":"X","page":"javascript:alert(1)"}', 'x') === null, 'the page is a .php page name');
check(dashboard_manifest_parse('not json', 'x') === null, 'bad JSON');
check(dashboard_manifest_parse('{"title":"X","page":"pkg.php?xml=bind.xml"}', 'x')['page'] === 'pkg.php?xml=bind.xml', 'a package page with its query');
check(dashboard_manifest_parse('{"title":"X","page":"pkg.php?xml=<b>"}', 'x') === null, 'a page query is plain characters only');
$m = dashboard_manifest_parse('{"title":"X","page":"index.php","sizes":["huge","lg","md"],"size":"sm","every":99999,"icon":"bad icon",' .
    '"link":"javascript:x","settings":[{"key":"title","type":"text","label":"T"},{"key":"ok","type":"select","label":"S","options":[[1,"a"],["bad"]]},' .
    '{"key":"Bad Key","type":"text","label":"B"},{"key":"e","type":"eval","label":"E"}]}', 'x');
check($m['sizes'] === ['md', 'lg'] && $m['size'] === 'md' && $m['every'] === 3600 && $m['icon'] === 'fa-puzzle-piece' && $m['link'] === '',
    'sizes, size, refresh, icon and link are normalised');
check(count($m['settings']) === 1 && $m['settings'][0]['key'] === 'ok' && $m['settings'][0]['options'] === [[1, 'a']],
    'only valid settings (not title, not unknown types or keys) and options survive');

/* Every core widget: a valid manifest and a script that registers it */
$catalogue = [];
foreach (glob("{$www}/widgets/*.widget.json") as $file) {
	$type = basename($file, '.widget.json');
	$m = dashboard_manifest_parse(file_get_contents($file), $type);
	check($m !== null, "{$type}.widget.json is a valid manifest");
	check(file_exists("{$root}/src/usr/local/www/" . strtok($m['page'], '?')), "{$type} names an existing page ({$m['page']})");
	$js = (string)@file_get_contents("{$www}/widgets/{$type}.js");
	check(strpos($js, "D.define('{$type}', {") !== false, "{$type}.js registers the widget");
	check(strpos($js, '.innerHTML') === false && strpos($js, 'eval(') === false, "{$type}.js builds its DOM without innerHTML or eval");
	$catalogue[$type] = $m;
}
foreach (['system', 'resources', 'interfaces', 'interface-detail', 'traffic', 'gateways', 'services', 'thermal', 'storage', 'zfs', 'notices',
    'firewall-log', 'states', 'top-talkers', 'dhcp-leases', 'vpn', 'carp', 'ntp', 'dyndns', 'smart', 'wol', 'captive-portal', 'packages', 'quick-actions'] as $type) {
	check(isset($catalogue[$type]), "core widget {$type} exists");
}

/* The default layout follows the 1.x two-column default */
$layout = dashboard_default_layout($catalogue);
check(array_column($layout, 'type') === ['system', 'interfaces', 'traffic', 'gateways', 'services'] &&
    array_unique(array_column($layout, 'size')) === ['lg'], 'the default layout: System, Traffic beside Interfaces, Gateways, Services (Resources only from the catalogue)');
check((array)$layout[2]['settings'] === ['interface' => 'wan'], 'the default traffic widget shows WAN');
check(count(dashboard_default_layout(['services' => $catalogue['services']])) === 1, 'widgets the user may not use are left out');

/* The page shell */
$index = file_get_contents("{$www}/index.php");
check(strpos($index, "require_once('dashboard.inc');") !== false && strpos($index, '$catalogue = dashboard_catalogue();') !== false, 'index.php lists the catalogue');
check(strpos($index, 'JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT') !== false, 'the page config is safe inside a script tag');
check(strpos($index, 'data-fs-dash-reset') !== false && strpos($index, 'fs-dash-editbar') !== false, 'the edit bar has Reset to default');
check(strpos($index, 'register_ajax') === false && strpos($index, 'widgets/sequence') === false && strpos($index, '.widget.php') === false,
    'no trace of the 1.x widget system');
check(strpos($inc, '!isAllowedPage($m[\'page\'])') !== false, 'the catalogue only offers widgets whose page the user may open');
$core = file_get_contents("{$www}/js/fs-core.js");
check(strpos($core, "fetch(url, init)") !== false && strpos($core, "'X-CSRF-Token': csrf()") !== false && strpos($core, "'/api/v1/batch'") !== false,
    'the API client uses fetch with the session token and batches GETs');
check(strpos($core, '(ms !== undefined && ms <= FAST_MS ? fast : alone).push(j)') !== false && strpos($core, 'while (busy < LANES && alone.length)') !== false,
    'only sources known to be fast share a batch, so a slow widget holds up no other, and few requests run at once');
$sys = file_get_contents("{$www}/widgets/system.js");
check(strpos($sys, 'jobs.push(info.then(') === false && strpos($sys, "FS.api.get('/system/version')") !== false,
    'the System widget does not wait for the online update check');
check(strpos(file_get_contents("{$www}/index.php"), "\$dash_config['layout'] = webui_layout_get(") !== false, 'the page brings the saved layout');
$head = file_get_contents("{$www}/head.inc");
$foot = file_get_contents("{$www}/foot.inc");
check(strpos($head, '$fs_page_css') !== false && strpos($foot, '$fs_page_scripts') !== false, 'pages can add stylesheets and scripts');
check(strpos($head, 'dashboardcolumns') === false && strpos($head, 'btnstore') === false, 'head.inc has no dashboard column code');

/* The runtime: a failed first load is built again, a layout that was not read is never saved over, paused widgets still load once */
$run = file_get_contents("{$www}/js/fs-dashboard.js");
check(strpos($run, 'if (inst.state.failed) rebuild(inst);') !== false, 'a widget whose first load failed builds its DOM again');
check(strpos($run, 'if (!layoutKnown) return;') !== false && strpos($run, 'function () { return CFG.defaults; }') === false,
    'a failed layout read neither shows nor saves the default layout');
check(strpos($core, 'if (!paused) runTask(t);') === false, 'a new task loads once while updates are paused');
check(strpos(file_get_contents("{$www}/widgets/notices.js"), "w.\$root.off('click.notices').on('click.notices', '[data-dismiss]'") !== false,
    'Dismiss all, in the footer, is handled');
check(strpos(file_get_contents("{$www}/widgets/system.js"), 'w.state.info.update_check === false') !== false, 'the update check setting is honoured');

/* No 1.x widget settings remain */
foreach (['src/etc/inc/auth.inc', 'src/etc/inc/util.inc', 'src/usr/local/www/guiconfig.inc', 'src/usr/local/www/system.php',
    'src/usr/local/www/account.php', 'src/usr/local/FreeSense/include/www/system_general.inc'] as $f) {
	$s = file_get_contents("{$root}/{$f}");
	check(strpos($s, 'save_widget_settings') === false && strpos($s, 'is_valid_widgetkey(') === false && strpos($s, 'gen_dashboardcolumns_field') === false,
	    "{$f} has no 1.x widget helpers");
}

/* Config upgrade and the ZFS health job */
$up = file_get_contents("{$root}/src/etc/inc/upgrade_config.inc");
$fn = fn_source($up, 'upgrade_245_to_246');
check(strpos($fn, "config_del_path('widgets');") !== false && strpos($fn, "freesense-zfs-notices") !== false, 'the 24.6 upgrade drops the widget config and installs the ZFS check');
check(strpos(file_get_contents("{$root}/src/etc/inc/globals.inc"), "'latest_config' => '24.6',") !== false, 'config version 24.6');
$zfs = file_get_contents("{$root}/src/usr/local/sbin/freesense-zfs-notices");
function gettext($s) { return $s; }
eval(fn_source($zfs, 'zfs_notices_message'));
check(zfs_notices_message(['name' => 'z', 'health' => 'ONLINE', 'errors' => 'No known data errors', 'devices' => [['read_errors' => 0]]]) === null, 'a healthy pool');
check(strpos((string)zfs_notices_message(['name' => 'z', 'health' => 'DEGRADED', 'devices' => []]), 'health DEGRADED') !== false, 'a degraded pool');
check(strpos((string)zfs_notices_message(['name' => 'z', 'health' => 'ONLINE', 'devices' => [['checksum_errors' => 3]]]), 'device errors 3') !== false, 'device errors');


/* Phase 5: one chart library (uPlot via fs-chart) */
foreach (['vendor/d3', 'vendor/nvd3', 'vendor/d3pie', 'vendor/visibility', 'js/traffic-graphs.js', 'ifstats.php', 'graph.php'] as $gone) {
	check(!file_exists("{$www}/{$gone}"), "{$gone} is removed");
}
foreach (['status_graph.php', 'status_logs_filter_summary.php'] as $page) {
	$src = file_get_contents("{$www}/{$page}");
	check(strpos($src, 'd3') === false && strpos($src, "'/js/fs-chart.js'") !== false, "{$page} draws with fs-chart");
}
check(strpos(file_get_contents("{$www}/js/fs-chart.js"), 'FS.chart.donut = function') !== false, 'fs-chart has the donut');

/* Phase 7: per-user navigation layout */
$prefs = file_get_contents("{$root}/src/etc/inc/webui_prefs.inc");
check(strpos($prefs, "'nav' => '/^(top|side)\$/'") !== false && strpos($prefs, "'nav' => (string)(\$d['nav'] ?? 'top')") !== false, 'nav is a validated preference, top by default');
check(strpos($head, "\$fs_user_prefs['nav'] === 'side'") !== false && strpos($head, "'fs-nav-side'") !== false && strpos($head, 'data-fs-side-toggle') !== false, 'head.inc switches the body to the sidebar layout');
check(!file_exists("{$www}/system_user_settings.php") && file_exists("{$www}/account.php"), 'User Settings became the Account page');
$us = file_get_contents("{$www}/account.php");
check(strpos($us, "webui_prefs_put(\$username, \$values)") !== false && strpos($us, "'nav'") !== false && strpos($us, "'language'") !== false, 'Account saves appearance as preferences (outside config.xml)');
check(strpos($us, 'page-system-user-settings') !== false && strpos($us, 'account.php*') !== false, 'the Account page keeps its privilege');
check(strpos($head, 'fs-nav-account') !== false && strpos($head, 'fs-nav-palette') === false && strpos($head, '/account.php') !== false && strpos($head, 'data-fs-accent') !== false,
    'head.inc has the account menu in both layouts; appearance lives on the Account page, not in a top bar button');
check(strpos(file_get_contents("{$root}/src/etc/FreeSense.obsoletedfiles"), '/usr/local/www/system_user_settings.php') !== false, 'the old page is listed as obsolete');
check(strpos(file_get_contents("{$www}/css/_freesense-core.css"), 'body.fs-nav-side > #topmenu.navbar') !== false, 'the sidebar styles exist');

echo "DashboardSmokeTest: OK
";
