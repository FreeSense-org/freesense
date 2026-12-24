<?php
/*
 * Standalone CI regression test for WebUI page bugs that were found by
 * tracing the pages (reboot prompt, bulk selection, wizards, forms, polling);
 * run with `php tests/WebUiRegressionSmokeTest.php`.
 */

$root = dirname(__DIR__);
$www = "{$root}/src/usr/local/www";
$inc = "{$root}/src/usr/local/FreeSense/include/www";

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

function gettext($s) { return $s; }

/* "Reboot now?" prompts post a method Diagnostics > Reboot knows, and an unknown one never shows "Rebooting". */
function diag_reboot_fsck_available() { return false; }
eval(fn_source(file_get_contents("{$inc}/diag_system.inc"), 'diag_reboot_modes'));
$modes = diag_reboot_modes()['modes'];
foreach (['system_advanced_misc.php', 'system_advanced_network.php'] as $page) {
	check(preg_match("/postSubmit\(\{rebootmode : '([^']*)'/", file_get_contents("{$www}/{$page}"), $m) === 1 && isset($modes[$m[1]]),
	    "{$page} posts an offered reboot method");
}
$reboot = file_get_contents("{$www}/diag_reboot.php");
check(strpos($reboot, "array_key_exists(\$_POST['rebootmode'], \$modeslist)") < strpos($reboot, 'include("head.inc");') &&
    strpos($reboot, 'if ($rebooting):') !== false, 'diag_reboot.php checks the method before the page starts');

/* Select all leaves out the rows the list search hides. */
foreach (['firewall_rules.php', 'firewall_nat.php', 'firewall_nat_out.php', 'firewall_nat_1to1.php', 'firewall_nat_npt.php'] as $page) {
	check(strpos(file_get_contents("{$www}/{$page}"), "prop('checked', checkedStatus && !this.closest('tr').hidden)") !== false,
	    "{$page}: select all skips hidden rows");
}

/* A form with an input error is shown again as it was filled in. */
$ntpd = file_get_contents("{$inc}/services_ntpd.inc");
foreach (['ntpd_settings_from_post', 'ntpd_timeserver_rows_from_post', 'ntpd_refclock_from_post'] as $fn) {
	eval(fn_source($ntpd, $fn));
}
$p = ntpd_settings_from_post(['ntporphan' => '99', 'leaptext' => "a\nb", 'serverauthkey' => 'k', 'interface' => ['lan'], 'ntpminpoll' => '6']);
check(($p['enable'] === 'disabled') && ($p['orphan'] === '99') && (base64_decode($p['leapsec']) === "a\nb") &&
    (base64_decode($p['serverauthkey']) === 'k') && ($p['interface'] === ['lan']) && ($p['ntpminpoll'] === '6'), 'NTP settings keep the posted values');
check(ntpd_settings_from_post(['enable' => 'yes'])['enable'] === 'enabled' && ntpd_settings_from_post([])['interface'] === [], 'NTP enable and no interface');
$rows = ntpd_timeserver_rows_from_post(['server0' => 'bad name', 'servistype0' => 'peer', 'servprefer0' => 'yes', 'server1' => '', 'server2' => 'b'], 10);
check((count($rows) === 2) && ($rows[0] === ['server' => 'bad name', 'prefer' => true, 'noselect' => false, 'auth' => false, 'type' => 'peer']) &&
    ($rows[1]['type'] === 'server') && (count(ntpd_timeserver_rows_from_post([], 10)) === 1), 'NTP server rows keep the posted values, with at least one row');
$p = ntpd_refclock_from_post(['gpstype' => 'Generic', 'gpsfudge1' => 'x', 'gpsminpoll' => '4', 'gpsnmea' => ['1', '4'], 'gpsprefer' => 'yes', 'gpsinitcmd' => '$A', 'extstatus' => 'yes'], 'gps');
check(($p['type'] === 'Generic') && ($p['fudge1'] === 'x') && ($p['gpsminpoll'] === '4') && ($p['nmea'] === 5) && empty($p['prefer']) &&
    (base64_decode($p['initcmd']) === '$A') && ($p['extstatus'] === 'yes'), 'the GPS form keeps the posted values');
check(ntpd_refclock_from_post([], 'gps')['prefer'] === 'on', 'an unticked "prefer this clock" stays unticked');
$p = ntpd_refclock_from_post(['ppsfudge1' => 'x', 'ppsminpoll' => '4', 'ppsflag2' => 'yes'], 'pps');
check(($p['fudge1'] === 'x') && ($p['ppsminpoll'] === '4') && ($p['flag2'] === 'yes'), 'the PPS form keeps the posted values');
check(strpos(file_get_contents("{$www}/firewall_virtual_ip_edit.php"), '$pconfig = $_POST;') !== false, 'the virtual IP form keeps the posted values');

/* A typed password is asked for again after an input error; the placeholder would save as "unchanged". */
define('DMYPWD', '********');
spl_autoload_register(function ($class) use ($www) {
	if (strpos($class, 'Form') === 0) {
		require_once("{$www}/classes/" . (($class === 'Form') ? 'Form' : 'Form/' . substr($class, 5)) . '.class.php');
	}
});
$shown = function (string $typed, array $errors): string {
	$_POST = ['pw' => $typed];
	$GLOBALS['input_errors'] = $errors;
	return (new Form_Section('s'))->addPassword(new Form_Input('pw', 'Password', 'password', $typed))->getValue();
};
check($shown('new-secret', ['bad host']) === '', 'a password typed before an input error is asked for again');
check($shown(DMYPWD, ['bad host']) === DMYPWD, 'an unchanged password stays unchanged after an input error');
check($shown('new-secret', []) === DMYPWD, 'a saved password shows as the placeholder');

echo "WebUiRegressionSmokeTest: OK\n";
