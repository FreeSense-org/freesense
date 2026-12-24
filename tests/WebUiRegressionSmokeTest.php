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

echo "WebUiRegressionSmokeTest: OK\n";
