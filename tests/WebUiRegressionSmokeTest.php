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
check(preg_match("/postSubmit\(\{rebootmode: '([^']*)'/", file_get_contents("{$www}/js/freesense-ui.js"), $m) === 1 && isset($modes[$m[1]]),
    'fsRebootPrompt() posts an offered reboot method');
foreach (['system_advanced_misc.php', 'system_advanced_network.php', 'system_advanced_performance.php'] as $page) {
	$code = file_get_contents("{$www}/{$page}");
	check(strpos($code, 'fsRebootPrompt(') !== false && strpos($code, 'rebootmode') === false, "{$page} uses the shared reboot prompt");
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

/* The wizards, step by step: the step code runs as wizard.php runs it, on a small config. */
$config = [];
function config_get_path($path, $default = null) {
	$el = $GLOBALS['config'];
	foreach (explode('/', $path) as $key) {
		if (!is_array($el) || !array_key_exists($key, $el)) {
			return $default;
		}
		$el = $el[$key];
	}
	return (($default !== null) && ($el === '')) ? $default : $el;
}
function config_set_path($path, $value) {
	$el = &$GLOBALS['config'];
	foreach (explode('/', $path) as $key) {
		$el = &$el[$key];
	}
	$el = $value;
}
function config_del_path($path) {
	$keys = explode('/', $path);
	$last = array_pop($keys);
	$el = &$GLOBALS['config'];
	foreach ($keys as $key) {
		if (!isset($el[$key])) {
			return;
		}
		$el = &$el[$key];
	}
	unset($el[$last]);
}
function write_config($message) { $GLOBALS['written'][] = $message; }
function get_interface_ip($interface) { return '192.168.1.1'; }
function reload_all() {}
function mwexec_bg($command) {}
function validate_password($username, $password) { return ($username === $password) ? ['same as the user name'] : []; }
function getUserEntryByUID($uid) { return ['idx' => 0, 'item' => ['name' => 'admin']]; }
function local_user_set_password(&$user, $password) { $GLOBALS['password_set'] = $password; }
function local_user_set($user) {}
function is_port($port) { return ctype_digit((string)$port) && ($port >= 1) && ($port <= 65535); }
function is_fqdn($name) { return strpos($name, '.') !== false; }
function is_ipaddr($ip) { return filter_var($ip, FILTER_VALIDATE_IP) !== false; }
function auth_get_authserver($name) { return null; }
function cert_get_subject_hash($crt) { return ['CN' => $crt]; }

$setup = simplexml_load_file("{$www}/wizards/setup_wizard.xml", 'SimpleXMLElement', LIBXML_NOCDATA);
check($setup !== false, 'setup_wizard.xml is well-formed');
$step = [];
foreach ($setup->step as $s) {
	$step[(int)$s->id] = $s;
}
$g = ['cf_conf_path' => sys_get_temp_dir()];
/* Every submit is a request of its own: only the configuration survives (a function call has no older variables). */
$request = function (string $code): void {
	global $g;
	eval($code);
};

/* The LAN step adds the old address to the alternate hostnames; the last step takes only that one away. */
$finish = str_replace('touch(', 'strlen(', (string)$step[9]->stepafterformdisplay);
foreach (['fw.example.net alt' => 'fw.example.net alt', '' => null, '192.168.1.1 fw' => '192.168.1.1 fw'] as $before => $after) {
	$config = ['system' => ['webgui' => ['althostnames' => $before]], 'interfaces' => [], 'wizardtemp' => ['system' => ['hostname' => 'h', 'domain' => 'd']]];
	$request((string)$step[6]->stepsubmitbeforesave);
	$request((string)$step[6]->stepsubmitbeforesave);	/* again after an input error */
	check(in_array('192.168.1.1', explode(' ', config_get_path('system/webgui/althostnames')), true), 'the old LAN address is allowed until the wizard ends');
	$request($finish);
	check((config_get_path('system/webgui/althostnames') === $after) && (config_get_path('wizardtemp') === null),
	    "the wizard keeps the alternate hostnames '{$before}'");
}
$config = ['system' => ['webgui' => ['althostnames' => 'keep.me']], 'wizardtemp' => ['system' => ['hostname' => 'h', 'domain' => 'd']]];
$request($finish);
check(config_get_path('system/webgui/althostnames') === 'keep.me', 'the alternate hostnames stay when the LAN step was skipped');

/* The admin password is only set when it is accepted. */
foreach ([['admin', 'admin', null, 1], ['good', 'other', null, 1], ['good', 'good', 'good', 0], ['', '', null, 0]] as list($new, $confirm, $set, $errors)) {
	$_POST = ['newadminpassword' => $new, 'confirmadminpassword' => $confirm];
	$password_set = null;
	$stepid = 6;
	$request((string)$step[7]->stepsubmitphpaction);
	check(($password_set === $set) && (count($input_errors) === $errors) && ($stepid === (6 - $errors)), "wizard password '{$new}' / '{$confirm}'");
}

/* OpenVPN: an input error stays on its step (wizard.php adds one), a good answer goes on. */
$ovpn = file_get_contents("{$www}/wizards/openvpn_wizard.inc");
foreach (['step3_submitphpaction', 'step5_submitphpaction', 'step7_submitphpaction', 'step9_submitphpaction'] as $fn) {
	eval(fn_source($ovpn, $fn));
}
$submit = function (string $fn, int $at, array $post): int {
	global $stepid, $savemsg, $input_errors;
	$GLOBALS['config'] = [];
	$_POST = $post;
	$stepid = $at;
	$savemsg = null;
	$input_errors = null;
	$fn();
	return $stepid + 1;
};
$ldap = ['name' => 'l', 'ip' => 'ldap.example.net', 'transport' => 'Standard TCP', 'scope' => 'one', 'basedn' => 'dc=x', 'authscope' => 'x', 'nameattr' => 'cn'];
check($submit('step3_submitphpaction', 2, ['port' => 'abc'] + $ldap) === 2, 'a wrong LDAP port stays on the LDAP step');
check($submit('step3_submitphpaction', 2, ['port' => 'abc', 'name' => ''] + $ldap) === 2, 'two errors go back one step only');
check(($submit('step3_submitphpaction', 2, ['port' => ''] + $ldap) === 5) && (config_get_path('ovpnserver/step2/port') === 389), 'an empty LDAP port takes the default and goes on');
$radius = ['name' => 'r', 'ip' => '192.0.2.1', 'secret' => 's'];
check($submit('step5_submitphpaction', 4, ['port' => '0', 'secret' => ''] + $radius) === 4, 'a wrong RADIUS port with a missing secret stays on the step');
check($submit('step5_submitphpaction', 4, ['port' => '1812'] + $radius) === 5, 'a good RADIUS server goes on');
$dn_cc = ['US' => 'United States'];
$ca = ['descr' => "Bob's CA", 'keylength' => '2048', 'lifetime' => '3650', 'country' => 'US'];
foreach (['step7_submitphpaction' => 6, 'step9_submitphpaction' => 8] as $fn => $at) {
	check(($submit($fn, $at, $ca) === $at) && !empty($input_errors), "{$fn}: a name with invalid characters stays on the step");
	check(($submit($fn, $at, ['descr' => 'VPN'] + $ca) === $at + 1) && empty($input_errors), "{$fn}: a good name goes on");
}

/* List filters keep their values, also numbers (IPv4 is 4, not 0). */
require_once("{$www}/includes/fs_ui.inc");
ob_start();
fs_table_toolbar(['search' => false, 'filters' => ['family' => ['All', '4' => 'IPv4', '6' => 'IPv6'], 'roll' => ['' => 'All rolls'] + [0 => 'Roll 0', 5 => 'Roll 5']]]);
$toolbar = ob_get_clean();
foreach (['<option value="">All</option>', '<option value="4">IPv4</option>', '<option value="6">IPv6</option>',
    '<option value="">All rolls</option>', '<option value="0">Roll 0</option>', '<option value="5">Roll 5</option>'] as $option) {
	check(strpos($toolbar, $option) !== false, "the toolbar has {$option}");
}

/* Automatic refreshes are marked as such, so an open page does not keep the session alive. */
foreach (['diag_pf_info.php', 'diag_limiter_info.php', 'status_logs_filter_dynamic.php', 'status_restapi.php', 'status_filter_reload.php', 'js/freesense-ui.js'] as $page) {
	check(strpos(file_get_contents("{$www}/{$page}"), "'X-Requested-With': 'XMLHttpRequest'") !== false, "{$page} polls as an automatic request");
}

/* PPPoE reset times are checked against the clock, the check runs as the page runs it. */
$iface = file_get_contents("{$inc}/interfaces_edit.inc");
$from = strpos($iface, "if ((\$post['pppoe_resethour']");
$reset = substr($iface, $from, strpos($iface, "if ((\$post['pppoe_resetdate']") - $from);
function is_numericint($value) { return ctype_digit((string)$value); }
foreach ([['', '', 0], ['0', '0', 0], ['23', '59', 0], ['24', '0', 1], ['99', '60', 2], ['x', '-1', 2]] as list($hour, $minute, $errors)) {
	$post = ['pppoe_resethour' => $hour, 'pppoe_resetminute' => $minute];
	$input_errors = [];
	eval($reset);
	check(count($input_errors) === $errors, "PPPoE reset time '{$hour}:{$minute}'");
}

/* IPsec: proposal rows are numbered from 0. */
check(strpos(file_get_contents("{$www}/vpn_ipsec_phase1.php"), "\n\$counter = 0;\n") !== false, 'the first phase 1 proposal row has number 0');

/* Package pages: posted rows, with line breaks as the appliance stores them. */
eval(fn_source(file_get_contents("{$www}/pkg_edit.php"), 'pkg_rows_from_post'));
function unixnewlines($text) { return str_replace("\r", '', $text); }
$rows = pkg_rows_from_post([['fieldname' => 'host', 'type' => 'input'], ['fieldname' => 'note', 'type' => 'textarea']],
    ['host0' => 'a', 'note0' => "1\r\n2", 'host2' => 'b', 'hostname' => 'no', 'myhost1' => 'no']);
check($rows === [0 => ['host' => 'a', 'note' => "1\n2"], 2 => ['host' => 'b']], 'the posted rows of a package page');

/* A CRL entry revoked by serial is the one that is removed. */
eval(fn_source(file_get_contents("{$inc}/system_certificates.inc"), 'pki_crl_unrevoke'));
function crl_get_entry_serial($entry) { return $entry['serial']; }
function cert_unrevoke($cert, &$crl) { $GLOBALS['unrevoked'] = $cert['serial']; return true; }
function openvpn_refresh_crls() {}
function ipsec_configure() {}
$crl = ['item' => ['descr' => 'crl', 'cert' => [['serial' => '5', 'refid' => '', 'descr' => ''], ['serial' => '7', 'refid' => 'r7', 'descr' => 'c'], ['serial' => '9', 'refid' => '', 'descr' => '']]]];
check(pki_crl_unrevoke($crl, '') === null, 'no reference and no serial removes nothing');
pki_crl_unrevoke($crl, null, '5');
check($unrevoked === '5', 'an entry revoked by serial is removed by its serial');
pki_crl_unrevoke($crl, 'r7');
check($unrevoked === '7', 'an entry with a certificate is removed by its reference');
check(strpos(file_get_contents("{$www}/system_crlmanager.php"), "'serial=' . urlencode(\$serial)") !== false, 'the CRL page names the serial');

/* The LDAP container picker answers with a dialog also when the server does not answer. */
require_once("{$www}/classes/Modal.class.php");
function ldap_get_user_ous($show, $authcfg) { return []; }
eval(fn_source(file_get_contents("{$inc}/system_authservers.inc"), 'authsrv_ldap_containers_html'));
$html = authsrv_ldap_containers_html(array_fill_keys(['port', 'basedn', 'host', 'scope', 'binddn', 'bindpw', 'urltype', 'proto', 'authcn', 'cert'], ''));
check((strpos($html, 'id="containers"') !== false) && (strpos($html, 'Could not connect to the LDAP server') !== false), 'a failed LDAP lookup keeps the dialog');

/* Pages are UTF-8. */
foreach (array_merge(glob("{$www}/*.php"), glob("{$www}/*.inc"), glob("{$www}/js/*.js"), glob("{$www}/widgets/*")) as $file) {
	check(mb_check_encoding(file_get_contents($file), 'UTF-8'), basename($file) . ' is valid UTF-8');
}

echo "WebUiRegressionSmokeTest: OK\n";
