<?php
/* Standalone CI regression test for Fleet users and groups on a box (fleet_accounts.inc); run with `php tests/FleetAccountsSmokeTest.php`. */

$root = dirname(__DIR__);
set_include_path(get_include_path() . PATH_SEPARATOR . realpath($root . '/src/etc/inc'));
if (!function_exists('gettext')) {
	function gettext($t) { return $t; }
}
require_once('fleet_accounts.inc');

function check($condition, $message) {
	if (!$condition) {
		fwrite(STDERR, "FAIL: {$message}\n");
		exit(1);
	}
}
function code_of(callable $fn) {
	try {
		$fn();
	} catch (InvalidArgumentException $e) {
		return strtok($e->getMessage(), ':');
	}
	return null;
}

$hash = '$2y$10$' . str_repeat('a', 53);
$key = 'ssh-ed25519 ' . str_repeat('A', 68) . ' ops@laptop';
$body = array('format' => 'fleet-users-v1',
    'groups' => array(array('name' => 'shop-support', 'description' => 'Status only', 'privs' => array('page-dashboard-all', 'page-new-in-1-2'))),
    'users' => array(
	array('name' => 'anna', 'fullname' => 'Anna', 'bcrypt_hash' => $hash, 'ssh_keys' => $key, 'expires' => '2027-01-31', 'groups' => array('shop-support', 'nope')),
	array('name' => 'admin', 'bcrypt_hash' => $hash),
	array('name' => 'bob', 'bcrypt_hash' => $hash, 'disabled' => true)));
$d = fleet_accounts_desired($body);
check($d['users']['anna']['groups'] === array('shop-support') && $d['users']['anna']['ssh_keys'] === array($key), 'users keep only groups that are sent');
check(code_of(function () use ($body) { fleet_accounts_desired(array('format' => 'fleet-users-v2') + $body); }) === 'unsupported_format', 'an unknown format is refused (E440)');
check(code_of(function () use ($body, $hash) { $b = $body; $b['users'][] = array('name' => 'x', 'bcrypt_hash' => 'secret'); fleet_accounts_desired($b); }) === 'invalid_user', 'a password is never accepted, only a bcrypt hash');
check(code_of(function () use ($body, $hash) { $b = $body; $b['users'][] = array('name' => 'x', 'bcrypt_hash' => $hash, 'ssh_keys' => 'not a key'); fleet_accounts_desired($b); }) === 'invalid_user', 'SSH keys must be public keys');
check(code_of(function () use ($body, $hash) { $b = $body; $b['users'][] = array('name' => 'bad name', 'bcrypt_hash' => $hash); fleet_accounts_desired($b); }) === 'invalid_user', 'names are checked');

$box_users = array(
	array('name' => 'admin', 'uid' => '0', 'scope' => 'system'),
	array('name' => 'bob', 'uid' => '2001', 'scope' => 'user'),
	array('name' => 'carl', 'uid' => '2002', 'scope' => 'user', 'fleet' => '1'));
$box_groups = array(array('name' => 'admins', 'gid' => '1999', 'scope' => 'system', 'priv' => array('page-all')),
    array('name' => 'old-fleet', 'gid' => '2000', 'fleet' => '1'));
$plan = fleet_accounts_plan($d, $box_users, $box_groups, array('page-dashboard-all'));
check($plan['users'] === array('anna' => 'create', 'carl' => 'delete'), 'Fleet users are created and removed; local ones are left alone');
check(in_array('user admin', $plan['clashes'], true) && in_array('user bob', $plan['clashes'], true), 'admin and a local user with the same name are clashes (E441)');
check($plan['groups'] === array('shop-support' => 'create', 'old-fleet' => 'delete') && $plan['skipped_privs'] === array('shop-support' => array('page-new-in-1-2')),
    'a privilege this version does not know is left out and listed (E442)');
$bad = fleet_accounts_desired(array('format' => 'fleet-users-v1', 'groups' => array(array('name' => 'admins', 'privs' => array())), 'users' => array()));
check(fleet_accounts_plan($bad, $box_users, $box_groups, array())['clashes'] === array('group admins'), 'the admins group can never be taken over');
$e = fleet_accounts_user_entry($d['users']['anna']);
check($e['expires'] === '01/31/2027' && $e['fleet'] === '1' && base64_decode($e['authorizedkeys']) === $key && !isset($e['disabled']) && !isset($e['password']), 'the config entry');
check(isset(fleet_accounts_user_entry($d['users']['bob'])['disabled']), 'disabled users stay disabled');
$same = fleet_accounts_plan(fleet_accounts_desired(array('format' => 'fleet-users-v1', 'users' => array(array('name' => 'carl', 'bcrypt_hash' => $hash)))),
    array(array('uid' => '2002') + fleet_accounts_user_entry(fleet_accounts_desired(array('format' => 'fleet-users-v1', 'users' => array(array('name' => 'carl', 'bcrypt_hash' => $hash))))['users']['carl'])), array(), array());
check($same['users'] === array('carl' => 'same'), 'an unchanged user is left alone');

foreach (array('America/New_York', 'Pacific/Auckland', 'UTC') as $tz) {
	date_default_timezone_set($tz);
	check(fleet_accounts_user_entry($d['users']['anna'])['expires'] === '01/31/2027', "the end date is the same day in {$tz}");
}
$g1 = array(array('gid' => '1', 'priv' => array('user-shell-access'), 'member' => array('2001', '2002')), array('gid' => '2', 'member' => array('2003')), array('gid' => '3', 'member' => array('2004')));
$g2 = array(array('gid' => '1', 'priv' => array('user-shell-access'), 'member' => array('2002')), array('gid' => '2', 'member' => array('2003')), array('gid' => '4', 'member' => array('2005')));
check(fleet_accounts_affected_uids($g1, $g2) === array('2001', '2002', '2004', '2005') && fleet_accounts_affected_uids($g1, $g1) === array(),
    'members of a group that changed, went or came get their system account set again');
$g3 = $g1;
$g3[0]['priv'] = array();
check(fleet_accounts_affected_uids($g1, $g3) === array('2001', '2002'), 'also when only its privileges changed');
/* The input gate lets the whole body through, also with two SSH keys and many users. */
require_once('input_gate.inc');
if (!function_exists('config_get_path')) {
	function config_get_path($p, $d = null) { return ($p === 'system/webgui/input_gate') ? 'enforce' : $d; }
	function logger(...$a) {}
	define('LOG_PREFIX_WEBGUI', 'webgui');
}
$big = array('format' => 'fleet-users-v1', 'groups' => array(array('name' => 'g', 'privs' => array('page-all'))), 'users' => array());
for ($i = 0; $i < 500; $i++) {
	$big['users'][] = array('name' => "u{$i}", 'fullname' => 'U', 'bcrypt_hash' => 'x', 'ssh_keys' => "ssh-ed25519 A\nssh-ed25519 B", 'expires' => '', 'disabled' => false, 'groups' => array('a', 'b', 'c'));
}
check(input_gate_run_rest('/v1/management/accounts', array(), $big) === array(), 'an accounts sync passes the input gate');
check(input_gate_run_rest('/v1/other', array(), $big) !== array() && input_gate_run_rest('/v1/management/accounts', array(), array('format' => "a\nb")) !== array() &&
    input_gate_run_rest('/v1/management/accounts', array(), array('users' => array(array('name' => "a\x01")))) !== array(), 'other routes and control characters are still refused');

/* HA user sync: the secondary keeps its own Fleet accounts (seen in the lab: the first sync removed fleet-hasync, the second could not log in). */
$plocal = array(array('name' => 'admin', 'uid' => '0'), array('name' => 'fleet-controller', 'uid' => '2000'), array('name' => 'fleet-hasync', 'uid' => '2001'), array('name' => 'old', 'uid' => '2005'));
$pin = array(array('name' => 'admin', 'uid' => '0'), array('name' => 'fleet-controller', 'uid' => '2000'), array('name' => 'anna', 'uid' => '2001'), array('name' => 'bo', 'uid' => '64999'));
$pgroups = array(array('name' => 'ops', 'gid' => '2000', 'member' => array('2000', '2001')), array('name' => 'empty', 'gid' => '2001'));
$pr = fleet_accounts_from_primary($pin, $pgroups, $plocal);
check(array_column($pr['users'], 'name') === array('admin', 'anna', 'bo'), "the primary's own Fleet accounts are not copied to the secondary");
check($pr['groups'][0]['member'] === array('2001') && !isset($pr['groups'][1]['member']), 'a group does not give its rights to the number of an account that was left out');
check($pr['renumber'] === array('fleet-hasync' => 64998), 'a local Fleet account makes room for a synced user with its number, and takes a free one');
check(fleet_accounts_from_primary(array(array('name' => 'admin', 'uid' => '0')), array(), $plocal)['renumber'] === array(), 'without a clash the numbers stay');
$xmlrpc = file_get_contents($root . '/src/usr/local/www/xmlrpc.php');
check(strpos($xmlrpc, 'fleet_accounts_from_primary(') !== false && strpos($xmlrpc, "if (in_array(\$user['name'], FLEET_SERVICE_USERS, true)) {") !== false, 'the HA sync uses it and never deletes a Fleet account');
echo "FleetAccountsSmokeTest: OK\n";
