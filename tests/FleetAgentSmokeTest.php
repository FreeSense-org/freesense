<?php
/* Standalone CI regression test for the Fleet agent builders (fleet_agent.inc) and its wiring; run with `php tests/FleetAgentSmokeTest.php`. */

$root = dirname(__DIR__);
set_include_path(get_include_path() . PATH_SEPARATOR . realpath($root . '/src/etc/inc'));
if (!function_exists('gettext')) {
	function gettext($t) { return $t; }
}
require_once('fleet_agent.inc');

function check($condition, $message) {
	if (!$condition) {
		fwrite(STDERR, "FAIL: {$message}\n");
		exit(1);
	}
}

$pub = base64_encode(str_repeat("\x07", 32));
$peer = array('public_key' => $pub, 'endpoint' => 'hq.example.net:51830', 'allowed_ips' => array('fd12:3456:789a:f1::/64'));

/* ---- leaving forgets the endpoint check's memory (a new join must not inherit the old controller's "good" endpoint) ---- */
$agent_src = (string)file_get_contents($root . '/src/etc/inc/fleet_agent.inc');
check(preg_match('/function fleet_leave_unlocked.*?@unlink\(FLEET_ENDPOINT_STATE\);/s', $agent_src) === 1, 'leaving the fleet deletes the endpoint state');

/* ---- privileges of the fleet-controller user ---- */
$mon = fleet_access_privs('monitor');
$man = fleet_access_privs('managed');
check(in_array('page-system-restapi-keys', $mon, true) && in_array('api-management-read', $mon, true) &&
    in_array('api-config-read', $mon, true) && in_array('api-status-read', $mon, true), 'a monitor reads what the heartbeat and backups need');
check(count(preg_grep('/-write$/', $mon)) === 0, 'a monitor holds no write privilege');
check(in_array('api-management-write', $man, true) && in_array('api-config-write', $man, true) &&
    in_array('api-packages-write', $man, true) && in_array('api-operations-write', $man, true), 'a managed box may be changed');
check(!in_array('api-users-write', $man, true) && !in_array('api-pki-write', $man, true) && !in_array('page-all', $man, true) &&
    !in_array('user-shell-access', $man, true), 'the controller never gets users, certificates, a shell or all pages');
check(in_array('api-firewall-aliases-read', $man, true) && in_array('api-firewall-aliases-write', $man, true) &&
    !in_array('api-firewall-aliases-read', $mon, true) && in_array('api-firewall-rules-write', $man, true) && in_array('api-firewall-nat-write', $man, true) &&
    in_array('api-firewall-vips-write', $man, true) && !in_array('api-firewall-vips-write', $mon, true) && !in_array('api-firewall-schedules-write', $man, true),
    'a managed box takes aliases, rules, port forwards and CARP addresses (HA pairs set up by Fleet), nothing more of the firewall');
check(in_array('api-services-misc-write', $man, true) && !in_array('api-services-misc-write', $mon, true) && !in_array('api-services-dns-write', $man, true),
    'templates may set SNMP on a managed box (services.misc), not DNS services');
$all_areas = array_keys(restapi_areas());
foreach ($man as $p) {
	check($p === 'page-system-restapi-keys' || preg_match('/^api-[a-z-]+-(read|write)$/D', $p) === 1, "{$p} is a known kind of privilege");
}
$entry = fleet_access_user_entry(2001, '$2y$10$hash', 'monitor');
check($entry['name'] === 'fleet-controller' && $entry['uid'] === '2001' && $entry['bcrypt-hash'] === '$2y$10$hash' &&
    $entry['priv'] === $mon && !isset($entry['password']) && !isset($entry['disabled']), 'the user entry: API only, hash only');

/* ---- the name the controller gives ---- */
check(fleet_join_names(array('hostname' => 'CPH-fw01', 'domain' => 'Shops.Example.local'), 'FreeSense', 'home.arpa') === array('cph-fw01', 'shops.example.local'),
    'the naming group hostname and domain are taken (lower case)');
check(fleet_join_names(array('hostname' => '', 'domain' => ''), 'FreeSense', 'home.arpa') === array(null, null) &&
    fleet_join_names(array('hostname' => 'bad_name!', 'domain' => '-x.local'), 'a', 'b') === array(null, null) &&
    fleet_join_names(array('hostname' => 'fw1', 'domain' => 'home.arpa'), 'FW1', 'home.arpa') === array(null, null), 'nothing sent, invalid or already set: nothing changes');

/* ---- peers and networks ---- */
check(fleet_valid_peer($peer) && fleet_valid_peer(array('endpoint' => '') + $peer) && fleet_valid_peer(array('endpoint' => '[2001:db8::1]:443') + $peer),
    'valid peers');
foreach (array(array('public_key' => 'short') + $peer, array('endpoint' => 'bad host:1') + $peer, array('endpoint' => 'hq;rm:1') + $peer,
    array('allowed_ips' => array()) + $peer, array('allowed_ips' => array('fd12::1')) + $peer, array('allowed_ips' => array('fd12::/200')) + $peer,
    array('allowed_ips' => 'fd12::/64') + $peer) as $bad) {
	check(!fleet_valid_peer($bad), 'refused peer ' . json_encode($bad));
}
check(!fleet_valid_peer('x') && !fleet_valid_peer(null), 'a peer is a list of fields');
check(fleet_valid_peer(array('allowed_ips' => array_map(function ($i) { return "10.{$i}.0.0/16"; }, range(1, 8))) + $peer) && !fleet_valid_peer(array('allowed_ips' => array_map(function ($i) { return "10.{$i}.0.0/16"; }, range(1, 9))) + $peer),
    'a peer claims at most 8 networks');
$filter_src = (string)file_get_contents($root . '/src/etc/inc/filter.inc');
check(strpos($filter_src, 'function filter_derived_host_id') !== false && strpos($filter_src, "filter_derived_host_id((string)get_single_sysctl('kern.hostuuid')") !== false, 'pf gets a fixed host ID instead of a new random one at every reload');
eval(preg_replace('/^.*?(function filter_derived_host_id.*?\n}\n).*$/s', '$1', $filter_src));
check(filter_derived_host_id('uuid-a', 'fw1') === filter_derived_host_id('uuid-a', 'fw1') && filter_derived_host_id('uuid-a', 'fw1') !== filter_derived_host_id('uuid-b', 'fw1') &&
    preg_match('/^[0-9a-f]{8}$/D', filter_derived_host_id('x', 'y')), 'the derived host ID is stable, per firewall, 8 hex digits');
$ifc_src = (string)file_get_contents($root . '/src/etc/inc/interfaces.inc');
check(strpos($ifc_src, 'pfsync0 -syncdev syncpeer 0.0.0.0 down') !== false && strpos($ifc_src, '= "-syncpeer"') === false, 'pfsync clears its peer with the any-address (-syncpeer does not on FreeBSD 16)');
foreach (array('0.0.0.0/0', '::/0', '10.0.0.0/7', 'fd00::/15') as $wide) {
	check(!fleet_valid_peer(array('allowed_ips' => array($wide)) + $peer), "a peer cannot claim {$wide}");
}
check(fleet_valid_peer(array('allowed_ips' => array('fd12:3456:789a:f1::2/128', '10.254.0.0/16')) + $peer), 'management-sized peer networks are fine');
check(fleet_networks_overlap('10.0.0.0/24', '10.0.0.128/25') && fleet_networks_overlap('10.0.0.5/32', '10.0.0.0/24') &&
    !fleet_networks_overlap('10.0.0.0/24', '10.0.1.0/24') && fleet_networks_overlap('fd12:3456:789a:f1::/64', 'fd12:3456:789a:f1::10/128') &&
    !fleet_networks_overlap('fd12:3456:789a:f1::/64', '10.0.0.0/8'), 'overlapping networks');
check(fleet_overlay_conflict(array('10.100.0.0/16'), array('192.168.1.1/24', '10.100.4.1/24')) === '10.100.4.1/24' &&
    fleet_overlay_conflict(array('fd12:3456:789a:f1::/64'), array('192.168.1.1/24', '10.0.0.1/8')) === null, 'a conflicting local subnet is found (E107)');
check(fleet_controller_networks(array($peer, $peer)) === array('fd12:3456:789a:f1::/64'), 'controller networks, once each');

/* ---- the tunnel commands ---- */
$cmds = fleet_tunnel_commands('fd12:3456:789a:f1::10', array($peer));
check($cmds[0] === array('/sbin/ifconfig', 'wg', 'create', 'name', 'wgfleet0'), 'the interface is created first');
check($cmds[1] === array('/usr/bin/wg', 'set', 'wgfleet0', 'private-key', '/cf/conf/fleet/wg.key'), 'the key comes from a file, never the command line');
check($cmds[2] === array('/usr/bin/wg', 'set', 'wgfleet0', 'peer', $pub, 'persistent-keepalive', '25',
    'allowed-ips', 'fd12:3456:789a:f1::/64'), 'a DNS name is not looked up while the tunnel is made');
check(fleet_tunnel_commands('fd12:3456:789a:f1::10', array(array('endpoint' => '203.0.113.7:51830') + $peer))[2] === array('/usr/bin/wg', 'set', 'wgfleet0', 'peer', $pub,
    'endpoint', '203.0.113.7:51830', 'persistent-keepalive', '25', 'allowed-ips', 'fd12:3456:789a:f1::/64'), 'the node starts the connection with a keepalive');
check(fleet_endpoint_is_address('203.0.113.7:51830') && fleet_endpoint_is_address('[2001:db8::1]:51830') && !fleet_endpoint_is_address('hq.example.net:51830'), 'addresses and names');
check($cmds[3] === array('/sbin/ifconfig', 'wgfleet0', 'inet6', 'fd12:3456:789a:f1::10', 'prefixlen', '128'), 'a single overlay address');
check($cmds[4] === array('/sbin/ifconfig', 'wgfleet0', 'mtu', '1380', 'up'), 'MTU 1380');
check($cmds[5] === array('/sbin/route', '-n', 'add', '-inet6', 'fd12:3456:789a:f1::/64', '-interface', 'wgfleet0'), 'a route to the controller\'s network');
foreach ($cmds as $argv) {
	foreach ($argv as $arg) {
		check(is_string($arg) && (strpos($arg, "\n") === false), 'plain arguments, no shell');
	}
}
$v4 = fleet_tunnel_commands('10.99.0.7', array(array('endpoint' => '', 'allowed_ips' => array('10.99.0.1/32')) + $peer));
check($v4[2][3] === 'peer' && !in_array('endpoint', $v4[2], true) && $v4[3] === array('/sbin/ifconfig', 'wgfleet0', 'inet', '10.99.0.7', 'netmask', '255.255.255.255') &&
    $v4[5] === array('/sbin/route', '-n', 'add', '-inet', '10.99.0.1/32', '-interface', 'wgfleet0'), 'an IPv4 overlay and a peer without endpoint');

/* ---- config.xml section and listener ---- */
$m = array('node_id' => 'node-0123456789', 'controller_url' => 'https://hq.example.net:8443', 'controller_fingerprint' => str_repeat('a', 64),
    'controller_signing_key' => 'PEM', 'method' => 'wireguard', 'overlay_address' => 'fd12:3456:789a:f1::10', 'role' => 'managed',
    'hostname' => 'dk-cph-edge01', 'peers' => array($peer), 'wg_private' => 'SECRET-KEY', 'listener_certref' => 'abc123');
$section = fleet_membership_section($m, 1760000000, array());
check($section['enable'] === true && $section['joined'] === '1760000000' && $section['restapi_was_enabled'] === 'no' &&
    $section['peer']['item'][0]['allowed_ips'] === 'fd12:3456:789a:f1::/64', 'the <fleet> section');
check(strpos(json_encode($section), 'SECRET-KEY') === false, 'the WireGuard private key is never written to config.xml');
check(fleet_membership_section($m, 1, array('enable' => true))['restapi_was_enabled'] === 'yes' &&
    fleet_membership_section($m, 1, array('enable' => true, 'noguiapi' => true))['restapi_was_guiapi'] === 'no', 'the REST API setting is remembered');
$mem = fleet_membership($section);
check($mem['enrolled'] && $mem['role'] === 'managed' && $mem['overlay_address'] === 'fd12:3456:789a:f1::10', 'the node reads its own section back');
$listener = fleet_listener_post($m);
check($listener['address'] === 'fleet' && $listener['port'] === 8444 && $listener['allowednetworks'] === 'fd12:3456:789a:f1::/64' &&
    $listener['certref'] === 'abc123' && $listener['firewall'] === true, 'the listener: tunnel only, controller networks only');
$prog = fleet_progress_record(fleet_progress_record(array(), 'connect', 'done', '', 5), 'approval', 'wait', '634403', 6);
check($prog['connect']['state'] === 'done' && $prog['approval']['text'] === '634403', 'progress is kept per step');


/* ---- peers as config.xml gives them back ---- */
$one = array('item' => array('public_key' => $pub, 'endpoint' => 'hq.example.net:51830', 'allowed_ips' => 'fd12:3456:789a:f1::1/128'));
$two = array('item' => array($one['item'], array('public_key' => $pub, 'endpoint' => '', 'allowed_ips' => 'fd12::/64 10.9.0.1/32')));
check(fleet_peers_from_section($one) === array(array('public_key' => $pub, 'endpoint' => 'hq.example.net:51830', 'allowed_ips' => array('fd12:3456:789a:f1::1/128'))),
    'one peer: <peer><item> reads back as a single entry');
check(count(fleet_peers_from_section($two)) === 2 && fleet_peers_from_section($two)[1]['allowed_ips'] === array('fd12::/64', '10.9.0.1/32'), 'several peers');
check(fleet_peers_from_section($section['peer']) === array($peer), 'what the section writes reads back the same');
check(fleet_peers_from_section(array()) === array() && fleet_peers_from_section(array('item' => array('public_key' => 'bad'))) === array(), 'nothing or junk gives no peers');
/* ---- the early pf rule for the controller ---- */
$rule = fleet_filter_early_rules_for($mem, array($peer));
check($rule === "pass in quick on wgfleet0 inet6 proto tcp from { fd12:3456:789a:f1::/64 } to fd12:3456:789a:f1::10 port 8444 keep state " .
    "label \"USER_RULE: FreeSense Fleet controller access\"\n", 'only the controller\'s networks, only the overlay address and API port');
check(fleet_filter_early_rules_for(fleet_membership(array()), array($peer)) === '' && fleet_filter_early_rules_for($mem, array()) === '' &&
    fleet_filter_early_rules_for(array('method' => 'direct') + $mem, array($peer)) === '', 'no rule when not enrolled, without peers or not over WireGuard');
$filter = file_get_contents("{$root}/src/etc/inc/filter.inc");
$early = strpos($filter, 'array_from_filter_lines(fleet_filter_early_rules())');
check($early !== false && $early < strpos($filter, 'discover_pkg_rules("pfearly")'), 'filter.inc puts it among the early rules (before "Block all IPv6")');

/* ---- restore from the controller keeps the membership ---- */
$fuser = array('name' => 'fleet-controller', 'uid' => '2005', 'priv' => array('api-management-read'));
$running = array('version' => '24.5', 'fleet' => array('enable' => true, 'node_id' => 'node-1'),
    'system' => array('nextuid' => '2006', 'user' => array(array('name' => 'admin', 'uid' => '0'), $fuser)),
    'cert' => array(array('refid' => 'w', 'descr' => 'webConfigurator'), array('refid' => 'f', 'descr' => 'FreeSense Fleet node API')),
    'restapi' => array('enable' => true, 'noguiapi' => true,
        'apitoken' => array(array('username' => 'admin', 'id' => 'a'), array('username' => 'fleet-controller', 'id' => 'f')),
        'apilistener' => array(array('descr' => 'FreeSense Fleet', 'port' => '8444'))));
/* A backup from before the box joined: no Fleet at all, an older admin, its own certificate. */
$old = array('version' => '24.5', 'system' => array('nextuid' => '2000', 'user' => array(array('name' => 'admin', 'uid' => '0', 'descr' => 'old'))),
    'cert' => array(array('refid' => 'w', 'descr' => 'webConfigurator old')), 'aliases' => array('alias' => array(array('name' => 'A'))));
$m = fleet_restore_carry($old, $running);
check($m['fleet'] === $running['fleet'] && $m['aliases'] === $old['aliases'], 'the <fleet> section comes from the running box; the rest from the backup');
check(array_column($m['system']['user'], 'name') === array('admin', 'fleet-controller') && $m['system']['user'][0]['descr'] === 'old' &&
    $m['system']['nextuid'] === '2006', 'the fleet-controller user is kept, other users come from the backup, uids never go back');
check(array_column($m['cert'], 'descr') === array('webConfigurator old', 'FreeSense Fleet node API'), 'the API certificate is kept');
check(array_column($m['restapi']['apitoken'], 'username') === array('fleet-controller') && count($m['restapi']['apilistener']) === 1 &&
    $m['restapi']['enable'] === true && $m['restapi']['noguiapi'] === true, 'its key and the tunnel listener are kept; the REST API stays on for them');
/* A backup that has a stale Fleet user and listener of its own: replaced, not doubled. */
$stale = $running;
$stale['system']['user'][1]['uid'] = '1999';
$stale['restapi']['apilistener'][0]['port'] = '9999';
$m2 = fleet_restore_carry($stale, $running);
check(count($m2['system']['user']) === 2 && $m2['system']['user'][1]['uid'] === '2005' && $m2['restapi']['apilistener'][0]['port'] === '8444',
    'the box\'s current membership wins over what the backup had');
/* The endpoint check's cron job: a backup from before the join, or without it, must not stop it. */
$job = array('minute' => '*', 'command' => FLEET_ENDPOINT_CRON);
$bogons = array('minute' => '1', 'command' => 'rc.update_bogons.sh');
$cr = fleet_restore_carry(array('cron' => array('item' => array($bogons))) + $old, array('cron' => array('item' => array($job))) + $running);
check($cr['cron']['item'] === array($bogons, $job), 'the endpoint check stays after a restore');
check(fleet_restore_carry($cr, $running)['cron']['item'] === array($bogons) && !isset(fleet_restore_carry($old, $running)['cron']), 'and is not brought to a firewall that has none');
check(fleet_restore_carry(array('restapi' => '', 'cert' => '', 'cron' => '') + $old, $running)['restapi']['enable'] === true, 'empty sections in the backup are fine');
/* Locked Fleet users survive an older backup. */
$now_acc = array('system' => array('nextuid' => '2010', 'nextgid' => '2003', 'user' => array(array('name' => 'admin', 'uid' => '0'), array('name' => 'anna', 'uid' => '2004', 'fleet' => '1', 'descr' => 'new')),
    'group' => array(array('name' => 'shop', 'gid' => '2001', 'fleet' => '1'))));
$old_acc = array('system' => array('nextuid' => '2004', 'user' => array(array('name' => 'admin', 'uid' => '0', 'descr' => 'old'), array('name' => 'gone', 'uid' => '2002', 'fleet' => '1'),
    array('name' => 'bob', 'uid' => '2003')), 'group' => array(array('name' => 'local', 'gid' => '2000'))));
$ca = fleet_restore_carry_accounts($old_acc, $now_acc);
check(array_column($ca['system']['user'], 'name') === array('admin', 'bob', 'anna') && $ca['system']['user'][0]['descr'] === 'old' && $ca['system']['nextuid'] === '2010' &&
    array_column($ca['system']['group'], 'name') === array('local', 'shop'), 'locked Fleet users and groups stay as they are now; the rest comes from the backup');
$old_acc['system']['user'][2]['uid'] = '2004';
check(fleet_restore_carry_accounts($old_acc, $now_acc) === $old_acc, 'an id that belongs to someone else in the backup is never shared');
/* A box that is not in a fleet: nothing is invented. */
$nofleet = $running;
unset($nofleet['fleet']);
$nofleet['system']['user'] = array($running['system']['user'][0]);
$nofleet['cert'] = array($running['cert'][0]);
$nofleet['restapi'] = array();
$m3 = fleet_restore_carry($old, $nofleet);
check(!isset($m3['fleet']) && !isset($m3['restapi']['enable']) && array_column($m3['system']['user'], 'name') === array('admin'), 'no membership, none added');
check(fleet_restore_problem($old, '24.5') === null && fleet_restore_problem(array('version' => '25.0', 'system' => array()), '24.5') !== null &&
    fleet_restore_problem(-1, '24.5') !== null && fleet_restore_problem(array('foo' => 1), '24.5') !== null,
    'only a FreeSense configuration that is not newer than the box');
$routes = file_get_contents("{$root}/src/etc/inc/restapi/routes_management.inc");
check(strpos($routes, "'/v1/management/restore'") !== false && strpos($routes, 'fleet_confirm_read($id) === null') !== false,
    'the restore route exists and needs an open commit-confirm window');

/* ---- wiring ---- */
$listener_src = file_get_contents("{$root}/src/etc/inc/restapi_listener.inc");
check(strpos($listener_src, "\$choices['fleet']") !== false && strpos($listener_src, "if (\$key === 'fleet')") !== false &&
    strpos($listener_src, "'realif' => 'wgfleet0'") !== false && strpos("wgfleet0", FLEET_WG_IF) === 0, 'the listener understands the fleet tunnel address');
$boot = file_get_contents("{$root}/src/etc/rc.bootup");
check(strpos($boot, 'fleet_boot();') !== false && strpos($boot, 'fleet_boot();') < strpos($boot, 'restapi_listeners_configure();'),
    'the tunnel comes up before the listeners at boot');
check(strpos(file_get_contents("{$root}/src/etc/rc.initial"), '17)') !== false && strpos(file_get_contents("{$root}/src/etc/rc.initial"), 'freesense-join menu') !== false,
    'console option 17');
$cli = file_get_contents("{$root}/src/usr/local/sbin/freesense-join");
foreach (array("case 'join'", "case 'status'", "case 'leave'", "case 'detach'", "case 'menu'") as $c) {
	check(strpos($cli, $c) !== false, "the CLI has {$c}");
}
check(strpos($cli, 'stty -echo') !== false, 'the CLI asks for the join key without echo');
require_once('restapi/routes_v1.inc');
$leave = null;
foreach (restapi_routes_management() as $r) {
	if ($r['path'] === '/v1/management/leave') {
		$leave = $r;
	}
}
check($leave !== null && $leave['method'] === 'POST' && $leave['write'] && function_exists($leave['handler']), 'POST /v1/management/leave exists');

$reboot = null;
foreach (restapi_routes_management() as $r) {
	if ($r['path'] === '/v1/management/reboot') {
		$reboot = $r;
	}
}
check($reboot !== null && $reboot['method'] === 'POST' && $reboot['write'] && $reboot['area'] === 'management' && function_exists($reboot['handler']),
    'POST /v1/management/reboot exists and needs management write (only a managed box grants it)');
check(!in_array('api-management-write', fleet_access_privs('monitor'), true), 'a monitor-only box cannot be rebooted by the controller');
$upd = null;
foreach (restapi_routes_management() as $r) {
	if ($r['path'] === '/v1/management/update') {
		$upd = $r;
	}
}
check($upd !== null && $upd['write'] && $upd['area'] === 'management' && function_exists($upd['handler']) && function_exists('restapi_firmware_update_start'),
    'POST /v1/management/update exists for managed boxes and shares the update start with System > Update');

check(fleet_boottime_parse('{ sec = 1792097681, usec = 168518 } Thu Oct 15 20:54:41 2026') === 1792097681 && fleet_boottime_parse('') === 0, 'the boot time from kern.boottime');

check((fleet_tunnel_mtu(array(array('endpoint' => '100.66.127.21:51830'))) === 1200) && (fleet_tunnel_mtu(array(array('endpoint' => '[fd7a:115c:a1e0::1]:51830'))) === 1200) &&
    (fleet_tunnel_mtu(array(array('endpoint' => '203.0.113.7:51830'))) === 1380) && (fleet_tunnel_mtu(array(array('endpoint' => '100.128.0.1:51830'))) === 1380),
    'a tunnel inside a tailnet uses a smaller MTU so its packets fit inside Tailscale (MTU 1280)');
check(in_array(restapi_area_privilege('firewall.rules', 'write'), fleet_access_privs('managed'), true) && in_array(restapi_area_privilege('firewall.nat', 'write'), fleet_access_privs('managed'), true) &&
    !in_array(restapi_area_privilege('firewall.rules', 'write'), fleet_access_privs('monitor'), true), 'a managed firewall takes rule and NAT templates; a monitored one does not');
$eps = array('ctl.example.org:51830', '198.51.100.9:51830');
check((fleet_endpoints_valid($eps) === $eps) && (fleet_endpoints_valid(array('a:1', 'a:1')) === null) && (fleet_endpoints_valid(array()) === null) &&
    (fleet_endpoints_valid(array('x:99999')) === null) && (fleet_endpoints_valid(array('a b:1')) === null) && (fleet_endpoints_valid(array('k' => 'a:1')) === null) &&
    (fleet_endpoints_valid(array('[2001:db8::1]:51830')) !== null), 'controller endpoints: 1-4 different host:port values');
check((fleet_endpoint_next($eps, $eps[0]) === $eps[1]) && (fleet_endpoint_next($eps, $eps[1]) === $eps[0]) && (fleet_endpoint_next($eps, 'gone:1') === $eps[0]),
    'the next controller endpoint wraps around, and starts at the first');
check((fleet_endpoint_decide($eps, $eps[0], 1000, 0, 1100) === array('good', $eps[0])) &&
    (fleet_endpoint_decide($eps, $eps[0], 1000, 0, 1000 + FLEET_ENDPOINT_STALE + 1) === array('switch', $eps[1])) &&
    (fleet_endpoint_decide($eps, $eps[1], 0, 5000, 5000 + 60) === array('keep', $eps[1])) &&
    (fleet_endpoint_decide(array($eps[0]), $eps[0], 0, 0, 9999) === array('keep', $eps[0])),
    'the tunnel tries the next controller endpoint only after no handshake for a while, and gives a new one time');
$cps = array(array('public_key' => 'k1', 'endpoint' => '', 'allowed_ips' => array('fd00::/64')), array('public_key' => 'k2', 'endpoint' => $eps[0], 'allowed_ips' => array('fd00::1/128')));
check((fleet_controller_peer($cps)['public_key'] === 'k2') && (fleet_peers_with_endpoint($cps, $eps[1])[1]['endpoint'] === $eps[1]) && (fleet_peers_with_endpoint($cps, $eps[1])[0]['endpoint'] === ''),
    'the controller peer is the one with an endpoint; only its endpoint changes');
$mg = (string)file_get_contents(__DIR__ . '/../src/etc/inc/restapi/routes_management.inc');
check((strpos($mg, "'/v1/management/controller-endpoints'") !== false) && (strpos($mg, "'controller_epoch' =>") !== false) && (strpos($mg, "'superseded'") !== false),
    'the controller sets the endpoints (a replaced controller is refused) and the status reports them');
/* ---- the WebUI "Add to fleet" guide ---- */
$g = fleet_join_guide_state(array(), 'tunnel', false);
check(($g['state'] === 'idle') && (array_column($g['steps'], 'name') === array('connect', 'verify', 'prove', 'approval', 'tunnel', 'heartbeat')),
    'guide: nothing started; a tunnel join has no Tailscale step');
check(fleet_join_guide_state(array(), 'tunnel', true)['state'] === 'running', 'guide: a request waiting for the job counts as running');
$g = fleet_join_guide_state(array('tailscale' => array('state' => 'done', 'text' => '100.64.0.9'), 'connect' => array('state' => 'done', 'text' => ''),
    'verify' => array('state' => 'start', 'text' => '')), 'tailscale', false);
check(($g['state'] === 'running') && ($g['steps'][0]['name'] === 'tailscale') && ($g['steps'][0]['state'] === 'done') && ($g['steps'][2]['state'] === 'running'),
    'guide: Tailscale first, then the handshake steps as they run');
$g = fleet_join_guide_state(array('approval' => array('state' => 'wait', 'text' => '634403')), 'tunnel', false);
check(($g['state'] === 'waiting') && ($g['code'] === '634403'), 'guide: the approval code to compare');
$g = fleet_join_guide_state(array('connect' => array('state' => 'fail', 'text' => ''), 'fail' => array('state' => 'fail', 'text' => 'E105: hq is unreachable')), 'tunnel', false);
check(($g['state'] === 'failed') && ($g['error']['code'] === 'E105') && ($g['error']['text'] === 'hq is unreachable') &&
    ($g['error']['title'] === fleet_join_advice('E105')[0]), 'guide: a failure in plain words, with its likely cause');
check(fleet_join_guide_state(array('heartbeat' => array('state' => 'done', 'text' => '')), 'tunnel', false)['state'] === 'done', 'guide: joined');
foreach (array('E101', 'E102', 'E103', 'E104', 'E105', 'E108', 'E109', 'E110', 'E111', 'E121', 'E131', 'E133') as $code) {
	list($title, $cause) = fleet_join_advice($code);
	check(($title !== 'Joining failed') && ($cause !== ''), "advice for {$code}");
}
$cli = file_get_contents("{$root}/src/usr/local/sbin/freesense-join");
check((strpos($cli, "case 'webjob'") !== false) && (strpos($cli, '@unlink(FLEET_JOIN_REQUEST_FILE);') < strpos($cli, 'fleet_join($req[')) &&
    (substr_count($cli, 'fleet_join(') >= 2) && (strpos($cli, 'fleet_join_run(') === false),
    'console and WebUI share fleet_join(); the WebUI request (with the key) is deleted before joining');
$page = file_get_contents("{$root}/src/usr/local/www/system_fleet.php");
check((strpos($page, "mwexec_bg('/usr/local/bin/php /usr/local/sbin/freesense-join webjob')") !== false) && (strpos($page, 'chmod(FLEET_JOIN_REQUEST_FILE, 0600)') !== false) &&
    (strpos($page, '<script>') === false) && (strpos($page, 'onclick') === false),
    'the guide joins in the background, keeps the key out of the process list, and has no inline script');

/* ---- endpoints: what the check tries, and what counts as working ---- */
check(fleet_endpoint_decide($eps, $eps[0], 1000, 1050, 1100) === array('keep', $eps[0]), 'a handshake from before the switch does not make the new endpoint good');
check(fleet_endpoint_decide($eps, $eps[0], 1000, 9000, 1100) === array('good', $eps[0]), 'a clock that was set back does not stop the check');
check(fleet_endpoint_candidates($eps, '100.64.0.1:51830') === array($eps[0], $eps[1], '100.64.0.1:51830') && fleet_endpoint_candidates($eps, $eps[1]) === $eps && fleet_endpoint_candidates($eps, '') === $eps,
    'the last endpoint that worked stays a way back when the controller sends others');
check(fleet_endpoint_start($eps, array('good' => $eps[1], 'endpoint' => $eps[0])) === $eps[1] && fleet_endpoint_start($eps, array()) === $eps[0] &&
    fleet_endpoint_start($eps, array('good' => '100.64.0.1:51830', 'endpoint' => '100.64.0.1:51830')) === '100.64.0.1:51830' && fleet_endpoint_start($eps, array('endpoint' => 'gone.example:1')) === $eps[0],
    'boot starts with the last good endpoint');
check(fleet_endpoint_is('198.51.100.9:51830', '198.51.100.9:51830') && !fleet_endpoint_is('198.51.100.9:51830', '198.51.100.9:51831') && !fleet_endpoint_is('198.51.100.9:51830', '100.64.0.1:51830') &&
    fleet_endpoint_is('[2001:db8::1]:5', '[2001:db8:0::1]:5') && fleet_endpoint_is('hq.example:5', '192.0.2.1:5', array('192.0.2.9', '192.0.2.1')) && !fleet_endpoint_is('hq.example:5', '192.0.2.1:5') &&
    !fleet_endpoint_is('hq.example:5', '(none)'), 'the real endpoint of the tunnel is compared by address and port');
check(fleet_listener_due(array('state' => 'no_address', 'addresses' => array()), array('100.64.0.9')) === 'now' && fleet_listener_due(array('state' => 'running', 'addresses' => array('100.64.0.9')), array('100.64.0.9')) === null &&
    fleet_listener_due(array('state' => 'running', 'addresses' => array('100.64.0.8')), array('100.64.0.9')) === 'now' && fleet_listener_due(array('state' => 'error', 'addresses' => array('100.64.0.9')), array('100.64.0.9')) === 'later' &&
    fleet_listener_due(array('state' => 'no_address'), array()) === null, 'a listener whose address came up late is started');

/* ---- the endpoint check on a stand-in firewall ---- */
$box = sys_get_temp_dir() . '/fleetagent' . getmypid();
mkdir("{$box}/inc", 0700, true);
mkdir("{$box}/fleet", 0700);
foreach (array('fleet_node.inc', 'fleet_guard.inc', 'fleet_agent.inc') as $f) {
	file_put_contents("{$box}/inc/{$f}", str_replace(array("'/cf/conf/fleet'", "'/var/run/fleet-tunnel.lock'", 'function fleet_exec(', 'function fleet_listeners_refresh('),
	    array("'{$box}/fleet'", "'{$box}/tunnel.lock'", 'function real_exec(', 'function real_refresh('), file_get_contents("{$root}/src/etc/inc/{$f}")));
}
file_put_contents("{$box}/inc/restapi_listener.inc", '<?php function restapi_listeners_configure() { $GLOBALS["log"][] = "listeners"; }');
file_put_contents("{$box}/test.php", '<?php
set_include_path(' . var_export("{$box}/inc" . PATH_SEPARATOR . realpath("{$root}/src/etc/inc"), true) . ');
$pub = "' . $pub . '"; $log = array(); $up = false; $hs = 0; $real = "(none)"; $dns = false;
$mem = array("fleet" => array("enable" => true, "node_id" => "node-0123456789", "controller_url" => "https://hq", "method" => "wireguard", "overlay_address" => "fd12::10",
    "peer" => array("item" => array("public_key" => $pub, "endpoint" => "hq.invalid:51830", "allowed_ips" => "fd12::1/128"))));
function config_get_path($p, $d = null) { $v = $GLOBALS["mem"]; foreach (explode("/", $p) as $k) { if (!isset($v[$k])) { return $d; } $v = $v[$k]; } return $v; }
function config_set_path($p, $x) { $v = &$GLOBALS["mem"]; foreach (explode("/", $p) as $k) { $v = &$v[$k]; } $v = $x; }
function config_read_file($a, $b) { return true; }
function write_config($d) { $GLOBALS["log"][] = "write"; return array(); }
function install_cron_job(...$a) { $GLOBALS["log"][] = "cron"; }
function mwexec_bg($c) { $GLOBALS["log"][] = "bg"; }
function logger(...$a) {}
function localize_text($f, ...$a) { return $f; }
function fleet_listeners_refresh($n) {}
function fleet_exec(array $argv, array $env = array()) {
	global $log, $up, $hs, $real, $dns, $pub;
	$c = implode(" ", array_slice($argv, 1));
	if (strpos($c, "show") === 0) { return $up ? array(0, array($pub . "\t" . (strpos($c, "endpoints") ? $real : $hs))) : array(1, array("no such interface")); }
	if (strpos($c, "destroy")) { $up = false; return array(0, array()); }
	if (strpos($c, "create")) { $up = true; $log[] = "create"; }
	if (preg_match("/ endpoint (\S+)$/", $c, $m)) {
		$log[] = "endpoint " . $m[1];
		if (($m[1][0] === "h") && !$dns) { return array(1, array("Name does not resolve")); }
	}
	return array(0, array());
}
function ok($c, $m) { if (!$c) { echo "FAIL: {$m}: " . json_encode($GLOBALS["log"]); exit(1); } $GLOBALS["log"] = array(); }
require "fleet_agent.inc";
ok(fleet_endpoint_check(1000) === "no tunnel", "without a key nothing is made");
touch(FLEET_WG_KEY);
fleet_boot();
ok($up && $log === array("cron", "create", "bg"), "boot makes the tunnel, asks no DNS, and leaves the rest to the background");
$st = fleet_endpoint_state(); $t = $st["switched"];
ok(strpos(fleet_endpoint_check($t + 5), "keep hq.invalid:51830: wg failed") === 0 && $up && $log === array("endpoint hq.invalid:51830"), "a name that does not resolve is tried again; the tunnel stays");
$dns = true;
ok(fleet_endpoint_check($t + 65) === "keep hq.invalid:51830" && !in_array("create", $log, true), "and set once it resolves");
$up = false;
ok(fleet_endpoint_check($t + 125) === "made" && $up && $log === array("create", "endpoint hq.invalid:51830", "listeners"), "a missing tunnel is made again, with its listener");
$h = fopen(FLEET_TUNNEL_LOCK, "ce"); flock($h, LOCK_EX); $up = false;
ok(fleet_endpoint_check($t + 130) === "busy" && !$up, "never two at a time");
flock($h, LOCK_UN); $up = true;
/* A new list without the tailnet address that works: tried, and left again when it does not answer. */
$mem["fleet"]["controller_endpoints"] = "100.64.0.1:51830";
fleet_endpoint_state_save(array("endpoint" => "100.64.0.1:51830", "switched" => 0, "good" => "")); $hs = $t; $real = "100.64.0.1:51830";
fleet_endpoint_check($t + 10);
ok(fleet_endpoint_state()["good"] === "100.64.0.1:51830", "an endpoint that answers is remembered");
ok(fleet_endpoints_set(array("203.0.113.7:51830"), 1) === "set" && fleet_endpoint_current() === "203.0.113.7:51830" && fleet_stored_peers()[0]["endpoint"] === "203.0.113.7:51830", "a new address is used");
ok(fleet_endpoints_set(array("203.0.113.7:51830"), 1) === "unchanged", "the same again changes nothing");
$s = fleet_endpoint_state()["switched"]; $hs = $s - 5;
ok(fleet_endpoint_check($s + 5) === "keep 203.0.113.7:51830" && $log === array("endpoint 203.0.113.7:51830"), "the tunnel moves; an old handshake proves nothing");
$hs = $s + 20;
fleet_endpoint_check($s + 30);
ok(fleet_endpoint_state()["good"] === "100.64.0.1:51830", "a handshake over the old address does not make the new one good");
$hs = 0;
ok(fleet_endpoint_check($s + 200) === "switch 100.64.0.1:51830" && $log === array("endpoint 100.64.0.1:51830"), "no answer: back to the one that worked");
unlink(FLEET_WG_KEY); $up = false;
ok(fleet_endpoint_check($s + 400) === "no tunnel" && !$up, "after leaving nothing is made again");
echo "OK";
');
$out = (string)shell_exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg("{$box}/test.php") . ' 2>&1');
foreach (array_merge(glob("{$box}/fleet/*"), glob("{$box}/inc/*"), glob("{$box}/*.*")) as $f) {
	@unlink($f);
}
foreach (array('fleet', 'inc', '') as $d) {
	@rmdir("{$box}/{$d}");
}
check($out === 'OK', "the endpoint check: {$out}");

/* ---- the join guide knows a join that stopped, and one without an answer over the tunnel ---- */
$half = array('connect' => array('state' => 'done', 'text' => ''), 'tunnel' => array('state' => 'start', 'text' => ''));
check(fleet_join_guide_state($half, 'tunnel', false, false)['state'] === 'failed' && fleet_join_guide_state($half, 'tunnel', false, true)['state'] === 'running' &&
    fleet_join_guide_state($half, 'tunnel', true, false)['state'] === 'running' && fleet_join_guide_state(array(), 'tunnel', false, false)['state'] === 'idle', 'guide: a join whose process ended has failed');
$g = fleet_join_guide_state(array('heartbeat' => array('state' => 'warn', 'text' => 'no answer yet')), 'tunnel', false, false);
check($g['state'] === 'done' && $g['warning'] === 'no answer yet', 'guide: joined, with a warning when the controller does not answer over the tunnel');
check(strpos($cli, 'tell the controller') === false && strpos($cli, 'The controller is not told') !== false &&
    strpos(file_get_contents("{$root}/src/usr/local/www/system_fleet.php"), 'The controller is told') === false, 'leaving does not claim to tell the controller');
echo "FleetAgentSmokeTest: OK\n";
