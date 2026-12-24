<?php
/*
 * fleet_agent.inc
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
 * The managed-box agent: what joining a Fleet controller changes on this
 * firewall, and how to undo it.
 *
 * Joining creates
 *   - the API-only user "fleet-controller" and its API key (read-only for the
 *     "monitor" role); nobody knows the user's password,
 *   - a self-signed certificate for the box's API, which the controller pins,
 *   - the WireGuard interface wgfleet0 (method "wireguard"),
 *   - a REST API listener bound to the overlay address only, open only to the
 *     controller's networks, and
 *   - the <fleet> section of config.xml.
 * If the REST API was off, it is turned on for the listener only (not on the
 * WebGUI port), so joining adds no exposure. The WireGuard private key lives
 * in /cf/conf/fleet/wg.key, outside config.xml.
 *
 * Leaving (or Emergency Detach, which works without the controller) removes
 * all of it, keeping a copy of the last configuration. Functions marked
 * "pure" touch neither the system nor config.xml.
 */

require_once('fleet_node.inc');
require_once('fleet_join.inc');
require_once('fleet_guard.inc');
require_once('restapi/framework.inc');

define('FLEET_USER', 'fleet-controller');
define('FLEET_USER_DESCR', 'FreeSense Fleet controller (API only)');
define('FLEET_WG_IF', 'wgfleet0');
define('FLEET_WG_KEY', FLEET_NODE_DIR . '/wg.key');
define('FLEET_ARCHIVE_DIR', FLEET_NODE_DIR . '/archive');
define('FLEET_PROGRESS_FILE', '/var/run/fleet-join.json');
define('FLEET_NODE_API_PORT', 8444);
define('FLEET_WG_MTU', 1380);
/* Inside a tailnet (MTU 1280) the tunnel's packets plus WireGuard's 80 bytes must still fit. */
define('FLEET_WG_MTU_TAILNET', 1200);
define('FLEET_WG_KEEPALIVE', 25);
/* Held while the tunnel is made, checked or taken down (boot, the check every minute, joining, leaving). */
define('FLEET_TUNNEL_LOCK', '/var/run/fleet-tunnel.lock');
/* Where the controller can be reached (a standby controller adds a second endpoint), and when to try the next one. */
define('FLEET_ENDPOINT_STATE', FLEET_NODE_DIR . '/endpoint.json');
define('FLEET_ENDPOINT_STALE', 180);
define('FLEET_ENDPOINT_CRON', '/usr/local/bin/php /usr/local/sbin/freesense-fleet-endpoints');
define('FLEET_LISTENER_DESCR', 'FreeSense Fleet');
/* Extra connection paths (fleet_paths.inc) are listeners described "FreeSense Fleet path: <method>". */
define('FLEET_PATH_DESCR', 'FreeSense Fleet path: ');

/* pure: a REST API listener Fleet owns (the tunnel listener or a path). */
function fleet_listener_is_fleet($l): bool {
	$d = is_array($l) ? (string)($l['descr'] ?? '') : '';
	return ($d === FLEET_LISTENER_DESCR) || (strncmp($d, FLEET_PATH_DESCR, strlen(FLEET_PATH_DESCR)) === 0);
}
define('FLEET_CERT_DESCR', 'FreeSense Fleet node API');

/* ------------------------------------------------------------------ */
/* Pure builders                                                       */
/* ------------------------------------------------------------------ */

/*
 * pure: the privileges of the fleet-controller user. Everyone reads what the
 * heartbeat and backups need; "managed" may also change the areas Fleet
 * manages. REST API access itself is the page-system-restapi-keys privilege.
 */
function fleet_access_privs(string $role): array {
	$read = array('system', 'status', 'config', 'backup', 'packages', 'logs', 'management');
	$write = array('management', 'config', 'backup', 'packages', 'operations', 'system.settings', 'firewall.aliases', 'services.misc', 'firewall.rules', 'firewall.nat', 'firewall.vips');
	$privs = array('page-system-restapi-keys');
	foreach ($read as $area) {
		$privs[] = restapi_area_privilege($area, 'read');
	}
	if ($role === 'managed') {
		/* Templates read what they push. */
		foreach (array('firewall.aliases', 'firewall.rules', 'firewall.nat', 'firewall.vips') as $area) {
			$privs[] = restapi_area_privilege($area, 'read');
		}
		foreach ($write as $area) {
			$privs[] = restapi_area_privilege($area, 'write');
		}
	}
	return $privs;
}

/* pure: the config.xml entry of the fleet-controller user. */
function fleet_access_user_entry(int $uid, string $password_hash, string $role): array {
	return array(
		'name' => FLEET_USER,
		'descr' => FLEET_USER_DESCR,
		'scope' => 'user',
		'uid' => (string)$uid,
		'bcrypt-hash' => $password_hash,
		'expires' => '',
		'authorizedkeys' => '',
		'ipsecpsk' => '',
		'priv' => fleet_access_privs($role),
	);
}

/* pure: a peer {public_key, endpoint "host:port"|"[v6]:port"|"", allowed_ips [CIDR...]}. */
function fleet_valid_peer($peer): bool {
	if (!is_array($peer) || !preg_match('~^[A-Za-z0-9+/]{43}=$~D', (string)($peer['public_key'] ?? ''))) {
		return false;
	}
	$endpoint = (string)($peer['endpoint'] ?? '');
	if (($endpoint !== '') && !preg_match('~^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9][A-Za-z0-9.-]*):[0-9]{1,5}$~D', $endpoint)) {
		return false;
	}
	$ips = $peer['allowed_ips'] ?? null;
	if (!is_array($ips) || empty($ips) || (count($ips) > 8)) {
		return false;
	}
	foreach ($ips as $cidr) {
		if (!is_string($cidr) || !restapi_valid_network($cidr) || (strpos($cidr, '/') === false)) {
			return false;
		}
		/* A peer's addresses are management addresses: never a default route (0.0.0.0/0, ::/0) or a huge block that would swallow the firewall's own traffic. */
		list($ip, $bits) = explode('/', $cidr, 2);
		if ((int)$bits < ((strpos($ip, ':') !== false) ? 16 : 8)) {
			return false;
		}
	}
	return true;
}

/* pure: whether two networks (CIDR or address) overlap. */
function fleet_networks_overlap(string $a, string $b): bool {
	return restapi_ip_in_network(explode('/', $a)[0], $b) || restapi_ip_in_network(explode('/', $b)[0], $a);
}

/* pure: the first of $local that overlaps one of $overlay, or null (E107). */
function fleet_overlay_conflict(array $overlay, array $local): ?string {
	foreach ($local as $l) {
		foreach ($overlay as $o) {
			if (fleet_networks_overlap($l, $o)) {
				return $l;
			}
		}
	}
	return null;
}

/* pure: the networks the controller's tunnel traffic comes from (the peers' allowed ips). */
function fleet_controller_networks(array $peers): array {
	$nets = array();
	foreach ($peers as $peer) {
		foreach ($peer['allowed_ips'] as $cidr) {
			$nets[$cidr] = $cidr;
		}
	}
	return array_values($nets);
}

/* pure: the tunnel's MTU: smaller when a peer's endpoint is a tailnet address (100.64.0.0/10 or fd7a:115c:a1e0::/48). */
function fleet_tunnel_mtu(array $peers): int {
	foreach ($peers as $peer) {
		$host = trim((string)preg_replace('/:\d+$/', '', (string)($peer['endpoint'] ?? '')), '[]');
		if ((ip2long($host) !== false) && ((ip2long($host) & 0xFFC00000) === (ip2long('100.64.0.0') & 0xFFC00000))) {
			return FLEET_WG_MTU_TAILNET;
		}
		if (stripos($host, 'fd7a:115c:a1e0:') === 0) {
			return FLEET_WG_MTU_TAILNET;
		}
	}
	return FLEET_WG_MTU;
}

/* pure: whether an endpoint names an IP address (nothing to look up in DNS). */
function fleet_endpoint_is_address(string $endpoint): bool {
	return filter_var(trim((string)preg_replace('/:\d+$/D', '', $endpoint), '[]'), FILTER_VALIDATE_IP) !== false;
}

/*
 * pure: the commands that bring the tunnel up, as argument lists. The node
 * starts the connection (NAT safe); there is no listen port. An endpoint
 * with a DNS name is left out: fleet_tunnel_endpoint() sets it, so a name
 * that does not resolve yet cannot keep the tunnel from being made.
 */
function fleet_tunnel_commands(string $overlay_address, array $peers): array {
	$v6 = (strpos($overlay_address, ':') !== false);
	$cmds = array(
		array('/sbin/ifconfig', 'wg', 'create', 'name', FLEET_WG_IF),
		array('/usr/bin/wg', 'set', FLEET_WG_IF, 'private-key', FLEET_WG_KEY),
	);
	foreach ($peers as $peer) {
		$set = array('/usr/bin/wg', 'set', FLEET_WG_IF, 'peer', $peer['public_key']);
		if (!empty($peer['endpoint']) && fleet_endpoint_is_address($peer['endpoint'])) {
			array_push($set, 'endpoint', $peer['endpoint']);
		}
		array_push($set, 'persistent-keepalive', (string)FLEET_WG_KEEPALIVE, 'allowed-ips', implode(',', $peer['allowed_ips']));
		$cmds[] = $set;
	}
	$cmds[] = array('/sbin/ifconfig', FLEET_WG_IF, $v6 ? 'inet6' : 'inet', $overlay_address, $v6 ? 'prefixlen' : 'netmask',
	    $v6 ? '128' : '255.255.255.255');
	$cmds[] = array('/sbin/ifconfig', FLEET_WG_IF, 'mtu', (string)fleet_tunnel_mtu($peers), 'up');
	foreach (fleet_controller_networks($peers) as $cidr) {
		$cmds[] = array('/sbin/route', '-n', 'add', (strpos($cidr, ':') !== false) ? '-inet6' : '-inet', $cidr, '-interface', FLEET_WG_IF);
	}
	return $cmds;
}

/*
 * pure: the hostname and domain the controller named this box (its naming
 * group's pattern and domain), each null when not sent, not valid, or
 * already set.
 */
function fleet_join_names(array $m, string $hostname, string $domain): array {
	$host = strtolower(trim((string)($m['hostname'] ?? '')));
	$dom = strtolower(trim((string)($m['domain'] ?? '')));
	$host = (preg_match('/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/D', $host) && ($host !== strtolower($hostname))) ? $host : null;
	$dom = (preg_match('/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/D', $dom) && ($dom !== strtolower($domain))) ? $dom : null;
	return array($host, $dom);
}

/* pure: the <fleet><peer> section of these peers (fleet_peers_from_section() reads it back). */
function fleet_peers_to_section(array $peers): array {
	return array('item' => array_map(function ($p) {
		return array('public_key' => $p['public_key'], 'endpoint' => (string)($p['endpoint'] ?? ''), 'allowed_ips' => implode(' ', $p['allowed_ips']));
	}, $peers));
}

/* pure: the <fleet> section for a membership the controller granted. */
function fleet_membership_section(array $m, int $now, array $restapi_before): array {
	return array(
		'enable' => true,
		'node_id' => $m['node_id'],
		'controller_url' => $m['controller_url'],
		'controller_fingerprint' => $m['controller_fingerprint'],
		'controller_signing_key' => $m['controller_signing_key'],
		'method' => $m['method'],
		'overlay_address' => $m['overlay_address'],
		'role' => $m['role'],
		'hostname' => $m['hostname'],
		'domain' => (string)($m['domain'] ?? ''),
		'joined' => (string)$now,
		'listener_certref' => $m['listener_certref'],
		/* config.xml keeps a list under a wrapper element: <peer><item>...</item></peer>. */
		'peer' => fleet_peers_to_section($m['peers']),
		/* What the REST API setting was before, so leaving restores it. */
		'restapi_was_enabled' => !empty($restapi_before['enable']) ? 'yes' : 'no',
		'restapi_was_guiapi' => !empty($restapi_before['noguiapi']) ? 'no' : 'yes',
	);
}

/* pure: the listener the controller reaches this box's API on. */
function fleet_listener_post(array $m): array {
	return array('descr' => FLEET_LISTENER_DESCR, 'address' => 'fleet', 'port' => FLEET_NODE_API_PORT,
	    'certref' => $m['listener_certref'], 'allowednetworks' => implode(' ', fleet_controller_networks($m['peers'])),
	    'ratelimit' => '50', 'enable' => true, 'firewall' => true);
}

/*
 * pure: the early pf rule that lets the controller reach this box's API
 * through the tunnel (only from the controller's networks, only to the
 * overlay address and API port). Empty when not enrolled over WireGuard.
 */
function fleet_filter_early_rules_for(array $m, array $peers): string {
	$nets = fleet_controller_networks($peers);
	if (!$m['enrolled'] || ($m['method'] !== 'wireguard') || empty($nets) || !filter_var($m['overlay_address'], FILTER_VALIDATE_IP)) {
		return '';
	}
	$family = (strpos($m['overlay_address'], ':') !== false) ? 'inet6' : 'inet';
	return "pass in quick on " . FLEET_WG_IF . " {$family} proto tcp from { " . implode(' ', $nets) . " } to {$m['overlay_address']} port " .
	    FLEET_NODE_API_PORT . " keep state label \"USER_RULE: FreeSense Fleet controller access\"\n";
}

/* What filter.inc adds to the early rules. */
function fleet_filter_early_rules(): string {
	return fleet_filter_early_rules_for(fleet_node_membership(), fleet_stored_peers());
}

/*
 * pure: a configuration to restore, with this box's fleet membership taken
 * from the running configuration: the <fleet> section, the fleet-controller
 * user and its API keys, the API certificate, the Fleet listeners and the
 * endpoint check's cron job. A restore must never cut the box off from its
 * controller, nor bring back a fleet it left, whatever the backup contained
 * (also a backup from before the box joined).
 */
function fleet_restore_carry(array $restored, array $running): array {
	$mine = function ($list, callable $is) {
		return array_values(array_filter(is_array($list) ? $list : array(), function ($x) use ($is) {
			return is_array($x) && $is($x);
		}));
	};
	$theirs = function ($list, callable $is) {
		return array_values(array_filter(is_array($list) ? $list : array(), function ($x) use ($is) {
			return is_array($x) && !$is($x);
		}));
	};
	$is_user = function ($u) {
		return ($u['name'] ?? '') === FLEET_USER;
	};
	$is_token = function ($t) {
		return ($t['username'] ?? '') === FLEET_USER;
	};
	$is_cert = function ($c) {
		return ($c['descr'] ?? '') === FLEET_CERT_DESCR;
	};
	$is_listener = function ($l) {
		return fleet_listener_is_fleet($l);
	};
	$is_cron = function ($c) {
		return ($c['command'] ?? '') === FLEET_ENDPOINT_CRON;
	};

	/* An empty section reads back as text. */
	foreach (array('cert', 'restapi', 'cron') as $k) {
		if (isset($restored[$k]) && !is_array($restored[$k])) {
			$restored[$k] = array();
		}
	}
	if (isset($running['fleet'])) {
		$restored['fleet'] = $running['fleet'];
	} else {
		unset($restored['fleet']);
	}
	$restored['system']['user'] = array_merge($theirs($restored['system']['user'] ?? null, $is_user), $mine($running['system']['user'] ?? null, $is_user));
	$restored['system']['nextuid'] = (string)max((int)($restored['system']['nextuid'] ?? 0), (int)($running['system']['nextuid'] ?? 0));
	$restored['cert'] = array_merge($theirs($restored['cert'] ?? null, $is_cert), $mine($running['cert'] ?? null, $is_cert));
	$restored['restapi']['apitoken'] = array_merge($theirs($restored['restapi']['apitoken'] ?? null, $is_token),
	    $mine($running['restapi']['apitoken'] ?? null, $is_token));
	$restored['restapi']['apilistener'] = array_merge($theirs($restored['restapi']['apilistener'] ?? null, $is_listener),
	    $mine($running['restapi']['apilistener'] ?? null, $is_listener));
	if (isset($running['fleet'])) {
		/* The listener needs the REST API on; the WebGUI's own API stays as the backup had it. */
		$restored['restapi']['enable'] = true;
		if (!isset($restored['restapi']['noguiapi']) && !empty($running['restapi']['noguiapi'])) {
			$restored['restapi']['noguiapi'] = true;
		}
	}
	$cron = array_merge($theirs($restored['cron']['item'] ?? null, $is_cron), $mine($running['cron']['item'] ?? null, $is_cron));
	if (!empty($cron) || isset($restored['cron']['item'])) {
		$restored['cron'] = array('item' => $cron) + (is_array($restored['cron'] ?? null) ? $restored['cron'] : array());
	}
	foreach (array('cert', 'restapi') as $k) {
		foreach ($restored[$k] as $sub => $v) {
			if ($v === array()) {
				unset($restored[$k][$sub]);
			}
		}
	}
	if ($restored['cert'] === array()) {
		unset($restored['cert']);
	}
	return $restored;
}

/*
 * pure: a configuration to restore with the Fleet users and groups as they
 * are now (they are locked on this box, so an older backup must not undo
 * them). Unchanged when an id is another account's in the backup.
 */
function fleet_restore_carry_accounts(array $restored, array $running): array {
	$out = $restored;
	foreach (array('user' => array('uid', 'nextuid'), 'group' => array('gid', 'nextgid')) as $kind => list($id, $next)) {
		$mine = array();
		foreach ((array)($running['system'][$kind] ?? array()) as $e) {
			if (is_array($e) && !empty($e['fleet'])) {
				$mine[strtolower((string)$e['name'])] = $e;
			}
		}
		$ids = array_map('strval', array_column($mine, $id));
		$list = array();
		foreach ((array)($restored['system'][$kind] ?? array()) as $e) {
			if (!is_array($e) || !empty($e['fleet']) || isset($mine[strtolower((string)($e['name'] ?? ''))])) {
				continue;
			}
			if (in_array((string)($e[$id] ?? ''), $ids, true)) {
				return $restored;
			}
			$list[] = $e;
		}
		$out['system'][$kind] = array_merge($list, array_values($mine));
		$out['system'][$next] = (string)max((int)($restored['system'][$next] ?? 0), (int)($running['system'][$next] ?? 0));
	}
	return $out;
}

/* pure: why a parsed configuration cannot be restored on this box, or null. */
function fleet_restore_problem($parsed, string $running_version): ?string {
	if (!is_array($parsed) || !isset($parsed['version']) || !isset($parsed['system'])) {
		return 'This is not a FreeSense configuration.';
	}
	if (version_compare((string)$parsed['version'], $running_version, '>')) {
		return "The configuration is from a newer FreeSense (config version {$parsed['version']}, this firewall has {$running_version}). Update the firewall first.";
	}
	return null;
}

/* A configuration (whole, or with one restored area) with what Fleet keeps on this box: the membership and, while they are locked, its users and groups. */
function fleet_restore_keep(array $restored, array $running): array {
	$restored = fleet_restore_carry($restored, $running);
	return fleet_lock_accounts_active() ? fleet_restore_carry_accounts($restored, $running) : $restored;
}

/*
 * What a restore on the firewall itself (a backup file, the configuration
 * history) may install for the configuration in $path: $path, a private copy
 * with the membership kept (the caller deletes it), or null when it cannot
 * be read or policy Lock refuses it ($GLOBALS['fleet_lock_blocked']).
 */
function fleet_restore_prepare(string $path): ?string {
	require_once('xmlparse.inc');
	$root = g_get('xml_rootobj');
	$enrolled = (config_get_path('fleet/node_id', '') !== '');
	$parsed = parse_xml_config($path, array($root, 'pfsense'));
	if (!is_array($parsed)) {
		return $enrolled ? null : $path;
	}
	if (!$enrolled && !isset($parsed['fleet'])) {
		return $path;
	}
	$merged = fleet_restore_keep($parsed, config_get_path('', array()));
	$blocked = fleet_lock_refusal($merged);
	if ($blocked !== null) {
		logger(LOG_WARNING, localize_text('Configuration restore refused: %s', $blocked));
		file_notice('fleet-lock', $blocked, 'Fleet', '', 1, true);
		$GLOBALS['fleet_lock_blocked'] = $blocked;
		return null;
	}
	return fleet_restore_write($merged);
}

/* Write a configuration to a new private file; returns its path or null. */
function fleet_restore_write(array $conf): ?string {
	$tmp = g_get('tmp_path') . '/fleet-restore-' . bin2hex(random_bytes(6)) . '.xml';
	$xml = dump_xml_config($conf, g_get('xml_rootobj'));
	$umask = umask(077);
	$written = @file_put_contents($tmp, $xml);
	umask($umask);
	if ($written !== strlen($xml)) {
		@unlink($tmp);
		return null;
	}
	return $tmp;
}

/*
 * Restore a configuration from the controller. Runs inside a commit-confirm
 * window, so the box goes back by itself if the controller cannot confirm.
 */
function fleet_restore_apply(string $xml, string $description): void {
	global $config;
	require_once('xmlparse.inc');
	$root = g_get('xml_rootobj');
	/* The parser reads files only; this file holds secrets, so it is root-only and removed after. */
	$in = g_get('tmp_path') . '/fleet-restore-in-' . bin2hex(random_bytes(6)) . '.xml';
	$umask = umask(077);
	try {
		$parsed = (@file_put_contents($in, $xml) === false) ? -1 : parse_xml_config($in, array($root, 'pfsense'));
	} finally {
		@unlink($in);
		umask($umask);
	}
	$problem = fleet_restore_problem($parsed, (string)config_get_path('version', ''));
	if ($problem !== null) {
		throw new InvalidArgumentException($problem);
	}
	$tmp = fleet_restore_write(fleet_restore_carry($parsed, $config));
	if ($tmp === null) {
		throw new RuntimeException('The configuration could not be written.');
	}
	/* Policy Lock is for changes made here, not for the controller's own. */
	$was = fleet_lock_bypass();
	fleet_lock_bypass(true);
	try {
		if (!config_restore($tmp, $description, false)) {
			throw new RuntimeException('The configuration could not be restored.');
		}
	} finally {
		fleet_lock_bypass($was);
		@unlink($tmp);
	}
	/* Rules and aliases now; some settings (interfaces, services) apply fully after a reboot. */
	require_once('filter.inc');
	filter_configure();
}

/* pure: kern.boottime ("{ sec = 1792097681, usec = 168518 } Thu Oct ...") as a Unix time, or 0. */
function fleet_boottime_parse(string $sysctl): int {
	return preg_match('/\bsec = (\d+)/', $sysctl, $m) ? (int)$m[1] : 0;
}

/* pure: what the progress file holds after each join step. */
function fleet_progress_record(array $steps, string $name, string $state, string $text, int $now): array {
	$steps[$name] = array('state' => $state, 'text' => $text, 'time' => $now);
	return $steps;
}

/* ------------------------------------------------------------------ */
/* System access                                                       */
/* ------------------------------------------------------------------ */

/* Run a command (no shell), with $env added to the environment; returns array(exit code, output lines). */
function fleet_exec(array $argv, array $env = array()): array {
	$proc = proc_open($argv, array(1 => array('pipe', 'w'), 2 => array('pipe', 'w')), $pipes, null, empty($env) ? null : $env + getenv());
	if (!is_resource($proc)) {
		return array(127, array('could not run ' . $argv[0]));
	}
	$out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
	fclose($pipes[1]);
	fclose($pipes[2]);
	return array(proc_close($proc), array_values(array_filter(explode("\n", trim($out)), 'strlen')));
}

/* The subnets configured on this box, as CIDR strings. */
function fleet_local_networks(): array {
	$nets = array();
	foreach (get_configured_interface_list() as $ifname) {
		$ip = get_interface_ip($ifname);
		$bits = get_interface_subnet($ifname);
		if (is_ipaddrv4($ip) && ($bits !== false) && ($bits !== '')) {
			$nets[] = "{$ip}/{$bits}";
		}
		$ip6 = get_interface_ipv6($ifname);
		$bits6 = get_interface_subnetv6($ifname);
		if (is_ipaddrv6($ip6) && ($bits6 !== false) && ($bits6 !== '')) {
			$nets[] = "{$ip6}/{$bits6}";
		}
	}
	return $nets;
}

/* Take the tunnel down (also when it is half up). */
function fleet_tunnel_down(): void {
	fleet_exec(array('/sbin/ifconfig', FLEET_WG_IF, 'destroy'));
}

/* Run $fn while nothing else makes, checks or removes the tunnel; throws FleetLockBusy after $wait seconds. */
function fleet_tunnel_locked(callable $fn, int $wait) {
	return fleet_with_lock(@fopen(FLEET_TUNNEL_LOCK, 'ce'), $fn, $wait);
}

/*
 * Bring the tunnel up from the stored membership (with the tunnel lock
 * held); returns an error text or null. $lookup false: an endpoint with a
 * DNS name is not looked up, so nothing waits for DNS; the endpoint check
 * sets it later.
 */
function fleet_tunnel_up(array $m, array $peers, bool $lookup = true): ?string {
	fleet_tunnel_down();
	foreach (fleet_tunnel_commands($m['overlay_address'], $peers) as $argv) {
		list($rc, $out) = fleet_exec($argv);
		if ($rc !== 0) {
			fleet_tunnel_down();
			return basename($argv[0]) . ' failed: ' . implode(' ', $out);
		}
	}
	foreach ($lookup ? $peers : array() as $peer) {
		if (!empty($peer['endpoint']) && !fleet_endpoint_is_address($peer['endpoint'])) {
			$error = fleet_tunnel_endpoint($peer['public_key'], $peer['endpoint']);
			if ($error !== null) {
				fleet_tunnel_down();
				return $error;
			}
		}
	}
	return null;
}

/* Point the running tunnel at a controller endpoint (a DNS name is looked up now); returns an error text or null. */
function fleet_tunnel_endpoint(string $public_key, string $endpoint): ?string {
	/* wg(8) would repeat a failed lookup for over a minute. */
	list($rc, $out) = fleet_exec(array('/usr/bin/wg', 'set', FLEET_WG_IF, 'peer', $public_key, 'endpoint', $endpoint), array('WG_ENDPOINT_RESOLUTION_RETRIES' => '0'));
	if ($rc !== 0) {
		return 'wg failed: ' . implode(' ', $out);
	}
	fleet_exec(array('/sbin/ifconfig', FLEET_WG_IF, 'mtu', (string)fleet_tunnel_mtu(array(array('endpoint' => $endpoint)))));
	return null;
}

/* ------------------------------------------------------------------ */
/* Controller endpoints (primary and standby controller)               */
/* ------------------------------------------------------------------ */

/* pure: a controller endpoint list as sent (1-4 host:port, no repeats), or null when it is not one. */
function fleet_endpoints_valid($list): ?array {
	if (!is_array($list) || empty($list) || (count($list) > 4) || (array_values($list) !== $list)) {
		return null;
	}
	foreach ($list as $e) {
		if (!is_string($e) || !preg_match('~^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9][A-Za-z0-9.-]*):[0-9]{1,5}$~D', $e) || ((int)substr(strrchr($e, ':'), 1) > 65535)) {
			return null;
		}
	}
	return (count(array_unique($list)) === count($list)) ? $list : null;
}

/* pure: the endpoint after $current in $list (the first when $current is not in it). */
function fleet_endpoint_next(array $list, string $current): string {
	$i = array_search($current, $list, true);
	return ($i === false) ? $list[0] : $list[($i + 1) % count($list)];
}

/*
 * pure: the endpoints the check may use: the controller's list and, after
 * them, the last one that worked ($good). When the controller sends a new
 * address that does not answer, the tunnel finds its way back.
 */
function fleet_endpoint_candidates(array $list, string $good): array {
	return ((fleet_endpoints_valid(array($good)) === null) || in_array($good, $list, true)) ? $list : array_merge($list, array($good));
}

/* pure: the endpoint a tunnel made at boot starts with: the last good one of the list, else where the check was. */
function fleet_endpoint_start(array $list, array $state): string {
	$good = (string)($state['good'] ?? '');
	$last = (string)($state['endpoint'] ?? '');
	return in_array($good, $list, true) ? $good : (in_array($last, fleet_endpoint_candidates($list, $good), true) ? $last : (string)($list[0] ?? ''));
}

/*
 * pure: whether the tunnel's real endpoint ("address:port" as wg(8) shows
 * it) is this one. $addresses: what the endpoint's DNS name resolves to.
 */
function fleet_endpoint_is(string $endpoint, string $real, array $addresses = array()): bool {
	$split = function (string $e): array {
		return preg_match('/^(.+):(\d{1,5})$/D', $e, $m) ? array(trim($m[1], '[]'), (int)$m[2]) : array('', 0);
	};
	list($host, $port) = $split($endpoint);
	list($real_host, $real_port) = $split($real);
	$real_ip = @inet_pton($real_host);
	if (($real_ip === false) || ($port !== $real_port)) {
		return false;
	}
	foreach (fleet_endpoint_is_address($endpoint) ? array($host) : $addresses as $a) {
		if (@inet_pton($a) === $real_ip) {
			return true;
		}
	}
	return false;
}

/*
 * pure: what the endpoint check does with the controller's last handshake
 * ($handshake, 0 = none) and the last switch: array('good'|'keep'|'switch',
 * endpoint). A new endpoint gets FLEET_ENDPOINT_STALE seconds to answer; a
 * handshake from before the switch says nothing about it.
 */
function fleet_endpoint_decide(array $list, string $current, int $handshake, int $last_switch, int $now): array {
	/* The clock was set back: the switch is not in the future. */
	$last_switch = ($last_switch > $now) ? 0 : $last_switch;
	if (($handshake > 0) && ($handshake >= $last_switch) && (($now - $handshake) <= FLEET_ENDPOINT_STALE)) {
		return array('good', $current);
	}
	if ((count($list) < 2) || (($now - $last_switch) < FLEET_ENDPOINT_STALE)) {
		return array('keep', $current);
	}
	return array('switch', fleet_endpoint_next($list, $current));
}

/* pure: the controller's peer (the one with an endpoint), or null. */
function fleet_controller_peer(array $peers): ?array {
	foreach ($peers as $p) {
		if (!empty($p['endpoint'])) {
			return $p;
		}
	}
	return null;
}

/* pure: $peers with the controller peer's endpoint set to $endpoint. */
function fleet_peers_with_endpoint(array $peers, string $endpoint): array {
	foreach ($peers as $i => $p) {
		if (!empty($p['endpoint'])) {
			$peers[$i]['endpoint'] = $endpoint;
			break;
		}
	}
	return $peers;
}

/* The controller endpoints this firewall knows: the stored list, else the controller peer's endpoint. */
function fleet_controller_endpoints(): array {
	$list = fleet_endpoints_valid(array_values(array_filter(explode(',', (string)config_get_path('fleet/controller_endpoints', '')), 'strlen')));
	if ($list !== null) {
		return $list;
	}
	$peer = fleet_controller_peer(fleet_stored_peers());
	return ($peer === null) ? array() : array($peer['endpoint']);
}

/* {endpoint, switched, good}: what the endpoint check last did. */
function fleet_endpoint_state(): array {
	$s = json_decode((string)@file_get_contents(FLEET_ENDPOINT_STATE), true);
	return is_array($s) ? $s : array();
}

function fleet_endpoint_state_save(array $s): void {
	fleet_node_write(FLEET_ENDPOINT_STATE, json_encode($s));
}

/* The endpoint the tunnel uses now: the last one the check set, if it still may be used. */
function fleet_endpoint_current(): string {
	$list = fleet_controller_endpoints();
	$st = fleet_endpoint_state();
	$cur = (string)($st['endpoint'] ?? '');
	return in_array($cur, fleet_endpoint_candidates($list, (string)($st['good'] ?? '')), true) ? $cur : (string)($list[0] ?? '');
}

/*
 * Store the controller endpoints and the controller epoch. A lower epoch
 * than the stored one comes from a controller that was replaced: refused
 * (FLEET-E412). When the endpoint in use is not in the list, the tunnel
 * moves to the first of it with the next endpoint check (within a minute,
 * so this answer still gets out) and comes back to the old one when that
 * does not answer. Returns 'set' or 'unchanged'.
 */
function fleet_endpoints_set(array $list, int $epoch): string {
	if (fleet_endpoints_valid($list) === null) {
		throw new InvalidArgumentException('invalid_endpoints: endpoints must be 1-4 different host:port values');
	}
	$stored = (int)config_get_path('fleet/controller_epoch', 0);
	if ($epoch < $stored) {
		throw new DomainException(sprintf('FLEET-E412: A newer controller (epoch %d) manages this firewall; this controller (epoch %d) was replaced.', $stored, $epoch));
	}
	$joined = implode(',', $list);
	if (($joined === (string)config_get_path('fleet/controller_endpoints', '')) && ($epoch === $stored)) {
		return 'unchanged';
	}
	$cur = fleet_endpoint_current();
	config_set_path('fleet/controller_endpoints', $joined);
	config_set_path('fleet/controller_epoch', (string)$epoch);
	config_set_path('fleet/peer', fleet_peers_to_section(fleet_peers_with_endpoint(fleet_stored_peers(), $list[0])));
	write_config(sprintf('Fleet: the controller can be reached at %s', implode(', ', $list)));
	if (!in_array($cur, $list, true)) {
		$move = function () use ($list, $cur) {
			$good = (string)(fleet_endpoint_state()['good'] ?? '');
			fleet_endpoint_state_save(array('endpoint' => $list[0], 'switched' => time(), 'good' => ($good !== '') ? $good : $cur));
		};
		try {
			fleet_tunnel_locked($move, 20);
		} catch (FleetLockBusy $e) {
			$move();
		}
	}
	return 'set';
}

/*
 * Every minute (cron) and once in the background at boot: make the tunnel
 * when it is missing, look the controller's name up again when it does not
 * answer, and after a while try its next endpoint. Returns what was done.
 */
function fleet_endpoint_check(int $now): string {
	if (!fleet_node_membership()['enrolled']) {
		return 'not in a fleet';
	}
	try {
		list($made, $done) = fleet_tunnel_locked(function () use ($now) {
			return fleet_endpoint_check_locked($now);
		}, 0);
	} catch (FleetLockBusy $e) {
		return 'busy';
	}
	if ($made) {
		/* The API listener could not bind while the tunnel's address was missing. */
		require_once('restapi_listener.inc');
		restapi_listeners_configure();
	}
	fleet_listeners_refresh($now);
	return $done;
}

/* Returns array(whether the tunnel was made, what was done). */
function fleet_endpoint_check_locked(int $now): array {
	/* As it is now: the firewall may have left (or joined again) since this process started. The key goes first when it leaves. */
	config_read_file(true, true);
	$m = fleet_node_membership();
	$peers = fleet_stored_peers();
	$peer = fleet_controller_peer($peers);
	if (!$m['enrolled'] || ($m['method'] !== 'wireguard') || !is_file(FLEET_WG_KEY) || ($peer === null)) {
		return array(false, 'no tunnel');
	}
	$list = fleet_controller_endpoints();
	$cur = fleet_endpoint_current();
	$st = fleet_endpoint_state();
	$good = (string)($st['good'] ?? '');
	list($rc, $out) = fleet_exec(array('/usr/bin/wg', 'show', FLEET_WG_IF, 'latest-handshakes'));
	if ($rc !== 0) {
		$error = fleet_tunnel_up($m, fleet_peers_with_endpoint($peers, $cur), false);
		if ($error !== null) {
			logger(LOG_ERR, localize_text('Fleet: the management tunnel did not start: %s', $error));
			return array(false, $error);
		}
		fleet_endpoint_state_save(array('endpoint' => $cur, 'switched' => $now, 'good' => $good));
		fleet_tunnel_endpoint($peer['public_key'], $cur);
		logger(LOG_NOTICE, 'Fleet: the management tunnel was missing and was made again.');
		return array(true, 'made');
	}
	$hs = (int)fleet_wg_value($out, $peer['public_key']);
	list($act, $ep) = fleet_endpoint_decide(fleet_endpoint_candidates($list, $good), $cur, $hs, (int)($st['switched'] ?? 0), $now);
	if ($act === 'good') {
		/* The controller can also reach this firewall from another address of its own, which the tunnel then follows: that says nothing about $cur. */
		if (($good !== $cur) && fleet_endpoint_is($cur, fleet_wg_value(fleet_exec(array('/usr/bin/wg', 'show', FLEET_WG_IF, 'endpoints'))[1], $peer['public_key']),
		    fleet_endpoint_is_address($cur) ? array() : fleet_endpoint_lookup($cur))) {
			fleet_endpoint_state_save(array('endpoint' => $cur, 'switched' => (int)($st['switched'] ?? 0), 'good' => $cur));
		}
		return array(false, "good {$cur}");
	}
	if ($act === 'switch') {
		fleet_endpoint_state_save(array('endpoint' => $ep, 'switched' => $now, 'good' => $good));
		logger(LOG_NOTICE, localize_text('Fleet: the controller did not answer at %s; trying %s', $cur, $ep));
	}
	/* Also when it stays: a DNS name may have a new address, or none was known at boot. */
	$error = fleet_tunnel_endpoint($peer['public_key'], $ep);
	return array(false, "{$act} {$ep}" . (($error === null) ? '' : ": {$error}"));
}

/* pure: the value of a peer in "wg show <if> latest-handshakes" or "endpoints" output lines, or ''. */
function fleet_wg_value(array $lines, string $public_key): string {
	foreach ($lines as $line) {
		$f = preg_split('/\s+/', trim($line));
		if (($f[0] ?? '') === $public_key) {
			return (string)($f[1] ?? '');
		}
	}
	return '';
}

/* The addresses the name in an endpoint resolves to now. */
function fleet_endpoint_lookup(string $endpoint): array {
	$name = (string)preg_replace('/:\d+$/D', '', $endpoint);
	return array_merge(gethostbynamel($name) ?: array(), array_column(@dns_get_record($name, DNS_AAAA) ?: array(), 'ipv6'));
}

/* The endpoint check runs every minute on a firewall with a tunnel; put its cron job back when a restore dropped it. */
function fleet_endpoint_cron_ensure(): void {
	foreach (config_get_path('cron/item', array()) as $item) {
		if (is_array($item) && (($item['command'] ?? '') === FLEET_ENDPOINT_CRON)) {
			return;
		}
	}
	install_cron_job(FLEET_ENDPOINT_CRON, true, '*', '*', '*', '*', '*', 'root');
}

/*
 * pure: whether a listener has to be set up (again), from its last state
 * and the addresses it resolves to now: 'now' when its address came up
 * later or changed (tailscale0 after a reboot), 'later' when it is down for
 * another reason (not tried every minute), or null.
 */
function fleet_listener_due(array $status, array $addresses): ?string {
	if (empty($addresses)) {
		return null;
	}
	if ((($status['state'] ?? 'no_address') === 'no_address') || (($status['addresses'] ?? array()) !== $addresses)) {
		return 'now';
	}
	return ($status['state'] === 'running') ? null : 'later';
}

/* Start Fleet's API listeners whose address was not there when they were set up, and their firewall rules. */
function fleet_listeners_refresh(int $now): void {
	require_once('restapi.inc');
	require_once('restapi_listener.inc');
	/* While the system starts, rc.bootup sets the listeners up itself. */
	if (!restapi_enabled() || is_platform_booting()) {
		return;
	}
	$status = restapi_listener_status();
	$due = array();
	foreach (restapi_listeners() as $l) {
		if ($l['enable'] && fleet_listener_is_fleet($l)) {
			$due[] = fleet_listener_due((array)($status[$l['id']] ?? array()), restapi_listener_resolve($l)['addresses']);
		}
	}
	if (in_array('now', $due, true)) {
		restapi_listeners_apply();
	} elseif (in_array('later', $due, true) && ((intdiv($now, 60) % 10) === 0)) {
		restapi_listeners_configure();
	}
}

/* The peers stored in config.xml <fleet>. */
function fleet_stored_peers(): array {
	return fleet_peers_from_section((array)config_get_path('fleet/peer', []));
}

/*
 * pure: the peers of a <fleet><peer> section as read back from config.xml:
 * <peer><item>..</item></peer> gives ['item' => entry] for one peer and
 * ['item' => [entry, ...]] for several.
 */
function fleet_peers_from_section(array $section): array {
	$items = $section['item'] ?? $section;
	if (is_array($items) && isset($items['public_key'])) {
		$items = array($items);
	}
	$peers = array();
	foreach ((array)$items as $p) {
		if (is_array($p)) {
			$peers[] = array('public_key' => (string)($p['public_key'] ?? ''), 'endpoint' => (string)($p['endpoint'] ?? ''),
			    'allowed_ips' => preg_split('/\s+/', trim((string)($p['allowed_ips'] ?? '')), -1, PREG_SPLIT_NO_EMPTY));
		}
	}
	return array_values(array_filter($peers, 'fleet_valid_peer'));
}

/*
 * At boot: bring the tunnel up for a managed box (rc.bootup, before the
 * listeners start). Never waits for DNS or the controller: the endpoint
 * check does that in the background, and every minute after.
 */
function fleet_boot(): void {
	$m = fleet_node_membership();
	if ($m['enrolled']) {
		fleet_access_refresh($m['role']);
	}
	if (!$m['enrolled'] || ($m['method'] !== 'wireguard') || !is_file(FLEET_WG_KEY)) {
		return;
	}
	fleet_endpoint_cron_ensure();
	$st = fleet_endpoint_state();
	$start = fleet_endpoint_start(fleet_controller_endpoints(), $st);
	try {
		$error = fleet_tunnel_locked(function () use ($m, $start, $st) {
			fleet_endpoint_state_save(array('endpoint' => $start, 'switched' => time(), 'good' => (string)($st['good'] ?? '')));
			return fleet_tunnel_up($m, fleet_peers_with_endpoint(fleet_stored_peers(), $start), false);
		}, 5);
	} catch (FleetLockBusy $e) {
		$error = $e->getMessage();
	}
	if ($error !== null) {
		logger(LOG_ERR, localize_text('Fleet: the management tunnel did not start: %s', $error));
	}
	mwexec_bg(FLEET_ENDPOINT_CRON);
}

/*
 * After a System update a role may grant more (or less): bring the
 * fleet-controller user's privileges in line with what this version gives
 * its role. Saves only when they differ.
 */
function fleet_access_refresh(string $role): bool {
	foreach (config_get_path('system/user', array()) as $i => $u) {
		if (!is_array($u) || (($u['name'] ?? '') !== FLEET_USER)) {
			continue;
		}
		$want = fleet_access_privs($role);
		if ((array)($u['priv'] ?? array()) === $want) {
			return false;
		}
		config_set_path("system/user/{$i}/priv", $want);
		$was = fleet_lock_bypass();
		fleet_lock_bypass(true);
		write_config('Fleet: controller access updated for this version');
		fleet_lock_bypass($was);
		logger(LOG_NOTICE, 'Fleet: the controller access was updated for this version.');
		return true;
	}
	return false;
}

/*
 * Create the fleet-controller user, its API key and the API certificate.
 * Returns array(api key, undo, array(cert_sha256, certref)). Throws on failure
 * after undoing its own work.
 */
function fleet_access_create(string $role): array {
	fleet_lock_bypass(true);
	try {
		return fleet_access_create_unlocked($role);
	} finally {
		fleet_lock_bypass(false);
	}
}

function fleet_access_create_unlocked(string $role): array {
	require_once('auth.inc');
	require_once('certs.inc');
	require_once('restapi.inc');
	foreach (config_get_path('system/user', array()) as $u) {
		if (is_array($u) && (($u['name'] ?? '') === FLEET_USER) && (($u['descr'] ?? '') === FLEET_USER_DESCR)) {
			/* Left by a join that was stopped half-way (a restart): this firewall is in no fleet. */
			fleet_access_remove();
		}
	}
	if (restapi_local_user(FLEET_USER) !== null) {
		throw new RuntimeException('The user ' . FLEET_USER . ' already exists.');
	}
	$undo = function () {
		fleet_access_remove();
	};
	try {
		$uid = (int)config_get_path('system/nextuid');
		config_set_path('system/nextuid', $uid + 1);
		$entry = fleet_access_user_entry($uid, password_hash(bin2hex(random_bytes(32)), PASSWORD_BCRYPT), $role);
		config_set_path('system/user/', $entry);
		write_config('Fleet: user ' . FLEET_USER . ' created.');
		/* getUserEntry() reads an index built when auth.inc loaded. */
		$GLOBALS['userindex'] = index_users();
		local_user_set($entry);

		$post = array('username' => FLEET_USER, 'descr' => 'FreeSense Fleet controller', 'expires_days' => '');
		if ($role !== 'managed') {
			$post['readonly'] = true;
		}
		$token = restapi_create_token($post);
		if (!empty($token['input_errors'])) {
			throw new RuntimeException(implode(' ', $token['input_errors']));
		}

		$cert = array('refid' => uniqid(), 'descr' => FLEET_CERT_DESCR);
		$dn = array('organizationName' => 'FreeSense Fleet node', 'commonName' => config_get_path('system/hostname') . '-fleet');
		if (!cert_create($cert, null, 0, 3650, $dn, 'self-signed', 'sha256', 'ECDSA', 'prime256v1')) {
			throw new RuntimeException('The API certificate could not be created.');
		}
		config_set_path('cert/', $cert);
		write_config('Fleet: API certificate created.');
		return array($token['token'], $undo, array('cert_sha256' => fleet_cert_fingerprint(base64_decode($cert['crt'])),
		    'certref' => $cert['refid']));
	} catch (Throwable $e) {
		$undo();
		throw $e;
	}
}

/* Remove the fleet-controller user, its keys and the API certificate. */
function fleet_access_remove(): void {
	require_once('auth.inc');
	foreach (config_get_path('system/user', []) as $idx => $user) {
		if (is_array($user) && (($user['name'] ?? '') === FLEET_USER)) {
			local_user_del($user);
			local_user_revoke_api_keys(FLEET_USER);
			config_del_path("system/user/{$idx}");
			config_set_path('system/user', array_values(config_get_path('system/user', [])));
		}
	}
	foreach (config_get_path('cert', []) as $idx => $cert) {
		if (is_array($cert) && (($cert['descr'] ?? '') === FLEET_CERT_DESCR)) {
			config_del_path("cert/{$idx}");
			config_set_path('cert', array_values(config_get_path('cert', [])));
		}
	}
	write_config('Fleet: access for the controller removed.');
	$GLOBALS['userindex'] = index_users();
}

/*
 * Apply a membership: key file, <fleet> section, listener, tunnel. Returns an
 * undo callable. Throws (after undoing its own work) with the reason.
 */
function fleet_apply(array $m): callable {
	fleet_lock_bypass(true);
	try {
		return fleet_apply_unlocked($m);
	} finally {
		fleet_lock_bypass(false);
	}
}

function fleet_apply_unlocked(array $m): callable {
	require_once('restapi.inc');
	require_once('restapi_listener.inc');
	foreach ($m['peers'] as $peer) {
		if (!fleet_valid_peer($peer)) {
			throw new RuntimeException('The controller sent an invalid tunnel peer.');
		}
	}
	if (!preg_match('~^[0-9a-fA-F:.]+$~D', $m['overlay_address']) || !filter_var($m['overlay_address'], FILTER_VALIDATE_IP)) {
		throw new RuntimeException('The controller sent an invalid overlay address.');
	}
	$conflict = fleet_overlay_conflict(array_merge(array($m['overlay_address'] . '/' . (strpos($m['overlay_address'], ':') ? '128' : '32')),
	    fleet_controller_networks($m['peers'])), fleet_local_networks());
	if ($conflict !== null) {
		throw new FleetJoinError('E107', "The management network overlaps a local subnet ({$conflict}). Choose another overlay on the controller.");
	}
	$restapi_before = (array)config_get_path('restapi', []);
	$m['controller_networks'] = fleet_controller_networks($m['peers']);

	$names_before = array('hostname' => (string)config_get_path('system/hostname', ''), 'domain' => (string)config_get_path('system/domain', ''));
	$undo = function () use ($restapi_before, $names_before) {
		fleet_leave('rollback', $restapi_before, $names_before);
	};
	try {
		if (!fleet_node_dir(FLEET_NODE_DIR) || !fleet_node_write(FLEET_WG_KEY, $m['wg_private'] . "\n")) {
			throw new RuntimeException('The tunnel key could not be saved.');
		}
		config_set_path('fleet', fleet_membership_section($m, time(), $restapi_before));
		/* The name the controller gave this box (its naming group). */
		list($new_host, $new_domain) = fleet_join_names($m, $names_before['hostname'], $names_before['domain']);
		if ($new_host !== null) {
			config_set_path('system/hostname', $new_host);
		}
		if ($new_domain !== null) {
			config_set_path('system/domain', $new_domain);
		}
		if (empty($restapi_before['enable'])) {
			/* On for the listener only: nothing new on the WebGUI port. */
			config_set_path('restapi/enable', true);
			config_set_path('restapi/noguiapi', true);
		}
		if ($m['method'] === 'wireguard') {
			install_cron_job(FLEET_ENDPOINT_CRON, true, '*', '*', '*', '*', '*', 'root', false);
		}
		write_config('Fleet: joined ' . $m['controller_url'] . '.');
		if ($m['method'] === 'wireguard') {
			$error = fleet_tunnel_locked(function () use ($m) {
				return fleet_tunnel_up($m, $m['peers']);
			}, 60);
			if ($error !== null) {
				throw new RuntimeException($error);
			}
		}
		$saved = restapi_listener_save(fleet_listener_post($m));
		if (!empty($saved['input_errors'])) {
			throw new RuntimeException('The management API listener could not be set up: ' . implode(' ', $saved['input_errors']));
		}
		if (($new_host !== null) || ($new_domain !== null)) {
			system_hostname_configure();
			system_hosts_generate();
			system_resolvconf_generate();
		}
		logger(LOG_NOTICE, localize_text('Fleet: this firewall is now managed by %s.', $m['controller_url']));
		return $undo;
	} catch (Throwable $e) {
		$undo();
		throw $e;
	}
}

/*
 * Whether the controller answered over the new tunnel within $seconds: a
 * handshake (the keepalive starts one at once). Without one, outbound UDP
 * to the controller is probably blocked.
 */
function fleet_tunnel_answers(int $seconds): bool {
	$peer = fleet_controller_peer(fleet_stored_peers());
	for ($i = 0; ($peer !== null) && ($i < $seconds); $i++) {
		if ((int)fleet_wg_value(fleet_exec(array('/usr/bin/wg', 'show', FLEET_WG_IF, 'latest-handshakes'))[1], $peer['public_key']) > 0) {
			return true;
		}
		sleep(1);
	}
	return false;
}

/*
 * Leave the fleet: $why is "leave", "detach" (the same, from the console) or
 * "rollback" (a failed join, which also puts the names in $names back).
 * Drops open change windows, so none brings the membership back; removes
 * the listener, tunnel, access and <fleet>, restores the REST API setting
 * and keeps a copy of the last configuration. The controller is not told,
 * and the users and groups it made stay.
 */
function fleet_leave(string $why, ?array $restapi_before = null, array $names = array()): void {
	fleet_lock_bypass(true);
	$leave = function () use ($why, $restapi_before, $names) {
		fleet_leave_unlocked($why, $restapi_before, $names);
	};
	try {
		try {
			$lock_taken = false;
			fleet_confirm_locked(function () use ($leave, &$lock_taken) {
				$lock_taken = true;
				$leave();
			}, 120);
		} catch (FleetLockBusy $e) {
			if ($lock_taken) {
				throw $e;
			}
			/* Leaving always works, also when the lock does not (a full disk, a step that hangs). */
			$leave();
		}
	} finally {
		fleet_lock_bypass(false);
	}
}

function fleet_leave_unlocked(string $why, ?array $restapi_before, array $names): void {
	fleet_confirm_discard();
	/* A window that was just reverted changed the configuration under this process. */
	config_read_file(true, false);
	require_once('restapi_listener.inc');
	if (($why !== 'rollback') && is_file(g_get('conf_path') . '/config.xml')) {
		if (fleet_node_dir(FLEET_ARCHIVE_DIR)) {
			$archive = FLEET_ARCHIVE_DIR . '/config-' . time() . '.xml';
			@copy(g_get('conf_path') . '/config.xml', $archive);
			@chmod($archive, 0600);
		}
	}
	if ($restapi_before === null) {
		$restapi_before = array(
			'enable' => (config_get_path('fleet/restapi_was_enabled') === 'yes'),
			'noguiapi' => (config_get_path('fleet/restapi_was_guiapi') === 'no'),
		);
	}
	$list = array_values(array_filter((array)config_get_path('restapi/apilistener', []), function ($l) {
		return !fleet_listener_is_fleet($l);
	}));
	config_set_path('restapi/apilistener', $list);
	if (empty($restapi_before['enable'])) {
		config_del_path('restapi/enable');
		config_del_path('restapi/noguiapi');
	}
	config_del_path('fleet');
	install_cron_job(FLEET_ENDPOINT_CRON, false, '*', '*', '*', '*', '*', 'root', false);
	$renamed = false;
	foreach ($names as $k => $v) {
		$renamed = $renamed || ((string)config_get_path("system/{$k}", '') !== $v);
		config_set_path("system/{$k}", $v);
	}
	fleet_access_remove();
	/* Without its key the endpoint check does not make the tunnel again. */
	@unlink(FLEET_WG_KEY);
	try {
		fleet_tunnel_locked('fleet_tunnel_down', 60);
	} catch (FleetLockBusy $e) {
		fleet_tunnel_down();
	}
	@unlink(FLEET_POLICY_BUNDLE);
	/* The endpoint check's memory belongs to the old controller: a new join must not inherit it. */
	@unlink(FLEET_ENDPOINT_STATE);
	/* Other boxes' replicas are fleet data; a box that left keeps none. */
	foreach (glob(FLEET_VAULT_DIR . '/*') ?: array() as $file) {
		@unlink($file);
	}
	@rmdir(FLEET_VAULT_DIR);
	write_config("Fleet: left the fleet ({$why}).");
	restapi_listeners_apply();
	if ($renamed) {
		system_hostname_configure();
		system_hosts_generate();
		system_resolvconf_generate();
	}
	logger(LOG_NOTICE, localize_text('Fleet: this firewall left its fleet (%s).', $why));
}

/* The progress of a join, for the WebUI and console (a JSON file in RAM). */
function fleet_progress_write(string $name, string $state, string $text): void {
	$steps = @json_decode((string)@file_get_contents(FLEET_PROGRESS_FILE), true);
	$steps = fleet_progress_record(is_array($steps) ? $steps : array(), $name, $state, $text, time());
	@file_put_contents(FLEET_PROGRESS_FILE, json_encode($steps), LOCK_EX);
	@chmod(FLEET_PROGRESS_FILE, 0600);
}

/* The inventory sent when enrolling. */
function fleet_inventory(): array {
	$serial = trim((string)@shell_exec('/bin/kenv -q smbios.system.serial 2>/dev/null'));
	return array('hostname' => config_get_path('system/hostname'), 'version' => trim((string)@file_get_contents('/etc/version')),
	    'platform' => php_uname('m'), 'serial' => $serial, 'cpu' => get_single_sysctl('hw.model'),
	    'memory_bytes' => (int)get_single_sysctl('hw.physmem'), 'instance_id' => (string)config_get_path('cloudinit/instance_id', ''));
}

/* The real $io for fleet_join_run(). */
function fleet_join_io(array $link): array {
	return array(
		'post' => function ($path, $body, $bearer) use ($link) { return fleet_http_pinned($link, 'POST', $path, $body, $bearer); },
		'get' => function ($path, $bearer) use ($link) { return fleet_http_pinned($link, 'GET', $path, null, $bearer); },
		'wg_keypair' => 'fleet_wg_keypair',
		'clock' => 'time',
		'create_access' => 'fleet_access_create',
		'apply' => 'fleet_apply',
		'inventory' => 'fleet_inventory',
		'step' => 'fleet_progress_write',
		'sleep' => 'sleep',
		'answers' => function () { return fleet_tunnel_answers(30); },
	);
}

/* The WebUI's join request: link text and key, read and deleted by the background job (never on a command line). */
define('FLEET_JOIN_REQUEST_FILE', '/var/run/fleet-join-request.json');
/* Locked by the process that joins, for as long as it runs. */
define('FLEET_JOIN_LOCK', '/var/run/fleet-join.lock');

/* Take ($take true) or give back the join lock of this process; returns whether it holds it. */
function fleet_join_lock(bool $take): bool {
	static $held = null;
	if ($take && ($held === null)) {
		$fh = @fopen(FLEET_JOIN_LOCK, 'ce');
		if (($fh !== false) && flock($fh, LOCK_EX | LOCK_NB)) {
			$held = $fh;
		}
	} elseif (!$take && ($held !== null)) {
		flock($held, LOCK_UN);
		fclose($held);
		$held = null;
	}
	return $held !== null;
}

/* Whether a process is joining this firewall right now. */
function fleet_join_running(): bool {
	$fh = @fopen(FLEET_JOIN_LOCK, 'ce');
	if ($fh === false) {
		return false;
	}
	$free = flock($fh, LOCK_EX | LOCK_NB);
	if ($free) {
		flock($fh, LOCK_UN);
	}
	fclose($fh);
	return !$free;
}

/* Whether the WebUI's join request still waits for its job; one that no job took within a minute is dropped (it holds the join key). */
function fleet_join_requested(): bool {
	$t = @filemtime(FLEET_JOIN_REQUEST_FILE);
	if ($t === false) {
		return false;
	}
	if ((time() - $t) > 60) {
		@unlink(FLEET_JOIN_REQUEST_FILE);
		return false;
	}
	return true;
}

/*
 * Join with a link (or the controller's invitation text) and the key as
 * typed: Tailscale first when the link says so (installed and logged in
 * with the one-time key the link carries, or a seed's), then the
 * handshake. $seed / $secret: a join seed and its PIN. $say: progress in
 * words; $step: each handshake step (fleet_progress_write by default).
 * Refuses a box that is already managed or joining (E109). Returns the
 * membership; throws FleetJoinError and leaves nothing half done.
 */
function fleet_join(string $text, string $key_typed, ?array $seed = null, string $secret = '', ?callable $say = null, ?callable $step = null): array {
	if (!fleet_join_lock(true)) {
		throw new FleetJoinError('E109', 'This firewall is joining a fleet right now. Wait until that has finished.');
	}
	try {
		return fleet_join_locked($text, $key_typed, $seed, $secret, $say, $step);
	} finally {
		fleet_join_lock(false);
	}
}

function fleet_join_locked(string $text, string $key_typed, ?array $seed = null, string $secret = '', ?callable $say = null, ?callable $step = null): array {
	require_once('fleet_seed.inc');
	$say = $say ?? function ($t) { };
	if (fleet_node_membership()['enrolled']) {
		throw new FleetJoinError('E109', 'This firewall is already managed. Leave its fleet first.');
	}
	$paste = fleet_join_paste_parse($text);
	$link = $paste['link'];
	$key = ($key_typed !== '') ? fleet_join_key_normalize($key_typed) : $paste['key'];
	if ($key === null) {
		throw new FleetJoinError('E103', 'The join key is not valid. Check it for typing mistakes.');
	}
	@unlink(FLEET_PROGRESS_FILE);
	$ts_key = null;
	if (($seed !== null) && isset($seed['tailscale'])) {
		$ts_key = fleet_seed_tailscale_key($seed, ($seed['mode'] === 'attended') ? $key : $secret);
		if ($ts_key === null) {
			throw new FleetJoinError('E131', 'The seed\'s Tailscale key could not be opened.');
		}
	} elseif ($link['ts_sealed'] !== '') {
		/* $key is the normalised data: give it back its check character, as the seal functions take a key as shown. */
		$ts_key = fleet_unseal_with_key($link['ts_sealed'], $key . fleet_join_key_check($key));
		if (($ts_key === null) || !fleet_seed_tailscale_key_valid($ts_key)) {
			throw new FleetJoinError('E131', 'The Tailscale key in the link could not be opened with this join key.');
		}
	}
	if ($link['mode'] === 'tailscale') {
		fleet_progress_write('tailscale', 'start', '');
		try {
			if ($ts_key !== null) {
				$ip = fleet_tailscale_up($ts_key, $say);
			} else {
				exec('/usr/local/bin/tailscale ip -4 2>/dev/null', $out, $rc);
				$ip = (($rc === 0) && filter_var(trim((string)($out[0] ?? '')), FILTER_VALIDATE_IP)) ? trim($out[0]) : '';
				if ($ip === '') {
					throw new FleetJoinError('E133', 'The link joins over Tailscale, but this firewall is not in a tailnet and the link carries no Tailscale key. Ask for an invitation over Tailscale with a key, or log Tailscale in first.');
				}
			}
		} catch (FleetJoinError $e) {
			fleet_progress_write('tailscale', 'fail', $e->fleet_code . ': ' . $e->getMessage());
			fleet_progress_write('fail', 'fail', $e->fleet_code . ': ' . $e->getMessage());
			throw $e;
		}
		fleet_progress_write('tailscale', 'done', $ip);
		$say("In the tailnet as {$ip}");
	}
	$say('Checking the controller');
	try {
		fleet_join_probe($link);
	} catch (FleetJoinError $e) {
		fleet_progress_write('fail', 'fail', $e->fleet_code . ': ' . $e->getMessage());
		throw $e;
	}
	$io = fleet_join_io($link);
	if ($step !== null) {
		$io['step'] = $step;
	}
	$m = fleet_join_run($link, $key, $io);
	fleet_seed_clear();
	return $m;
}

/*
 * pure: a FleetJoinError in plain words for the guide: what happened, the
 * likely cause and what to do. $code: E101...; returns array(title, cause).
 */
function fleet_join_advice(string $code): array {
	$map = array(
		'E101' => array('The controller is not the one in the invitation', 'Its certificate differs from the link. Someone may be in between, or the controller got a new certificate: ask for a new invitation and do not continue with this one.'),
		'E102' => array('The invitation does not work', 'It expired, was already used, or the text was cut when copying. Ask the controller\'s administrator for a new invitation.'),
		'E103' => array('The join key is wrong', 'Check the key for typing mistakes (O and 0, I and 1 count as the same). After several wrong keys the invitation stops working.'),
		'E104' => array('Too many wrong keys', 'The invitation was blocked. Ask for a new one.'),
		'E105' => array('The controller cannot be reached', 'Check this firewall\'s internet (WAN, DNS), that the controller\'s address in the link is right, and that the controller allows its join port from here (Fleet > Settings > Access).'),
		'E108' => array('The clocks differ', 'This firewall\'s time is more than 5 minutes off. Check System > General Setup > time servers, wait for NTP, then try again.'),
		'E109' => array('Already in a fleet', 'Leave the current fleet first, or wait until the join that is running has finished.'),
		'E110' => array('Joining failed part-way', 'Everything was undone. Try again; if it fails at the same step, the message shows why.'),
		'E111' => array('The invitation is for another machine', 'It is bound to another cloud instance.'),
		'E121' => array('The invitation is for another machine', 'It is bound to another serial number or MAC address.'),
		'E131' => array('The Tailscale key could not be opened', 'The join key does not match the invitation, or the text was cut when copying.'),
		'E133' => array('Tailscale did not come up', 'The firewall needs internet and the FreeSense package repository to install Tailscale, and HTTPS to the Tailscale control plane. The one-time key may also be used up or expired.'),
	);
	return $map[$code] ?? array('Joining failed', 'See the message for details.');
}

/* The join guide's steps in order, with their words (the console prints the same ones). */
define('FLEET_JOIN_GUIDE_STEPS', array(
	'tailscale' => 'Installing and starting Tailscale', 'connect' => 'Connecting to the controller',
	'verify' => 'Checking the controller\'s certificate', 'prove' => 'Proving the join key', 'approval' => 'Waiting for approval',
	'tunnel' => 'Setting up the connection', 'heartbeat' => 'First heartbeat',
));

/*
 * pure: the join guide's progress from the progress file: array(state
 * (idle, running, waiting, done, failed), steps [name, label, state], code
 * (the approval code while waiting), error [code, text, title, cause],
 * say (the latest words)). $mode: the link's mode (Tailscale adds a step);
 * $requested: the background job has not picked up its request yet;
 * $alive: a process is joining. Without either, steps that do not end in
 * done or failed are of a join that stopped. warning: joined, but the
 * controller has not answered yet.
 */
function fleet_join_guide_state(array $steps, string $mode, bool $requested, bool $alive = true): array {
	$out = array('state' => 'idle', 'steps' => array(), 'code' => '', 'error' => null,
	    'warning' => (($steps['heartbeat']['state'] ?? '') === 'warn') ? (string)$steps['heartbeat']['text'] : '', 'say' => (string)($steps['say']['text'] ?? ''));
	foreach (FLEET_JOIN_GUIDE_STEPS as $name => $label) {
		if (($name === 'tailscale') && ($mode !== 'tailscale') && !isset($steps['tailscale'])) {
			continue;
		}
		$st = (string)($steps[$name]['state'] ?? 'todo');
		$out['steps'][] = array('name' => $name, 'label' => $label, 'state' => ($st === 'start') ? 'running' : $st);
	}
	if (isset($steps['fail'])) {
		$text = (string)$steps['fail']['text'];
		$code = preg_match('/^(E\d{3}):\s*/', $text, $m) ? $m[1] : 'E110';
		list($title, $cause) = fleet_join_advice($code);
		$out['state'] = 'failed';
		$out['error'] = array('code' => $code, 'text' => (string)preg_replace('/^E\d{3}:\s*/', '', $text), 'title' => $title, 'cause' => $cause);
	} elseif (isset($steps['done']) || in_array($steps['heartbeat']['state'] ?? '', array('done', 'warn'), true)) {
		$out['state'] = 'done';
	} elseif (!empty($steps) && !$requested && !$alive) {
		$out['state'] = 'failed';
		$out['error'] = array('code' => 'E110', 'text' => 'The join stopped before it had finished.') + array_combine(array('title', 'cause'),
		    array('Joining stopped', 'The process that joined this firewall ended (a restart, or an error; see the system log). Start again.'));
	} elseif (($steps['approval']['state'] ?? '') === 'wait') {
		$out['state'] = 'waiting';
		$out['code'] = (string)$steps['approval']['text'];
	} elseif ($requested || !empty($steps)) {
		$out['state'] = 'running';
	}
	return $out;
}
