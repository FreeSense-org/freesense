<?php
/*
 * routes_status.inc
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
 * Live status for the WebUI dashboard and status pages: system metrics,
 * interface state and traffic (live and history), the state table and
 * notices. The front controller loads status_metrics.inc, status_nics.inc
 * and notices.inc.
 */

function restapi_routes_status() {
	return array(
		restapi_route('GET', '/v1/status/system', 'restapi_h_status_system', array(
			'page' => 'index.php', 'area' => 'system',
			'summary' => 'Live system metrics: CPU, memory, swap, mbufs, states, temperatures, disks, uptime')),
		restapi_route('GET', '/v1/status/nics', 'restapi_h_status_nics', array(
			'page' => 'status_interfaces.php', 'area' => 'status',
			'query' => array('if' => 'Comma-separated interfaces (wan,lan,opt1); all when omitted'),
			'summary' => 'Assigned interfaces: link state, speed and duplex, MAC and vendor, MTU, addresses, gateways, VLAN, LAGG, adapter and counters')),
		restapi_route('GET', '/v1/status/nics/{name}', 'restapi_h_status_nic', array(
			'page' => 'status_interfaces.php', 'area' => 'status',
			'summary' => 'One interface in full: the list fields plus SFP module, wireless, pf pass/block and adapter drop counters, PPP and cellular')),
		restapi_route('GET', '/v1/status/traffic', 'restapi_h_status_traffic', array(
			'page' => 'status_graph.php', 'area' => 'status',
			'query' => array('if' => 'Comma-separated interfaces (wan,lan,opt1); all when omitted'),
			'summary' => 'Current traffic rates (bits/s, packets/s) and byte counters per interface')),
		restapi_route('GET', '/v1/status/traffic/history', 'restapi_h_status_traffic_history', array(
			'page' => 'status_graph.php', 'area' => 'status',
			'query' => array('if' => 'Interface (wan, lan, opt1)', 'range' => '10m, 1h, 24h, 7d or 30d'),
			'summary' => 'Traffic history: passed and blocked bits/s, passed packets/s from the interface RRDs; 10m and 1h end with the last minutes in 5-second steps')),
		restapi_route('GET', '/v1/status/traffic/recent', 'restapi_h_status_traffic_recent', array(
			'page' => 'status_graph.php', 'area' => 'status',
			'summary' => 'The last 15 minutes of every assigned interface in 5-second steps: bits/s in and out')),
		restapi_route('GET', '/v1/status/system/history', 'restapi_h_status_system_history', array(
			'page' => 'index.php', 'area' => 'system',
			'query' => array('range' => '10m, 1h, 24h, 7d or 30d'),
			'summary' => 'CPU, memory and mbuf use in percent and state table entries over time (system RRDs; 10m and 1h end with the last minutes in 5-second steps)')),
		restapi_route('GET', '/v1/status/gateways/history', 'restapi_h_status_gateway_history', array(
			'page' => 'status_gateways.php', 'area' => 'status',
			'query' => array('range' => '10m, 1h, 24h, 7d or 30d'),
			'summary' => 'Latency, jitter (ms) and loss (%) of every gateway over time (quality RRDs)')),
		restapi_route('GET', '/v1/status/vpn', 'restapi_h_status_vpn', array(
			'page' => 'index.php', 'area' => 'system',
			'summary' => 'OpenVPN, IPsec and WireGuard tunnels: status, peer, uptime or last handshake, bytes in and out')),
		restapi_route('GET', '/v1/status/top-talkers', 'restapi_h_status_top_talkers', array(
			'page' => 'index.php', 'area' => 'system',
			'query' => array('interface' => 'interface name (default lan)'),
			'summary' => 'Hosts on an interface\'s IPv4 subnet moving the most traffic (one-second sample, bits/s)')),
		restapi_route('GET', '/v1/status/states', 'restapi_h_status_states', array(
			'page' => 'diag_states_summary.php', 'area' => 'status',
			'summary' => 'State table size, limit and search/insert/removal rates')),
		restapi_route('GET', '/v1/status/ntp', 'restapi_h_status_ntp', array(
			'page' => 'status_ntpd.php', 'area' => 'status',
			'summary' => 'NTP: whether the server runs, the peer the clock follows and every peer (stratum, reach, delay, offset, jitter)')),
		restapi_route('GET', '/v1/status/zfs', 'restapi_h_status_zfs', array(
			'page' => 'index.php', 'area' => 'system',
			'summary' => 'ZFS pools: health, capacity, fragmentation, scan, devices and their errors')),
		restapi_route('GET', '/v1/status/smart', 'restapi_h_status_smart', array(
			'page' => 'diag_smart.php', 'area' => 'diagnostics',
			'query' => array('refresh' => 'true: ask the drives now instead of using the five-minute cache'),
			'summary' => 'Drives and their SMART health')),
		restapi_route('GET', '/v1/status/captive-portal', 'restapi_h_status_captiveportal', array(
			'page' => 'status_captiveportal.php', 'area' => 'status',
			'summary' => 'Captive portal sessions of every zone')),
		restapi_route('DELETE', '/v1/status/captive-portal/{zone}/sessions/{session}', 'restapi_h_captiveportal_disconnect', array(
			'page' => 'status_captiveportal.php', 'area' => 'status', 'write' => true,
			'summary' => 'Disconnect a captive portal session')),
		restapi_route('GET', '/v1/notices', 'restapi_h_notices', array(
			'page' => 'index.php', 'area' => 'system', 'summary' => 'System notices')),
		restapi_route('DELETE', '/v1/notices/{id}', 'restapi_h_notice_delete', array(
			'page' => 'index.php', 'area' => 'system', 'write' => true,
			'summary' => 'Dismiss a notice ("all" dismisses every notice)')),
	);
}

function restapi_h_status_system($req) {
	return array('data' => status_metrics_system());
}

function restapi_h_status_nics($req) {
	$ifs = array_values(array_filter(array_map('trim', explode(',', (string)($req['query']['if'] ?? '')))));
	return array('data' => status_nics_list($ifs));
}

function restapi_h_status_nic($req) {
	$data = status_nics_detail((string)$req['params']['name']);
	if ($data === null) {
		throw new RestApiError(404, 'not_found', 'No such interface.');
	}
	return array('data' => $data);
}

function restapi_h_status_traffic($req) {
	$ifs = array_values(array_filter(array_map('trim', explode(',', (string)($req['query']['if'] ?? '')))));
	return array('data' => status_metrics_traffic($ifs));
}

function restapi_h_status_vpn($req) {
	return array('data' => status_metrics_vpn());
}

function restapi_h_status_top_talkers($req) {
	$ifs = get_configured_interface_with_descr();
	$if = (string)($req['query']['interface'] ?? 'lan');
	if (!array_key_exists($if, $ifs)) {
		throw new RestApiError(404, 'not_found', 'No such interface.');
	}
	$talkers = status_metrics_top_talkers($if);
	if ($talkers === null) {
		throw new RestApiError(409, 'no_subnet', 'The interface has no IPv4 subnet to watch.');
	}
	return array('data' => $talkers['hosts'], 'meta' => array('interface' => $if, 'description' => $ifs[$if], 'window' => '1s', 'age' => $talkers['age']));
}

function restapi_status_range($req) {
	$range = (string)($req['query']['range'] ?? '1h');
	if (!array_key_exists($range, status_metrics_ranges())) {
		throw new RestApiError(400, 'invalid_range', 'range must be one of ' . implode(', ', array_keys(status_metrics_ranges())) . '.');
	}
	return $range;
}

function restapi_h_status_system_history($req) {
	$data = status_metrics_system_history(restapi_status_range($req));
	if ($data === null) {
		throw new RestApiError(404, 'no_history', 'There is no system history yet.');
	}
	return array('data' => $data);
}

function restapi_h_status_gateway_history($req) {
	$range = restapi_status_range($req);
	return array('data' => status_metrics_gateway_history(array_keys(return_gateways_array()), $range));
}

function restapi_h_status_traffic_history($req) {
	$if = (string)($req['query']['if'] ?? '');
	$range = (string)($req['query']['range'] ?? '1h');
	if (!array_key_exists($range, status_metrics_ranges())) {
		throw new RestApiError(400, 'invalid_range', 'range must be one of ' . implode(', ', array_keys(status_metrics_ranges())) . '.');
	}
	if (!array_key_exists($if, get_configured_interface_with_descr())) {
		throw new RestApiError(404, 'not_found', 'No such interface.');
	}
	$data = status_metrics_traffic_history($if, $range);
	if ($data === null) {
		throw new RestApiError(404, 'no_history', 'There is no traffic history for this interface yet.');
	}
	return array('data' => $data);
}

function restapi_h_status_traffic_recent($req) {
	return array('data' => status_metrics_traffic_recent());
}

function restapi_h_status_states($req) {
	return array('data' => status_metrics_states());
}

function restapi_h_status_ntp($req) {
	return array('data' => status_metrics_ntp());
}

function restapi_h_status_zfs($req) {
	return array('data' => status_metrics_zfs());
}

function restapi_h_status_smart($req) {
	$refresh = in_array(strtolower((string)($req['query']['refresh'] ?? '')), array('1', 'true', 'yes'), true);
	return array('data' => status_metrics_smart($refresh));
}

function restapi_h_status_captiveportal($req) {
	return array('data' => status_metrics_captiveportal());
}

function restapi_h_captiveportal_disconnect($req) {
	global $cpzone, $cpzoneid;
	require_once('captiveportal.inc');
	$zone = strtolower((string)$req['params']['zone']);
	$session = (string)$req['params']['session'];
	if (!preg_match('/^[a-z0-9_]{1,64}$/', $zone) || !is_array(config_get_path("captiveportal/{$zone}")) ||
	    !preg_match('/^[A-Za-z0-9]{1,64}$/', $session)) {
		throw new RestApiError(404, 'not_found', 'No such captive portal session.');
	}
	$cpzone = $zone;
	$cpzoneid = config_get_path("captiveportal/{$zone}/zoneid");
	$found = false;
	foreach ((array)captiveportal_read_db() as $e) {
		$found = $found || ((string)$e[5] === $session);
	}
	if (!$found) {
		throw new RestApiError(404, 'not_found', 'No such captive portal session.');
	}
	captiveportal_disconnect_client($session, 6);
	return array('data' => null);
}

/* Notices as plain text (the queue stores them HTML-encoded for the old pages). */
function restapi_notice_list($queue) {
	$out = array();
	foreach ((is_array($queue) ? $queue : array()) as $time => $n) {
		$priority = (int)($n['priority'] ?? 1);
		$out[] = array(
			'id' => (string)$time,
			'source' => html_entity_decode((string)($n['id'] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8'),
			'text' => html_entity_decode((string)($n['notice'] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8'),
			'url' => html_entity_decode((string)($n['url'] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8'),
			'category' => html_entity_decode((string)($n['category'] ?? ''), ENT_QUOTES | ENT_HTML5, 'UTF-8'),
			'level' => ($priority >= 2) ? 'crit' : (($priority === 1) ? 'warn' : 'info'),
			'time' => gmdate('c', (int)$time),
		);
	}
	usort($out, function ($a, $b) { return strcmp($b['time'], $a['time']); });
	return $out;
}

/* The same privileges the WebUI asks for. */
function restapi_notices_allowed($user, $clear) {
	return ((string)($user['uid'] ?? '') === '0') || userHasPrivilege($user, 'page-all') ||
	    userHasPrivilege($user, 'user-view-clear-notices') || (!$clear && userHasPrivilege($user, 'user-view-notices'));
}

function restapi_h_notices($req) {
	if (!restapi_notices_allowed($req['user'], false)) {
		throw new RestApiError(403, 'forbidden', 'You may not view notices.');
	}
	return array('data' => restapi_notice_list(get_notices()));
}

function restapi_h_notice_delete($req) {
	if (!restapi_notices_allowed($req['user'], true)) {
		throw new RestApiError(403, 'forbidden', 'You may not clear notices.');
	}
	$id = (string)$req['params']['id'];
	if (($id !== 'all') && !ctype_digit($id)) {
		throw new RestApiError(404, 'not_found', 'No such notice.');
	}
	if ($id !== 'all') {
		$queue = get_notices();
		if (!is_array($queue) || !array_key_exists((int)$id, $queue)) {
			throw new RestApiError(404, 'not_found', 'No such notice.');
		}
	}
	close_notice($id);
	return array('data' => null);
}
