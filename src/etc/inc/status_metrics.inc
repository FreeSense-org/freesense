<?php
/*
 * status_metrics.inc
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
 * Live system metrics as structured data, for GET /api/v1/status/system,
 * /status/traffic, /status/traffic/history and /status/states.
 *
 * Counters that need two samples (CPU ticks, interface bytes) keep the last
 * sample in a small file under /var/run, so a rate is available from the
 * second request on without sleeping inside a request. Command output is
 * parsed by pure functions (status_metrics_parse_*) that the tests cover.
 */

require_once('config.inc');
require_once('util.inc');
require_once('interfaces.inc');
require_once('freesense-utils.inc');

define('STATUS_METRICS_IF_SAMPLE', '/var/run/fs_metrics_if.json');
/* A previous sample older than this is not used for a rate. */
define('STATUS_METRICS_MAX_AGE', 30);

/* ------------------------------------------------------------ samples */

function status_metrics_sample_read($file) {
	$data = @json_decode((string)@file_get_contents($file), true);
	return is_array($data) ? $data : array();
}

function status_metrics_sample_write($file, array $data) {
	@file_put_contents($file, json_encode($data), LOCK_EX);
	@chmod($file, 0600);
}

/*
 * Rate per second between two counter samples, or null when there is no
 * usable previous sample or the counter went backwards (reset, wrap).
 */
function status_metrics_rate($prev_value, $prev_time, $value, $time) {
	if (!is_numeric($prev_value) || !is_numeric($prev_time)) {
		return null;
	}
	$dt = (float)$time - (float)$prev_time;
	if (($dt <= 0) || ($dt > STATUS_METRICS_MAX_AGE) || ((float)$value < (float)$prev_value)) {
		return null;
	}
	return ((float)$value - (float)$prev_value) / $dt;
}

/* The stored sample to compute a rate against: the latest, or the one before it when the latest is under a second old. */
function status_metrics_rate_base(array $sample, $now) {
	if (isset($sample['t']) && (((float)$now - (float)$sample['t']) < 1) && is_array($sample['prev'] ?? null)) {
		return $sample['prev'];
	}
	return $sample;
}

/* ------------------------------------------------------------ parsers */

/* `pfctl -si` → state table totals and rates. */
function status_metrics_parse_pfinfo($text) {
	$out = array('current' => null, 'searches' => null, 'inserts' => null, 'removals' => null,
	    'search_rate' => null, 'insert_rate' => null, 'removal_rate' => null);
	foreach (preg_split('/\r?\n/', (string)$text) as $line) {
		if (preg_match('/^\s*current entries\s+(\d+)/', $line, $m)) {
			$out['current'] = (int)$m[1];
		} elseif (preg_match('/^\s*(searches|inserts|removals)\s+(\d+)\s+([0-9.]+)\/s/', $line, $m)) {
			$out[$m[1]] = (int)$m[2];
			$out[array('searches' => 'search_rate', 'inserts' => 'insert_rate', 'removals' => 'removal_rate')[$m[1]]] = (float)$m[3];
		}
	}
	return $out;
}

/* `df -kTt ufs,zfs,tmpfs,cd9660` → filesystems with sizes in bytes. */
function status_metrics_parse_df($text) {
	$out = array();
	foreach (preg_split('/\r?\n/', trim((string)$text)) as $i => $line) {
		if (($i === 0) || (trim($line) === '')) {
			continue;
		}
		$f = preg_split('/\s+/', trim($line), 7);
		if ((count($f) < 7) || !is_numeric($f[2]) || !is_numeric($f[3])) {
			continue;
		}
		$out[] = array('device' => $f[0], 'type' => $f[1], 'total_bytes' => (int)$f[2] * 1024,
		    'used_bytes' => (int)$f[3] * 1024, 'mount' => $f[6]);
	}
	return $out;
}

/* `swapinfo -k` → total and used swap in bytes (the Total line when there are several devices). */
function status_metrics_parse_swapinfo($text) {
	$total = 0;
	$used = 0;
	$lines = preg_split('/\r?\n/', trim((string)$text));
	foreach ($lines as $i => $line) {
		$f = preg_split('/\s+/', trim($line));
		if (($i === 0) || (count($f) < 4) || !is_numeric($f[1])) {
			continue;
		}
		if ($f[0] === 'Total') {
			return array('total_bytes' => (int)$f[1] * 1024, 'used_bytes' => (int)$f[2] * 1024);
		}
		$total += (int)$f[1];
		$used += (int)$f[2];
	}
	return array('total_bytes' => $total * 1024, 'used_bytes' => $used * 1024);
}

/* `vmstat -z --libxo=json` → mbuf clusters in use and their limit. */
function status_metrics_parse_mbuf($json) {
	$data = json_decode((string)$json, true);
	foreach ((array)($data['vmstat']['memory-zone-statistics']['zone'] ?? array()) as $zone) {
		if (($zone['name'] ?? '') === 'mbuf_cluster') {
			return array('used' => (int)($zone['used'] ?? 0) + (int)($zone['free'] ?? 0), 'max' => (int)($zone['limit'] ?? 0));
		}
	}
	return array('used' => null, 'max' => null);
}

/* A sysctl temperature such as "45.0C" → 45.0, or null. */
function status_metrics_parse_temp($value) {
	$value = trim(rtrim(trim((string)$value), 'C'));
	return (($value !== '') && is_numeric($value) && ((float)$value > -50)) ? round((float)$value, 1) : null;
}

/*
 * pure: `sysctl` temperature lines ("dev.cpu.0.temperature: 45.0C") → array
 * of array(id, name, celsius), sorted by id. Unreadable sensors ("-1.0C",
 * "-") are left out. Names: CPU n, ACPI zone n, PCH n, otherwise the driver.
 */
function status_metrics_parse_sensors($text) {
	$out = array();
	foreach (preg_split('/\r?\n/', (string)$text) as $line) {
		if (!preg_match('/^([a-z0-9_.]+\.temperature):\s*(\S+)/i', trim($line), $m)) {
			continue;
		}
		$celsius = status_metrics_parse_temp($m[2]);
		if (($celsius === null) || ($celsius <= 0)) {
			continue;
		}
		$id = $m[1];
		if (preg_match('/^dev\.cpu\.(\d+)\./', $id, $n)) {
			$name = sprintf('CPU %d', $n[1]);
		} elseif (preg_match('/^hw\.acpi\.thermal\.tz(\d+)\./', $id, $n)) {
			$name = sprintf('ACPI zone %d', $n[1]);
		} elseif (preg_match('/^dev\.pchtherm\.(\d+)\./', $id, $n)) {
			$name = sprintf('PCH %d', $n[1]);
		} elseif (preg_match('/^dev\.([a-z0-9_]+)\.(\d+)\./', $id, $n)) {
			$name = "{$n[1]} {$n[2]}";
		} else {
			$name = $id;
		}
		$out[] = array('id' => $id, 'name' => $name, 'celsius' => $celsius);
	}
	usort($out, function ($a, $b) { return strnatcmp($a['id'], $b['id']); });
	return $out;
}

/*
 * `rrdtool xport` XML → array('t' => [...], <legend> => [...]). Values that
 * are NaN (no data) become null. Rows carry <t> with --showtime; without it
 * (rrdtool 1.11 default) row i is at start + i * step.
 */
function status_metrics_parse_xport($xml) {
	$doc = @simplexml_load_string((string)$xml);
	if ($doc === false) {
		return null;
	}
	$legend = array();
	foreach ($doc->meta->legend->entry as $e) {
		$legend[] = (string)$e;
	}
	$out = array('t' => array());
	foreach ($legend as $name) {
		$out[$name] = array();
	}
	$start = (int)$doc->meta->start;
	$step = (int)$doc->meta->step;
	$n = 0;
	foreach ($doc->data->row as $row) {
		$out['t'][] = isset($row->t) ? (int)$row->t : $start + ($n * $step);
		$n++;
		$i = 0;
		foreach ($row->v as $v) {
			$v = (string)$v;
			$out[$legend[$i] ?? "v{$i}"][] = (is_numeric($v) && (stripos($v, 'nan') === false)) ? round((float)$v, 2) : null;
			$i++;
		}
	}
	$out['step'] = $step;
	return $out;
}

/* ------------------------------------------------------------- system */

/*
 * Live system metrics from the sysstat sampler snapshot (sysstat.inc): no
 * command runs while the request waits. CPU is measured over the last
 * second, per core as well, with the last two minutes of history.
 */
function status_metrics_system() {
	require_once('sysstat.inc');
	$snap = sysstat_read() ?? [];
	$levels = explode(' ', trim((string)get_single_sysctl('dev.cpu.0.freq_levels')));
	$maxfreq = (int)explode('/', $levels[0] ?? '')[0];
	$cpu = $snap['cpu'] ?? null;
	return array(
		'cpu' => array(
			'usage' => $cpu['total']['busy'] ?? null,
			'user' => $cpu['total']['user'] ?? null,
			'system' => $cpu['total']['system'] ?? null,
			'interrupt' => $cpu['total']['interrupt'] ?? null,
			'cores' => array_map(function ($c) { return $c['busy']; }, (array)($cpu['cores'] ?? array())),
			'history' => (array)($snap['cpu_history'] ?? array()),
			'count' => (int)get_single_sysctl('hw.ncpu'),
			'model' => (string)get_single_sysctl('hw.model'),
			'load' => $snap['load'] ?? null,
			'freq_mhz' => $snap['freq_mhz'] ?? null,
			'freq_max_mhz' => ($maxfreq > 0) ? $maxfreq : null,
		),
		'memory' => $snap['memory'] ?? array('total_bytes' => null, 'used_bytes' => null),
		'swap' => $snap['swap'] ?? array('total_bytes' => 0, 'used_bytes' => 0),
		'mbuf' => $snap['mbuf'] ?? array('used' => null, 'max' => null),
		'states' => $snap['states'] ?? array('current' => null, 'max' => null),
		'temperatures' => (array)($snap['temperatures'] ?? array()),
		'disks' => (array)($snap['disks'] ?? array()),
		'uptime_seconds' => (int)get_uptime_sec(),
		'time' => gmdate('c'),
	);
}

/*
 * The slowly changing facts of the System widget: hardware, BIOS, build,
 * kernel, crypto acceleration, CPU microcode and mitigations, DNS servers.
 * The crypto helpers live in the WebUI's includes/functions.inc.php, which
 * pkg-utils.inc loads; without them the crypto fields are empty.
 */
function status_metrics_identity() {
	$platform = system_identify_specific_platform();
	$kenv = function_exists('FreeSense_kenv_dump') ? FreeSense_kenv_dump() : array();
	$bios = array('vendor' => (string)($kenv['smbios.bios.vendor'] ?? ''), 'version' => (string)($kenv['smbios.bios.version'] ?? ''),
	    'date' => (string)($kenv['smbios.bios.reldate'] ?? ''));
	$build = trim((string)@file_get_contents('/etc/version.buildtime'));
	$crypto = array();
	$algorithms = array();
	if (function_exists('get_cpu_crypto_support')) {
		$support = get_cpu_crypto_support();
		foreach ((array)($support['accel'] ?? array()) as $accel) {
			$crypto[] = array('name' => (string)$accel['name'], 'present' => (bool)$accel['present'], 'active' => (bool)$accel['enabled']);
			if ($accel['present'] && $accel['enabled']) {
				$algorithms = array_merge($algorithms, (array)$accel['algs']);
			}
		}
		$algorithms = array_values(array_unique($algorithms));
	}
	$pti = (string)get_single_sysctl('vm.pmap.pti');
	$mds = (string)get_single_sysctl('hw.mds_disable_state');
	return array(
		'hardware' => (string)($platform['descr'] ?? ''),
		'serial' => (string)system_get_serial(),
		'bios' => $bios,
		'boot_method' => (string)get_single_sysctl('machdep.bootmethod'),
		'arch' => php_uname('m'),
		'kernel' => php_uname('s') . ' ' . php_uname('r'),
		'build_time' => (($build !== '') && (strtotime($build) !== false)) ? gmdate('c', strtotime($build)) : null,
		'cpu_packages' => function_exists('get_cpu_count') ? (string)get_cpu_count(true) : '',
		'crypto' => $crypto,
		'crypto_algorithms' => $algorithms,
		'crypto_instructions' => cpu_crypto_features(),
		'ipsec_offload' => interfaces_with_ipsec_offload(),
		'microcode' => cpu_microcode_status(),
		'pti' => ($pti === '') ? null : ($pti !== '0'),
		'mds' => ($mds === '') ? null : $mds,
		'dns_servers' => array_values((array)get_dns_nameservers(false, true)),
		'timezone' => (string)config_get_path('system/timezone', 'Etc/UTC'),
		'update_check' => !config_path_enabled('system/firmware', 'disablecheck'),
	);
}

/* Every temperature sensor the hardware reports (the thermal sensors the RRD graphs too). */
function status_metrics_sensors() {
	return status_metrics_parse_sensors((string)shell_exec('/sbin/sysctl -q hw.acpi.thermal dev.cpu dev.t5nex dev.armada_thermal ' .
	    'dev.cordbuc dev.pchtherm dev.amdtemp dev.coretemp 2>/dev/null'));
}

function status_metrics_states() {
	$info = status_metrics_parse_pfinfo((string)shell_exec('/sbin/pfctl -si 2>/dev/null'));
	$max = (int)config_get_path('system/maximumstates', 0);
	$info['max'] = ($max > 0) ? $max : (int)freesense_default_state_size();
	return $info;
}

/* ------------------------------------------------------------ traffic */

/*
 * Current counters and rates (bits/s, packets/s) for the given interfaces
 * (friendly names such as wan, lan, opt1); all assigned interfaces when empty.
 */
/*
 * Interfaces a traffic graph may show: the assigned ones plus IPsec (enc0),
 * enabled OpenVPN instances and IPsec VTIs (the Status > Traffic Graph list).
 */
function status_metrics_traffic_sources() {
	$all = get_configured_interface_with_descr();
	if (function_exists('ipsec_enabled') && ipsec_enabled()) {
		$all['enc0'] = gettext('IPsec');
	}
	foreach (array('server', 'client') as $mode) {
		foreach ((array)config_get_path("openvpn/openvpn-{$mode}", array()) as $s) {
			if (is_array($s) && !isset($s['disable']) && isset($s['vpnid'])) {
				$all['ovpn' . substr($mode, 0, 1) . (int)$s['vpnid']] = gettext('OpenVPN') . " {$mode}: " . (string)($s['description'] ?? '');
			}
		}
	}
	if (function_exists('interface_ipsec_vti_list_all')) {
		$all = array_merge($all, interface_ipsec_vti_list_all());
	}
	return $all;
}

function status_metrics_traffic(array $ifnames = array()) {
	$all = status_metrics_traffic_sources();
	$ifnames = empty($ifnames) ? array_keys($all) : array_values(array_intersect($ifnames, array_keys($all)));
	$prev = status_metrics_sample_read(STATUS_METRICS_IF_SAMPLE);
	$next = $prev;
	$now = microtime(true);
	$out = array();
	$assigned = get_configured_interface_with_descr();
	foreach ($ifnames as $if) {
		/* enc0, ovpnsN, ovpncN and ipsecN are device names already */
		$realif = isset($assigned[$if]) ? get_real_interface($if) : $if;
		if (empty($realif) || !does_interface_exist($realif)) {
			continue;
		}
		$s = FreeSense_get_interface_stats($realif);
		if (!is_array($s)) {
			continue;
		}
		/*
		 * Rate against the newest sample at least a second old: another request
		 * (e.g. earlier in the same /v1/batch) may just have stored a fresh one.
		 */
		$p = status_metrics_rate_base($prev[$if] ?? array(), $now);
		$in = status_metrics_rate($p['in'] ?? null, $p['t'] ?? null, $s['inbytes'], $now);
		$outb = status_metrics_rate($p['out'] ?? null, $p['t'] ?? null, $s['outbytes'], $now);
		$inp = status_metrics_rate($p['inp'] ?? null, $p['t'] ?? null, $s['inpkts'] ?? 0, $now);
		$outp = status_metrics_rate($p['outp'] ?? null, $p['t'] ?? null, $s['outpkts'] ?? 0, $now);
		$out[$if] = array(
			'description' => $all[$if],
			'in_bps' => ($in === null) ? null : (int)round($in * 8),
			'out_bps' => ($outb === null) ? null : (int)round($outb * 8),
			'in_pps' => ($inp === null) ? null : (int)round($inp),
			'out_pps' => ($outp === null) ? null : (int)round($outp),
			'in_bytes' => (int)$s['inbytes'],
			'out_bytes' => (int)$s['outbytes'],
		);
		/* Store a new sample at most once a second, keeping the one before it. */
		$last = $prev[$if] ?? array();
		if (!isset($last['t']) || (($now - (float)$last['t']) >= 1)) {
			unset($last['prev']);
			$next[$if] = array('t' => $now, 'in' => $s['inbytes'], 'out' => $s['outbytes'], 'inp' => $s['inpkts'] ?? 0, 'outp' => $s['outpkts'] ?? 0,
			    'prev' => isset($last['t']) ? $last : null);
		}
	}
	status_metrics_sample_write(STATUS_METRICS_IF_SAMPLE, $next);
	return array('t' => (int)floor($now), 'interfaces' => $out);
}

/* History ranges: seconds back and the RRA step that holds them. */
function status_metrics_ranges() {
	return array('10m' => array(600, 60), '1h' => array(3600, 60), '24h' => array(86400, 300),
	    '7d' => array(604800, 3600), '30d' => array(2592000, 3600));
}

/* rrdtool xport over a range: array(step, t, series...) or null. $defs are DEF/CDEF/XPORT arguments. */
function status_metrics_xport($range, $defs) {
	$ranges = status_metrics_ranges();
	if (!isset($ranges[$range])) {
		return null;
	}
	list($back, $step) = $ranges[$range];
	$cmd = '/usr/local/bin/rrdtool xport --showtime --start ' . escapeshellarg("-{$back}") . ' --end now --step ' . (int)$step .
	    " {$defs} 2>/dev/null";
	$data = status_metrics_parse_xport((string)shell_exec($cmd));
	return is_array($data) ? $data : null;
}

/*
 * System history from the system RRDs: cpu = user + nice + system +
 * interrupt and mem = active + wired + laundry (percent of all memory),
 * mbuf in percent of the limit and states (entries) when those RRDs exist.
 * Null when the processor and memory RRDs do not exist yet.
 */
function status_metrics_system_history($range) {
	$recent = status_metrics_recent($range);
	$old = status_metrics_system_rrd($range);
	if (($old === null) && empty($recent['t'])) {
		return null;
	}
	return sysstat_history_join($old, $recent) + array('range' => $range, 'step' => SYSSTAT_STEP);
}

/*
 * The sampler's rows of the last minutes (sysstat.inc) as columns, for the
 * short ranges; the long ones stay on the even steps of the RRD.
 */
function status_metrics_recent($range, $dev = null) {
	require_once('sysstat.inc');
	$short = in_array($range, array('10m', '1h'), true);
	if ($short) {
		sysstat_start();
	}
	return sysstat_history_columns($short ? sysstat_rows() : array(), time() - status_metrics_ranges()[$range][0], $dev);
}

function status_metrics_system_rrd($range) {
	$dir = g_get('vardb_path') . '/rrd';
	$cpu = "{$dir}/system-processor.rrd";
	$mem = "{$dir}/system-memory.rrd";
	if (!is_file($cpu) || !is_file($mem)) {
		return null;
	}
	$c = escapeshellarg($cpu);
	$m = escapeshellarg($mem);
	$defs = "DEF:u={$c}:user:AVERAGE DEF:n={$c}:nice:AVERAGE DEF:s={$c}:system:AVERAGE DEF:i={$c}:interrupt:AVERAGE " .
	    "DEF:a={$m}:active:AVERAGE DEF:w={$m}:wire:AVERAGE DEF:l={$m}:laundry:AVERAGE " .
	    'CDEF:cpu=u,n,ADDNAN,s,ADDNAN,i,ADDNAN CDEF:mem=a,w,ADDNAN,l,ADDNAN XPORT:cpu:cpu XPORT:mem:mem';
	if (is_file("{$dir}/system-mbuf.rrd")) {
		$b = escapeshellarg("{$dir}/system-mbuf.rrd");
		$defs .= " DEF:bt={$b}:total:AVERAGE DEF:bm={$b}:max:AVERAGE CDEF:mbuf=bt,bm,/,100,* XPORT:mbuf:mbuf";
	}
	if (is_file("{$dir}/system-states.rrd")) {
		$st = escapeshellarg("{$dir}/system-states.rrd");
		$defs .= " DEF:pfs={$st}:pfstates:AVERAGE XPORT:pfs:states";
	}
	$data = status_metrics_xport($range, $defs);
	if ($data === null) {
		return null;
	}
	return array('range' => $range, 'step' => $data['step'], 't' => $data['t'], 'cpu' => $data['cpu'] ?? array(), 'mem' => $data['mem'] ?? array(),
	    'mbuf' => $data['mbuf'] ?? null, 'states' => $data['states'] ?? null);
}

/*
 * Gateway quality history from each gateway's RRD: delay and stddev in ms,
 * loss in percent. Gateways without an RRD are left out.
 */
function status_metrics_gateway_history(array $names, $range) {
	$out = array('range' => $range, 'step' => null, 't' => array(), 'gateways' => array());
	foreach ($names as $name) {
		if (!preg_match('/^[A-Za-z0-9_.-]{1,64}$/', (string)$name)) {
			continue;
		}
		$file = g_get('vardb_path') . "/rrd/{$name}-quality.rrd";
		if (!is_file($file)) {
			continue;
		}
		$f = escapeshellarg($file);
		$data = status_metrics_xport($range, "DEF:d={$f}:delay:AVERAGE DEF:s={$f}:stddev:AVERAGE DEF:l={$f}:loss:AVERAGE " .
		    'CDEF:dms=d,1000,* CDEF:sms=s,1000,* XPORT:dms:delay XPORT:sms:stddev XPORT:l:loss');
		if ($data === null) {
			continue;
		}
		if ($out['step'] === null) {
			$out['step'] = $data['step'];
			$out['t'] = $data['t'];
		}
		$out['gateways'][$name] = array('delay' => $data['delay'] ?? array(), 'stddev' => $data['stddev'] ?? array(), 'loss' => $data['loss'] ?? array());
	}
	return $out;
}

/*
 * `wg show all dump` → peers: array of array(interface, public_key,
 * endpoint, allowed_ips, handshake (unix time or 0), rx, tx). Interface lines
 * (5 fields) are skipped; peer lines have 9 tab-separated fields.
 */
function status_metrics_parse_wg_dump($text) {
	$peers = array();
	foreach (preg_split('/\r?\n/', trim((string)$text)) as $line) {
		$f = explode("\t", $line);
		if (count($f) !== 9) {
			continue;
		}
		$peers[] = array('interface' => $f[0], 'public_key' => $f[1], 'endpoint' => ($f[3] === '(none)') ? '' : $f[3],
		    'allowed_ips' => ($f[4] === '(none)') ? '' : $f[4], 'handshake' => (int)$f[5], 'rx' => (int)$f[6], 'tx' => (int)$f[7]);
	}
	return $peers;
}

/* A WireGuard peer counts as up while its last handshake is recent (WireGuard re-keys every 2 minutes). */
define('STATUS_METRICS_WG_UP_SECONDS', 180);

/*
 * VPN tunnels for the dashboard: array of array(type, name, description,
 * status: up | connecting | idle (a server without clients) | down, peer,
 * since (seconds connected) or null,
 * handshake (seconds ago, WireGuard) or null, rx, tx (bytes)).
 * OpenVPN and IPsec come from core; WireGuard from `wg` when the package
 * provides it, named after the peers' descriptions in its configuration.
 */
function status_metrics_vpn() {
	$out = array();
	$now = time();

	if (function_exists('openvpn_get_active_servers')) {
		foreach (array_merge(openvpn_get_active_servers(), openvpn_get_active_servers('p2p')) as $server) {
			$conns = is_array($server['conns'] ?? null) ? $server['conns'] : array();
			$rx = $tx = 0;
			$since = null;
			foreach ($conns as $c) {
				$rx += (int)($c['bytes_recv'] ?? 0);
				$tx += (int)($c['bytes_sent'] ?? 0);
				if (!empty($c['connect_time_unix'])) {
					$since = max((int)$since, $now - (int)$c['connect_time_unix']);
				}
			}
			$n = count(array_filter($conns, function ($c) { return ($c['common_name'] ?? '') !== '[error]'; }));
			$out[] = array('type' => 'openvpn', 'name' => (string)($server['name'] ?? ''), 'description' => (string)($server['name'] ?? ''),
			    'status' => ($n > 0) ? 'up' : 'idle', 'peer' => sprintf(ngettext('%d client', '%d clients', $n), $n),
			    'since' => $since, 'handshake' => null, 'rx' => $rx, 'tx' => $tx, 'vpnid' => (int)($server['vpnid'] ?? 0));
		}
		foreach (openvpn_get_active_clients() as $client) {
			$state = strtolower((string)($client['status'] ?? ''));
			$out[] = array('type' => 'openvpn', 'name' => (string)($client['name'] ?? ''), 'description' => (string)($client['name'] ?? ''),
			    'status' => ($state === 'up') ? 'up' : ((strpos($state, 'reconnect') !== false || strpos($state, 'connect') !== false) ? 'connecting' : 'down'),
			    'peer' => (string)($client['remote_host'] ?? ''), 'since' => null, 'handshake' => null, 'rx' => 0, 'tx' => 0,
			    'vpnid' => (int)($client['vpnid'] ?? 0));
		}
	}

	if (function_exists('ipsec_enabled') && ipsec_enabled() && function_exists('ipsec_list_sa')) {
		$cmap = function_exists('ipsec_map_config_by_id') ? ipsec_map_config_by_id() : array();
		foreach ((array)ipsec_list_sa() as $ikesa) {
			$conid = (string)($ikesa['con-id'] ?? '');
			$ikeid = function_exists('ipsec_id_by_conid') ? ipsec_id_by_conid($conid)[0] : $conid;
			$rx = $tx = 0;
			foreach ((array)($ikesa['child-sas'] ?? array()) as $child) {
				$rx += (int)($child['bytes-in'] ?? 0);
				$tx += (int)($child['bytes-out'] ?? 0);
			}
			$state = strtoupper((string)($ikesa['state'] ?? ''));
			$descr = (string)($cmap[$ikeid]['p1']['descr'] ?? '');
			$out[] = array('type' => 'ipsec', 'name' => $conid, 'description' => ($descr !== '') ? $descr : $conid,
			    'status' => ($state === 'ESTABLISHED') ? 'up' : (($state === 'CONNECTING') ? 'connecting' : 'down'),
			    'peer' => (string)($ikesa['remote-host'] ?? ''), 'since' => isset($ikesa['established']) ? (int)$ikesa['established'] : null,
			    'handshake' => null, 'rx' => $rx, 'tx' => $tx);
		}
	}

	$wg = is_executable('/usr/local/bin/wg') ? '/usr/local/bin/wg' : (is_executable('/usr/bin/wg') ? '/usr/bin/wg' : '');
	if ($wg !== '') {
		$names = array();
		foreach ((array)config_get_path('installedpackages/wireguard/peers/item', array()) as $peer) {
			if (!empty($peer['publickey'])) {
				$names[$peer['publickey']] = (string)($peer['descr'] ?? '');
			}
		}
		foreach (status_metrics_parse_wg_dump((string)shell_exec(escapeshellarg($wg) . ' show all dump 2>/dev/null')) as $p) {
			$ago = ($p['handshake'] > 0) ? max(0, $now - $p['handshake']) : null;
			$descr = $names[$p['public_key']] ?? '';
			$out[] = array('type' => 'wireguard', 'name' => ($descr !== '') ? $descr : substr($p['public_key'], 0, 8) . '…',
			    'description' => $descr, 'interface' => $p['interface'], 'status' => (($ago !== null) && ($ago <= STATUS_METRICS_WG_UP_SECONDS)) ? 'up' : 'down',
			    'peer' => $p['endpoint'], 'since' => null, 'handshake' => $ago, 'rx' => $p['rx'], 'tx' => $p['tx']);
		}
	}
	return $out;
}

/* A number from rate(1) ("3.58k", "1.2M", "940") as an integer. */
function status_metrics_si($value) {
	if (!preg_match('/^([0-9]+(?:\.[0-9]+)?)([kMGT]?)$/', trim((string)$value), $m)) {
		return 0;
	}
	$scale = array('' => 1, 'k' => 1e3, 'M' => 1e6, 'G' => 1e9, 'T' => 1e12);
	return (int)round((float)$m[1] * $scale[$m[2]]);
}

/*
 * `rate -A` report → array(ip => array(in_bps, out_bps)) from its average
 * columns: ip, momentary rx bps/pps, tx bps/pps, average rx bps/pps, tx
 * bps/pps, separated by spaces or "|". Header lines are skipped.
 */
function status_metrics_parse_rate($text) {
	$out = array();
	foreach (preg_split('/\r?\n/', (string)$text) as $line) {
		$f = preg_split('/[\s|]+/', trim($line));
		if ((count($f) < 9) || (filter_var($f[0], FILTER_VALIDATE_IP) === false)) {
			continue;
		}
		$out[$f[0]] = array('in_bps' => status_metrics_si($f[5]), 'out_bps' => status_metrics_si($f[7]));
	}
	return $out;
}

define('STATUS_METRICS_TALKERS', '/var/run/fs_metrics_talkers_%s.txt');
define('STATUS_METRICS_TALKERS_TTL', 4);

/* Names for local addresses: DHCP leases and static mappings, then DNS host overrides. */
function status_metrics_host_names() {
	$names = array();
	if (function_exists('system_get_dhcpleases')) {
		$leases = system_get_dhcpleases(false);
		foreach ((array)($leases['lease'] ?? array()) as $lease) {
			if (!empty($lease['ip']) && !empty($lease['hostname'])) {
				$names[$lease['ip']] = (string)$lease['hostname'];
			}
		}
	}
	foreach (array('unbound', 'dnsmasq') as $dns) {
		if (!config_path_enabled($dns, 'enable')) {
			continue;
		}
		foreach ((array)config_get_path("{$dns}/hosts", array()) as $h) {
			if (is_array($h) && !empty($h['ip']) && !empty($h['host']) && !isset($names[$h['ip']])) {
				$names[$h['ip']] = (string)$h['host'];
			}
		}
	}
	return $names;
}

/*
 * The hosts on an interface's IPv4 subnet moving the most traffic, from a
 * one-second rate(1) sample (the tool behind the 1.x bandwidth-by-IP view):
 * array(hosts: [{ip, host, in_bps, out_bps}], age: seconds since the sample).
 * A sample older than STATUS_METRICS_TALKERS_TTL is renewed in the background,
 * so a request never waits for it except the very first one. Returns null when
 * the interface has no IPv4 subnet.
 */
function status_metrics_top_talkers($if, $limit = 20) {
	$real = get_real_interface($if);
	$ip = get_interface_ip($if);
	$bits = get_interface_subnet($if);
	if (empty($real) || !is_ipaddrv4($ip) || !is_numeric($bits) || !does_interface_exist($real)) {
		return null;
	}
	$file = sprintf(STATUS_METRICS_TALKERS, preg_replace('/[^A-Za-z0-9_.]/', '_', $real));
	$cmd = '/usr/local/bin/rate -i ' . escapeshellarg($real) . ' -nvlq 1 -Aba 50 -R -lc ' . escapeshellarg(gen_subnet($ip, $bits) . "/{$bits}");
	$mtime = @filemtime($file);
	if ($mtime === false) {
		$text = (string)shell_exec($cmd . ' 2>/dev/null');
		@file_put_contents($file, $text, LOCK_EX);
		$mtime = time();
	} else {
		$text = (string)@file_get_contents($file);
		$lock = "{$file}.run";
		if (((time() - $mtime) >= STATUS_METRICS_TALKERS_TTL) && ((time() - (int)@filemtime($lock)) > 10)) {
			@touch($lock);
			mwexec_bg('/bin/sh -c ' . escapeshellarg("{$cmd} > " . escapeshellarg("{$file}.tmp") . ' 2>/dev/null; mv -f ' .
			    escapeshellarg("{$file}.tmp") . ' ' . escapeshellarg($file) . '; rm -f ' . escapeshellarg($lock)));
		}
	}
	$names = status_metrics_host_names();
	$hosts = array();
	foreach (status_metrics_parse_rate($text) as $addr => $r) {
		if ($addr === $ip) {
			continue;
		}
		$hosts[] = array('ip' => $addr, 'host' => $names[$addr] ?? '') + $r;
	}
	usort($hosts, function ($a, $b) { return ($b['in_bps'] + $b['out_bps']) <=> ($a['in_bps'] + $a['out_bps']); });
	return array('hosts' => array_slice($hosts, 0, $limit), 'age' => max(0, time() - $mtime));
}

/*
 * Traffic history from the interface's RRDs: passed and blocked bits/s
 * (IPv4 + IPv6) and, when the packets RRD exists, passed packets/s. Null
 * when there is no traffic RRD.
 */
function status_metrics_traffic_history($if, $range) {
	$ranges = status_metrics_ranges();
	if (!isset($ranges[$range]) || !preg_match('/^[a-z][a-z0-9_]{0,31}$/', (string)$if)) {
		return null;
	}
	$recent = status_metrics_recent($range, (string)get_real_interface($if));
	$old = status_metrics_traffic_rrd($if, $range);
	if (($old === null) && empty(array_filter($recent['in_bps'], 'is_int'))) {
		return null;
	}
	return sysstat_history_join($old, $recent) + array('interface' => $if, 'range' => $range, 'step' => SYSSTAT_STEP);
}

/* The last minutes of every assigned interface at once, for the small graphs: {t, interfaces: {wan: {in_bps, out_bps}}}. */
function status_metrics_traffic_recent() {
	require_once('sysstat.inc');
	sysstat_start();
	$rows = sysstat_rows();
	$out = array('t' => array_column($rows, 't'), 'step' => SYSSTAT_STEP, 'interfaces' => array());
	foreach (array_keys(get_configured_interface_with_descr()) as $if) {
		$c = sysstat_history_columns($rows, 0, (string)get_real_interface($if));
		$out['interfaces'][$if] = array('in_bps' => $c['in_bps'], 'out_bps' => $c['out_bps']);
	}
	return $out;
}

function status_metrics_traffic_rrd($if, $range) {
	$ranges = status_metrics_ranges();
	$dir = g_get('vardb_path') . '/rrd';
	$file = "{$dir}/{$if}-traffic.rrd";
	if (!is_file($file)) {
		return null;
	}
	$f = escapeshellarg($file);
	$defs = "DEF:ip={$f}:inpass:AVERAGE DEF:ip6={$f}:inpass6:AVERAGE DEF:op={$f}:outpass:AVERAGE DEF:op6={$f}:outpass6:AVERAGE" .
	    " DEF:ib={$f}:inblock:AVERAGE DEF:ib6={$f}:inblock6:AVERAGE DEF:ob={$f}:outblock:AVERAGE DEF:ob6={$f}:outblock6:AVERAGE" .
	    ' CDEF:in=ip,ip6,ADDNAN,8,* CDEF:out=op,op6,ADDNAN,8,* CDEF:inb=ib,ib6,ADDNAN,8,* CDEF:outb=ob,ob6,ADDNAN,8,*' .
	    ' XPORT:in:in_bps XPORT:out:out_bps XPORT:inb:in_block_bps XPORT:outb:out_block_bps';
	if (is_file("{$dir}/{$if}-packets.rrd")) {
		$p = escapeshellarg("{$dir}/{$if}-packets.rrd");
		$defs .= " DEF:pi={$p}:inpass:AVERAGE DEF:pi6={$p}:inpass6:AVERAGE DEF:po={$p}:outpass:AVERAGE DEF:po6={$p}:outpass6:AVERAGE" .
		    ' CDEF:inp=pi,pi6,ADDNAN CDEF:outp=po,po6,ADDNAN XPORT:inp:in_pps XPORT:outp:out_pps';
	}
	$data = status_metrics_xport($range, $defs);
	if ($data === null) {
		return null;
	}
	return array('interface' => $if, 'range' => $range, 'step' => $data['step'], 't' => $data['t'],
	    'in_bps' => $data['in_bps'] ?? array(), 'out_bps' => $data['out_bps'] ?? array(),
	    'in_block_bps' => $data['in_block_bps'] ?? array(), 'out_block_bps' => $data['out_block_bps'] ?? array(),
	    'in_pps' => $data['in_pps'] ?? null, 'out_pps' => $data['out_pps'] ?? null);
}

/* ---------------------------------------------- NTP, ZFS, SMART, portal */

/*
 * `ntpq -pnw` → peers: array of array(tally, remote, refid, stratum, type,
 * when, poll, reach, delay, offset, jitter). The tally is the first column:
 * "*" system peer, "o" PPS peer, "+" candidate, "-" outlier, "x" false
 * ticker, empty when unused. -w puts a long address on a line of its own.
 */
function status_metrics_parse_ntpq($text) {
	$peers = array();
	$pending = '';
	$tail = '/\s\d+\s+\S+\s+\S+\s+\d+\s+\d+\s+[0-9.\-]+\s+[0-9.\-+]+\s+[0-9.\-]+\s*$/';
	foreach (preg_split('/\r?\n/', (string)$text) as $line) {
		if ((trim($line) === '') || (strpos(ltrim($line), 'remote') === 0) || (strpos($line, '====') === 0)) {
			continue;
		}
		if (($pending === '') && !preg_match($tail, $line)) {
			$pending = rtrim($line);
			continue;
		}
		$line = ($pending !== '') ? $pending . ' ' . ltrim($line) : $line;
		$pending = '';
		$tally = ($line[0] === ' ') ? '' : $line[0];
		$f = preg_split('/\s+/', trim(($tally === '') ? $line : substr($line, 1)));
		if (count($f) < 10) {
			continue;
		}
		$num = function ($v) { return is_numeric($v) ? (float)$v : null; };
		$peers[] = array('tally' => $tally, 'remote' => $f[0], 'refid' => $f[1], 'stratum' => (int)$f[2], 'type' => $f[3],
		    'when' => $f[4], 'poll' => (int)$f[5], 'reach' => $f[6], 'delay' => $num($f[7]), 'offset' => $num($f[8]), 'jitter' => $num($f[9]));
	}
	return $peers;
}

/* NTP: whether the server runs, the peer the clock follows and every peer. */
function status_metrics_ntp() {
	$enabled = (config_get_path('ntpd/enable', 'enabled') === 'enabled');
	$peers = array();
	if ($enabled && is_executable('/usr/local/sbin/ntpq')) {
		$v4 = config_path_enabled('system', 'ipv6allow') ? '' : ' -4';
		$peers = status_metrics_parse_ntpq((string)shell_exec("/usr/local/sbin/ntpq -pnw{$v4} 2>/dev/null"));
	}
	$source = null;
	foreach ($peers as $p) {
		if (($p['tally'] === '*') || ($p['tally'] === 'o')) {
			$source = $p;
			break;
		}
	}
	return array('enabled' => $enabled, 'synced' => ($source !== null), 'source' => $source, 'peers' => $peers, 'time' => gmdate('c'));
}

define('STATUS_METRICS_ZFS_CACHE', '/var/run/fs_metrics_zfs.json');
define('STATUS_METRICS_SMART_CACHE', '/var/run/fs_metrics_smart.json');

/* ZFS pools from freesense-zfs-status (FreeSense-upgrade), at most every 8 seconds. */
function status_metrics_zfs() {
	$mtime = @filemtime(STATUS_METRICS_ZFS_CACHE);
	if (($mtime === false) || ($mtime < time() - 8)) {
		$output = array();
		exec('/usr/local/sbin/freesense-zfs-status 2>/dev/null', $output, $rc);
		if ($rc === 0) {
			@file_put_contents(STATUS_METRICS_ZFS_CACHE, implode("\n", $output), LOCK_EX);
		}
	}
	$data = @json_decode((string)@file_get_contents(STATUS_METRICS_ZFS_CACHE), true);
	return is_array($data) ? $data : array('zfs_active' => false, 'pools' => array());
}

/* pure: smartctl -H output → PASSED, FAILED, OK, ... or '' when the drive does not say */
function status_metrics_parse_smart_health($text) {
	if (preg_match('/^(?:SMART overall-health self-assessment test result|SMART Health Status):\s*(\S+)/m', (string)$text, $m)) {
		return strtoupper($m[1]);
	}
	return '';
}

/*
 * Drives and their SMART health (PASSED or OK is good, '' unknown). smartctl
 * wakes drives, so the result is cached five minutes unless $refresh asks.
 */
function status_metrics_smart($refresh = false) {
	$mtime = @filemtime(STATUS_METRICS_SMART_CACHE);
	if (!$refresh && ($mtime !== false) && ($mtime > time() - 300)) {
		$data = @json_decode((string)@file_get_contents(STATUS_METRICS_SMART_CACHE), true);
		if (is_array($data)) {
			return $data;
		}
	}
	$platform = system_identify_specific_platform();
	$drives = array();
	foreach ((($platform['name'] ?? '') === 'Hyper-V') ? array() : get_drive_list() as $dev) {
		if (!preg_match('/^[a-z]+[0-9]+$/', (string)$dev)) {
			continue;
		}
		$ident = '';
		foreach (explode("\n", (string)shell_exec('/usr/sbin/diskinfo -v ' . escapeshellarg("/dev/{$dev}") . ' 2>/dev/null')) as $line) {
			if (preg_match('/^\s*(\S+)\s+#\s+Disk ident/', $line, $m)) {
				$ident = $m[1];
			}
		}
		$health = status_metrics_parse_smart_health((string)shell_exec('/usr/local/sbin/smartctl -H ' . escapeshellarg("/dev/{$dev}") . ' 2>/dev/null'));
		$drives[] = array('device' => $dev, 'ident' => $ident, 'health' => $health);
	}
	$data = array('drives' => $drives, 'checked' => gmdate('c'));
	@file_put_contents(STATUS_METRICS_SMART_CACHE, json_encode($data), LOCK_EX);
	return $data;
}

/* Captive portal sessions of every zone: zone, session id, IP, MAC, user, start and last activity. */
function status_metrics_captiveportal() {
	global $cpzone, $cpzoneid;
	require_once('captiveportal.inc');
	$out = array();
	foreach ((array)config_get_path('captiveportal', array()) as $zone => $cp) {
		if (!is_array($cp)) {
			continue;
		}
		$cpzone = $zone;
		$cpzoneid = $cp['zoneid'] ?? null;
		foreach ((array)captiveportal_read_db() as $e) {
			$last = captiveportal_get_last_activity($e[2]);
			$out[] = array('zone' => (string)$zone, 'zone_name' => (string)($cp['zone'] ?? $zone), 'session' => (string)$e[5],
			    'ip' => (string)$e[2], 'mac' => (string)$e[3], 'user' => (string)$e[4], 'since' => gmdate('c', (int)$e[0]),
			    'last_activity' => ($last > 0) ? gmdate('c', (int)$last) : null);
		}
	}
	return $out;
}
