<?php
/*
 * sysstat.inc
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
 * System statistics for the WebUI and the REST API (status/system).
 *
 * The sampler freesense-sysstatd reads the kernel once a second (CPU ticks
 * of every core, load, frequency) and the slower figures every few seconds
 * (memory, swap, mbufs, the state table, file systems), and writes one
 * snapshot to SYSSTAT_SNAPSHOT. A request only reads that file: no command
 * runs while a page or the API waits, CPU use is measured over a real
 * second whoever asks, and the last two minutes of CPU history come along.
 *
 * The sampler also keeps the last SYSSTAT_ROWS * SYSSTAT_STEP seconds of CPU,
 * memory, mbuf, state table and interface traffic use in SYSSTAT_HISTFILE (a
 * memory file system), so a graph has no hole for the time nobody had it open.
 *
 * It starts at boot, or with the first read. Without a reader for SYSSTAT_IDLE
 * seconds it only takes that history sample. Owns no config.xml section.
 */

require_once('config.inc');
require_once('util.inc');

define('SYSSTAT_SNAPSHOT', '/var/run/sysstat.json');
define('SYSSTAT_READMARK', '/var/run/sysstat.read');
define('SYSSTAT_PIDFILE', '/var/run/freesense-sysstatd.pid');
define('SYSSTAT_DAEMON', '/usr/local/sbin/freesense-sysstatd');
define('SYSSTAT_FRESH', 5);
define('SYSSTAT_IDLE', 600);
define('SYSSTAT_HISTORY', 120);
define('SYSSTAT_HISTFILE', '/var/run/sysstat.history.json');
define('SYSSTAT_STEP', 5);
define('SYSSTAT_ROWS', 180);
/* the history file stays small on a firewall with hundreds of VLANs */
define('SYSSTAT_MAX_IFS', 64);

/* ------------------------------------------------------------ parsers */

/* pure: kern.cp_times ("u n s i id u n s i id ...") → one [user, nice, system, interrupt, idle] list per core */
function sysstat_parse_cptimes(string $text): array {
	$v = preg_split('/\s+/', trim($text), -1, PREG_SPLIT_NO_EMPTY);
	if (empty($v) || (count($v) % 5) !== 0) {
		return [];
	}
	return array_map(function ($c) { return array_map('intval', $c); }, array_chunk($v, 5));
}

/*
 * pure: CPU use between two kern.cp_times samples: total and per core, each
 * {busy, user, system, interrupt} in percent; null when the samples do not
 * fit together (core count changed, counters went back).
 */
function sysstat_cpu_use(array $prev, array $now): ?array {
	if (empty($prev) || (count($prev) !== count($now))) {
		return null;
	}
	$sum = [0, 0, 0, 0, 0];
	$cores = [];
	foreach ($now as $i => $c) {
		$d = [];
		for ($k = 0; $k < 5; $k++) {
			$d[$k] = $c[$k] - $prev[$i][$k];
			if ($d[$k] < 0) {
				return null;
			}
			$sum[$k] += $d[$k];
		}
		$cores[] = sysstat_cpu_split($d);
	}
	return ['total' => sysstat_cpu_split($sum), 'cores' => $cores];
}

/* pure: tick deltas [user, nice, system, interrupt, idle] → percentages */
function sysstat_cpu_split(array $d): array {
	$all = array_sum($d);
	if ($all <= 0) {
		return ['busy' => 0.0, 'user' => 0.0, 'system' => 0.0, 'interrupt' => 0.0];
	}
	$p = function ($n) use ($all) { return round(100 * $n / $all, 1); };
	return ['busy' => $p($all - $d[4]), 'user' => $p($d[0] + $d[1]), 'system' => $p($d[2]), 'interrupt' => $p($d[3])];
}

/*
 * pure: bits/s and packets/s of every device between two counter samples
 * {t, if: {device: [in bytes, out bytes, in packets, out packets]}}. A device
 * that is new or whose counters went back has no reading.
 */
function sysstat_if_rates(array $prev, array $now): array {
	$dt = ($now['t'] ?? 0) - ($prev['t'] ?? 0);
	$out = [];
	if ($dt <= 0) {
		return $out;
	}
	foreach ($now['if'] ?? [] as $dev => $c) {
		$p = $prev['if'][$dev] ?? null;
		if (!is_array($p)) {
			continue;
		}
		$r = [];
		foreach ([8, 8, 1, 1] as $k => $factor) {
			if ($c[$k] < $p[$k]) {
				continue 2;
			}
			$r[] = (int)round(($c[$k] - $p[$k]) * $factor / $dt);
		}
		$out[$dev] = $r;
	}
	return $out;
}

/*
 * pure: history rows ({t, cpu, mem, mbuf, states, if}) not older than $since as
 * columns: t, cpu, mem, mbuf, states and, for $dev, in_bps, out_bps, in_pps, out_pps.
 */
function sysstat_history_columns(array $rows, int $since, ?string $dev = null): array {
	$keys = ($dev === null) ? ['cpu', 'mem', 'mbuf', 'states'] : ['in_bps', 'out_bps', 'in_pps', 'out_pps'];
	$out = array_fill_keys(array_merge(['t'], $keys), []);
	foreach ($rows as $row) {
		if (!is_array($row) || ((int)($row['t'] ?? 0) < $since)) {
			continue;
		}
		$out['t'][] = (int)$row['t'];
		foreach ($keys as $i => $k) {
			$out[$k][] = ($dev === null) ? ($row[$k] ?? null) : ($row['if'][$dev][$i] ?? null);
		}
	}
	return $out;
}

/*
 * pure: older history (RRD columns, one row a minute) continued by the recent
 * one: rows of $old up to the first recent row, then $recent. Columns that
 * only $old has are null in the recent part.
 */
function sysstat_history_join(?array $old, array $recent): array {
	if (($old === null) || empty($old['t'])) {
		return $recent;
	}
	if (empty($recent['t'])) {
		return $old;
	}
	$n = 0;
	while (($n < count($old['t'])) && ($old['t'][$n] < $recent['t'][0])) {
		$n++;
	}
	$out = $old;
	foreach ($old as $k => $col) {
		if (is_array($col)) {
			$out[$k] = array_merge(array_slice($col, 0, $n), $recent[$k] ?? array_fill(0, count($recent['t']), null));
		} elseif (($col === null) && isset($recent[$k])) {
			$out[$k] = array_merge(($n > 0) ? array_fill(0, $n, null) : [], $recent[$k]);
		}
	}
	return $out;
}

/* ------------------------------------------------------------ sampler */

/* Byte and packet counters of every network device: {device: [in bytes, out bytes, in packets, out packets]}. */
function sysstat_if_counters(): array {
	$out = [];
	foreach ((array)FreeSense_interface_listget() as $dev) {
		if (preg_match('/^(lo|pflog|pfsync)[0-9]/', $dev)) {
			continue;
		}
		$s = FreeSense_get_interface_stats($dev);
		if (is_array($s)) {
			$out[$dev] = [(int)$s['inbytes'], (int)$s['outbytes'], (int)($s['inpkts'] ?? 0), (int)($s['outpkts'] ?? 0)];
		}
		if (count($out) >= SYSSTAT_MAX_IFS) {
			break;
		}
	}
	return $out;
}

/* One fast sample: CPU ticks, load, frequency. */
function sysstat_fast(): array {
	$load = sys_getloadavg();
	$freq = (int)get_single_sysctl('dev.cpu.0.freq');
	return [
		'ticks' => sysstat_parse_cptimes((string)get_single_sysctl('kern.cp_times')),
		'load' => is_array($load) ? array_map(function ($v) { return round($v, 2); }, $load) : null,
		'freq_mhz' => ($freq > 0) ? $freq : null,
	];
}

/* The slower figures (memory, swap, mbufs, states, temperatures, disks): the status_metrics parsers over one run each. */
function sysstat_slow(): array {
	require_once('status_metrics.inc');
	$page = (int)get_single_sysctl('hw.pagesize') ?: 4096;
	$pages = (int)get_single_sysctl('vm.stats.vm.v_page_count');
	$avail = (int)get_single_sysctl('vm.stats.vm.v_inactive_count') + (int)get_single_sysctl('vm.stats.vm.v_laundry_count') +
	    (int)get_single_sysctl('vm.stats.vm.v_free_count');
	$states = status_metrics_states();
	return [
		'memory' => ['total_bytes' => $pages * $page, 'used_bytes' => max(0, ($pages - $avail) * $page)],
		'swap' => status_metrics_parse_swapinfo((string)shell_exec('/usr/sbin/swapinfo -k 2>/dev/null')),
		'mbuf' => status_metrics_parse_mbuf((string)shell_exec('/usr/bin/vmstat -z --libxo=json 2>/dev/null')),
		'states' => ['current' => $states['current'], 'max' => $states['max']],
		'temperatures' => status_metrics_sensors(),
	];
}

function sysstat_disks(): array {
	require_once('status_metrics.inc');
	return status_metrics_parse_df((string)shell_exec('/bin/df -kTt ufs,zfs,tmpfs,cd9660 2>/dev/null'));
}

/* Write a file atomically (mode 0644: readable by the WebUI's PHP). */
function sysstat_write(array $data, string $file = SYSSTAT_SNAPSHOT): void {
	$tmp = $file . '.' . getmypid();
	if (@file_put_contents($tmp, json_encode($data)) !== false) {
		@chmod($tmp, 0644);
		@rename($tmp, $file);
	} else {
		@unlink($tmp);
	}
}

/*
 * The sampler loop (freesense-sysstatd): a snapshot a second while someone
 * reads it, and a history row every SYSSTAT_STEP seconds always.
 */
function sysstat_run(): void {
	$prev = $row_ticks = sysstat_fast()['ticks'];
	$counters = ['t' => microtime(true), 'if' => sysstat_if_counters()];
	$slow = sysstat_slow();
	$slow_at = $row_at = time();
	$disks = sysstat_disks();
	$disks_at = time();
	$history = [];
	$rows = sysstat_rows();
	$watched = true;
	@touch(SYSSTAT_READMARK);
	while (true) {
		sleep(1);
		clearstatcache(true, SYSSTAT_READMARK);
		$now = time();
		$was = $watched;
		$watched = ($now - (int)@filemtime(SYSSTAT_READMARK)) <= SYSSTAT_IDLE;
		$row_due = ($now - $row_at) >= SYSSTAT_STEP || ($now < $row_at);
		if (!$watched) {
			if ($was) {
				@unlink(SYSSTAT_SNAPSHOT);
				$history = [];
			}
			if (!$row_due) {
				continue;
			}
		}
		$fast = sysstat_fast();
		/* the slower figures start commands: seldom while nobody looks */
		if (abs($now - $slow_at) >= ($watched ? SYSSTAT_STEP : 30)) {
			$slow = sysstat_slow();
			$slow_at = $now;
		}
		if ($watched) {
			$use = sysstat_cpu_use($prev, $fast['ticks']);
			if (abs($now - $disks_at) >= 60) {
				$disks = sysstat_disks();
				$disks_at = $now;
			}
			$history[] = ($use === null) ? null : $use['total']['busy'];
			$history = array_slice($history, -SYSSTAT_HISTORY);
			sysstat_write(['t' => $now, 'cpu' => $use, 'cpu_history' => $history, 'load' => $fast['load'],
			    'freq_mhz' => $fast['freq_mhz'], 'disks' => $disks] + $slow);
		}
		$prev = $fast['ticks'];
		if ($row_due) {
			$use = sysstat_cpu_use($row_ticks, $fast['ticks']);
			$next = ['t' => microtime(true), 'if' => sysstat_if_counters()];
			$pct = function ($part, $all) { return (is_numeric($part) && ($all > 0)) ? round(100 * $part / $all, 1) : null; };
			$rows[] = ['t' => $now, 'cpu' => ($use === null) ? null : $use['total']['busy'],
			    'mem' => $pct($slow['memory']['used_bytes'], $slow['memory']['total_bytes']),
			    'mbuf' => $pct($slow['mbuf']['used'] ?? null, $slow['mbuf']['max'] ?? 0),
			    'states' => $slow['states']['current'], 'if' => sysstat_if_rates($counters, $next)];
			$rows = array_slice($rows, -SYSSTAT_ROWS);
			sysstat_write(['step' => SYSSTAT_STEP, 'rows' => $rows], SYSSTAT_HISTFILE);
			$counters = $next;
			$row_ticks = $fast['ticks'];
			$row_at = $now;
		}
	}
}

/* The history rows on file that are still recent (oldest first); also what a restarted sampler goes on with. */
function sysstat_rows(): array {
	$doc = @json_decode((string)@file_get_contents(SYSSTAT_HISTFILE), true);
	$now = time();
	$old = $now - SYSSTAT_STEP * SYSSTAT_ROWS;
	return array_values(array_filter((array)($doc['rows'] ?? []), function ($row) use ($old, $now) {
		return is_array($row) && (($row['t'] ?? 0) >= $old) && ($row['t'] <= $now);
	}));
}

/* Start the sampler when it is not running (a lock keeps it to one). */
function sysstat_start(): void {
	if (!sysstat_running()) {
		mwexec_bg(SYSSTAT_DAEMON);
	}
}

/* True while a sampler process runs. */
function sysstat_running(): bool {
	$pid = (int)@file_get_contents(SYSSTAT_PIDFILE);
	return ($pid > 0) && posix_kill($pid, 0);
}

/*
 * The current snapshot, starting the sampler when it is not running. The
 * first call after a start waits up to two seconds for the first sample.
 * Null when there is still no snapshot.
 */
function sysstat_read(): ?array {
	@touch(SYSSTAT_READMARK);
	$fresh = function () {
		$snap = @json_decode((string)@file_get_contents(SYSSTAT_SNAPSHOT), true);
		return (is_array($snap) && ((time() - (int)($snap['t'] ?? 0)) <= SYSSTAT_FRESH)) ? $snap : null;
	};
	$snap = $fresh();
	if ($snap !== null) {
		return $snap;
	}
	sysstat_start();
	for ($i = 0; $i < 10; $i++) {
		usleep(250000);
		if (($snap = $fresh()) !== null) {
			return $snap;
		}
	}
	return null;
}
