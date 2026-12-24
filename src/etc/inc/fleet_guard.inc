<?php
/*
 * fleet_guard.inc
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
 * What keeps a managed firewall reachable and compliant:
 *
 *  - Commit-confirm: before a risky change the controller asks for a
 *    snapshot and a deadline. If it does not confirm in time (because the
 *    change cut it off), a watchdog on the box restores the snapshot (E310).
 *    One lock (FLEET_CONFIRM_LOCK) covers every step of a window: opening,
 *    confirming, reverting, a restore inside it, and leaving the fleet.
 *  - Lock: a policy rule in mode "lock" refuses a local save that would make
 *    the box break it. The rules come from the controller-signed bundle the
 *    box holds, so Lock works while the controller is offline. A save is only
 *    refused when it introduces the violation; a box that already breaks a
 *    rule can still be saved (and fixed).
 *  - Lock accounts: with "lock_accounts" in the bundle, a local save that
 *    changes or removes a user or group Fleet manages (<fleet>1</fleet>)
 *    is refused; the controller changes them with the next sync.
 *  - Remediate: the controller asks the box to fix rules in mode
 *    "remediate" from the bundle it holds. Only paths on a short allow-list
 *    (each with a value check and its reload) are ever changed; a rule
 *    that cannot be fixed by setting one value is left for the admin.
 *  - Break-glass: at the console an admin suspends Lock for 1 to 24 hours,
 *    with a reason. It raises an alert and shows in the heartbeat (E321).
 *  - The "Managed by" banner, including what the controller is doing now.
 *
 * Rules are config-path predicates, never code: {id, title, mode: audit |
 * remediate | lock, path: "system/webgui/protocol", op, value}. Functions
 * marked "pure" touch neither the system nor config.xml.
 */

require_once('fleet_node.inc');

define('FLEET_LOCK_BREAKGLASS', FLEET_NODE_DIR . '/breakglass.json');
define('FLEET_CONFIRM_DIR', FLEET_NODE_DIR . '/confirm');
define('FLEET_CONFIRM_LOCK', FLEET_CONFIRM_DIR . '/window.lock');
/* How the last windows ended (id => {result, time}), so a repeated request gets the same answer. */
define('FLEET_CONFIRM_DONE', FLEET_CONFIRM_DIR . '/done.json');
define('FLEET_CONFIRM_DONE_KEEP', 50);
define('FLEET_ACTIVITY_FILE', '/var/run/fleet-activity.json');
define('FLEET_RULE_MODES', array('audit', 'remediate', 'lock'));
define('FLEET_RULE_OPS', array('equals', 'not_equals', 'in', 'not_in', 'regex', 'present', 'absent', 'min', 'max'));
define('FLEET_CONFIRM_MIN', 30);
define('FLEET_CONFIRM_MAX', 3600);
define('FLEET_BREAKGLASS_MAX_HOURS', 24);
define('FLEET_ACTIVITY_MAX_SECONDS', 3600);
/*
 * What remediation may change, and what has to reload after. Never the
 * anti-lockout rule: setting or clearing it from afar can lock the
 * administrator out or open the WebUI and SSH on a WAN-only box.
 */
define('FLEET_REMEDIATE_PATHS', array('system/timeservers' => 'ntp', 'system/timezone' => 'timezone', 'system/domain' => 'hostname',
    'system/hostname' => 'hostname'));
define('FLEET_REMEDIATE_MAX', 50);

/* A lock was not free in time (or could not be opened). */
class FleetLockBusy extends RuntimeException {
}

/* ------------------------------------------------------------------ */
/* Policy rules                                                        */
/* ------------------------------------------------------------------ */

/* pure: a rule the box can evaluate. */
function fleet_rule_valid($rule): bool {
	if (!is_array($rule) || !preg_match('/^[A-Z][A-Z0-9]{1,5}-[0-9]{3}$/D', (string)($rule['id'] ?? '')) ||
	    !in_array($rule['mode'] ?? '', FLEET_RULE_MODES, true) || !in_array($rule['op'] ?? '', FLEET_RULE_OPS, true) ||
	    !preg_match('~^[a-z0-9_]+(/[A-Za-z0-9_.-]+)*$~D', (string)($rule['path'] ?? '')) ||
	    (strlen((string)($rule['title'] ?? '')) > 160)) {
		return false;
	}
	$op = $rule['op'];
	if (in_array($op, array('present', 'absent'), true)) {
		return true;
	}
	if (!array_key_exists('value', $rule)) {
		return false;
	}
	if (in_array($op, array('in', 'not_in'), true)) {
		return is_array($rule['value']) && !empty($rule['value']);
	}
	if (in_array($op, array('min', 'max'), true)) {
		return is_numeric($rule['value']);
	}
	if ($op === 'regex') {
		return is_string($rule['value']) && (strlen($rule['value']) <= 200) && (@preg_match('~' . str_replace('~', '\~', $rule['value']) . '~D', '') !== false);
	}
	return is_scalar($rule['value']);
}

/*
 * pure: whether $rule holds. $get($path) gives the configuration value as
 * text, or null when the path is absent (an empty flag element is "").
 */
function fleet_rule_compliant(array $rule, callable $get): bool {
	$v = $get($rule['path']);
	switch ($rule['op']) {
	case 'present':
		return $v !== null;
	case 'absent':
		return $v === null;
	}
	if ($v === null) {
		/* A missing value is only fine for the negative tests. */
		return in_array($rule['op'], array('not_equals', 'not_in'), true);
	}
	$v = (string)$v;
	switch ($rule['op']) {
	case 'equals':
		return $v === (string)$rule['value'];
	case 'not_equals':
		return $v !== (string)$rule['value'];
	case 'in':
		return in_array($v, array_map('strval', $rule['value']), true);
	case 'not_in':
		return !in_array($v, array_map('strval', $rule['value']), true);
	case 'regex':
		return (bool)preg_match('~' . str_replace('~', '\~', $rule['value']) . '~D', $v);
	case 'min':
		return is_numeric($v) && ((float)$v >= (float)$rule['value']);
	case 'max':
		return is_numeric($v) && ((float)$v <= (float)$rule['value']);
	}
	return false;
}

/*
 * pure: the lock rules a save would newly break: compliant in the saved
 * configuration ($old) and not in the one about to be saved ($new).
 */
function fleet_lock_new_violations(array $rules, callable $new, callable $old): array {
	$out = array();
	foreach ($rules as $rule) {
		if (fleet_rule_valid($rule) && ($rule['mode'] === 'lock') && fleet_rule_compliant($rule, $old) && !fleet_rule_compliant($rule, $new)) {
			$out[] = $rule;
		}
	}
	return $out;
}

/*
 * pure: the Fleet-owned users and groups a save would change or remove
 * (added ones are a local admin's business, and so is taking a local user
 * out of a Fleet group, as deleting that user does). Entries as in config.xml.
 */
function fleet_lock_accounts_changed(array $new_users, array $new_groups, array $old_users, array $old_groups): array {
	$index = function (array $list) {
		$out = array();
		foreach ($list as $e) {
			if (is_array($e) && isset($e['name'])) {
				$out[strtolower((string)$e['name'])] = $e;
			}
		}
		return $out;
	};
	$fleet_uids = array();
	foreach ($old_users as $u) {
		if (is_array($u) && !empty($u['fleet'])) {
			$fleet_uids[] = (string)($u['uid'] ?? '');
		}
	}
	/* A group without the local members that $new no longer has. */
	$without_gone = function (array $group, array $new) use ($fleet_uids) {
		$now = array_map('strval', (array)($new['member'] ?? array()));
		$group['member'] = array_values(array_filter((array)($group['member'] ?? array()), function ($uid) use ($now, $fleet_uids) {
			return in_array((string)$uid, $now, true) || in_array((string)$uid, $fleet_uids, true);
		}));
		return $group;
	};
	$out = array();
	foreach (array('user' => array($new_users, $old_users), 'group' => array($new_groups, $old_groups)) as $kind => list($new, $old)) {
		$new = $index($new);
		foreach ($index($old) as $key => $e) {
			if (empty($e['fleet'])) {
				continue;
			}
			if (isset($new[$key]) && ($kind === 'group') && (json_encode($new[$key]) !== json_encode($e))) {
				$e = $without_gone($e, $new[$key]);
				$new[$key]['member'] = array_values(array_filter((array)($new[$key]['member'] ?? array()), 'strlen'));
				ksort($e);
				ksort($new[$key]);
			}
			if (!isset($new[$key]) || (json_encode($new[$key]) !== json_encode($e))) {
				$out[] = "{$kind} {$e['name']}";
			}
		}
	}
	return $out;
}

/* pure: what the admin reads when a save is refused. */
function fleet_lock_message(array $violations, string $controller): string {
	$parts = array();
	foreach ($violations as $rule) {
		$parts[] = $rule['id'] . ((($rule['title'] ?? '') !== '') ? ': ' . $rule['title'] : '');
	}
	return 'Blocked by Fleet policy ' . implode('; ', $parts) . ' (managed by ' . $controller . ').' .
	    ' A console administrator can suspend Lock with break-glass: freesense-join breakglass.';
}

/* ------------------------------------------------------------------ */
/* Remediate                                                           */
/* ------------------------------------------------------------------ */

/* pure: a value remediation may write at an allowed path. */
function fleet_remediate_value_ok(string $path, string $value): bool {
	switch ($path) {
	case 'system/timeservers':
		return (bool)preg_match('/^[A-Za-z0-9.:-]{1,253}( [A-Za-z0-9.:-]{1,253}){0,9}$/D', $value);
	case 'system/timezone':
		return in_array($value, timezone_identifiers_list(), true);
	case 'system/domain':
		return (bool)preg_match('/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/iD', $value);
	case 'system/hostname':
		return (bool)preg_match('/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/iD', $value);
	}
	return false;
}

/*
 * pure: what fixing $rule takes, given the current value as text (null:
 * absent): array('none') when it already holds, array('set', value),
 * array('unset'), or null when Fleet may not or cannot fix it here.
 * A rule may carry "fix": the value to write when the test is not
 * "equals" (for example a time server for "set and not empty").
 */
function fleet_remediate_plan(array $rule, ?string $current): ?array {
	if (!fleet_rule_valid($rule) || ($rule['mode'] !== 'remediate') || !isset(FLEET_REMEDIATE_PATHS[$rule['path']])) {
		return null;
	}
	if (fleet_rule_compliant($rule, function () use ($current) { return $current; })) {
		return array('none');
	}
	if ($rule['op'] === 'absent') {
		return array('unset');
	}
	if ($rule['op'] === 'present') {
		return null;
	}
	$value = ($rule['op'] === 'equals') ? (string)$rule['value'] : (is_string($rule['fix'] ?? null) ? $rule['fix'] : null);
	if (($value === null) || !fleet_remediate_value_ok($rule['path'], $value) ||
	    !fleet_rule_compliant($rule, function () use ($value) { return $value; })) {
		return null;
	}
	return array('set', $value);
}

/*
 * Fix the rules with these ids from the bundle this box holds, in one
 * configuration save, then reload what they touch. Returns one result per
 * id: {id, result: fixed | compliant | cannot | unknown, detail}.
 */
function fleet_remediate_run(array $ids): array {
	$stored = fleet_policy_bundle_read();
	$rules = array();
	foreach ((array)($stored['bundle']['rules'] ?? array()) as $r) {
		if (is_array($r) && isset($r['id'])) {
			$rules[(string)$r['id']] = $r;
		}
	}
	$text = function ($value) {
		return ($value === null) ? null : (is_array($value) ? (empty($value) ? '' : null) : (string)$value);
	};
	$out = array();
	$changes = array();
	foreach ($ids as $id) {
		$rule = $rules[$id] ?? null;
		if ($rule === null) {
			$out[] = array('id' => $id, 'result' => 'unknown', 'detail' => 'The bundle on this box has no such rule.');
			continue;
		}
		$plan = fleet_remediate_plan($rule, $text(config_get_path($rule['path'])));
		if ($plan === null) {
			$out[] = array('id' => $id, 'result' => 'cannot', 'detail' => 'Fleet does not fix ' . $rule['path'] . ' by itself; change it by hand.');
		} elseif ($plan[0] === 'none') {
			$out[] = array('id' => $id, 'result' => 'compliant', 'detail' => 'Already compliant.');
		} else {
			$changes[$id] = array($rule['path'], $plan);
		}
	}
	if (empty($changes)) {
		return $out;
	}
	foreach ($changes as list($path, $plan)) {
		if ($plan[0] === 'unset') {
			config_del_path($path);
		} else {
			config_set_path($path, $plan[1]);
		}
	}
	$was = fleet_lock_bypass();
	fleet_lock_bypass(true);
	write_config('Fleet remediation: ' . implode(', ', array_keys($changes)));
	fleet_lock_bypass($was);
	$reloads = array_unique(array_map(function ($c) { return FLEET_REMEDIATE_PATHS[$c[0]]; }, $changes));
	foreach ($reloads as $what) {
		try {
			switch ($what) {
			case 'ntp':
				system_ntp_configure();
				break;
			case 'timezone':
				system_timezone_configure();
				break;
			case 'hostname':
				system_hostname_configure();
				system_hosts_generate();
				system_resolvconf_generate();
				break;
			case 'filter':
				filter_configure();
				break;
			}
		} catch (Throwable $e) {
			logger(LOG_WARNING, 'Fleet remediation: reloading ' . $what . ' failed: ' . $e->getMessage());
		}
	}
	foreach ($changes as $id => list($path, $plan)) {
		$out[] = array('id' => $id, 'result' => 'fixed', 'detail' => ($plan[0] === 'unset') ? "Removed {$path}." : "Set {$path} to \"{$plan[1]}\".");
	}
	logger(LOG_NOTICE, 'Fleet: remediated ' . implode(', ', array_keys($changes)) . '.');
	return $out;
}

/* ------------------------------------------------------------------ */
/* Break-glass                                                         */
/* ------------------------------------------------------------------ */

/* pure: a break-glass record, or an InvalidArgumentException naming the problem. */
function fleet_breakglass_record(int $hours, string $reason, int $now, string $who): array {
	if (($hours < 1) || ($hours > FLEET_BREAKGLASS_MAX_HOURS)) {
		throw new InvalidArgumentException('Break-glass lasts from 1 to ' . FLEET_BREAKGLASS_MAX_HOURS . ' hours.');
	}
	$reason = trim($reason);
	if ((strlen($reason) < 3) || (strlen($reason) > 200) || preg_match('/[\x00-\x1f\x7f]/', $reason)) {
		throw new InvalidArgumentException('Give a reason of 3 to 200 characters.');
	}
	return array('since' => $now, 'until' => $now + $hours * 3600, 'reason' => $reason, 'by' => $who);
}

/* pure: break-glass is in force. */
function fleet_breakglass_active(?array $record, int $now): bool {
	return is_array($record) && ((int)($record['until'] ?? 0) > $now);
}

/* ------------------------------------------------------------------ */
/* Commit-confirm                                                      */
/* ------------------------------------------------------------------ */

/* pure: a confirm id. */
function fleet_confirm_valid_id($id): bool {
	return is_string($id) && (bool)preg_match('/^c-[0-9a-f]{16}$/D', $id);
}

/*
 * pure: a pending commit-confirm record, or an InvalidArgumentException.
 * $clock: fleet_confirm_clock(); $node: the membership the window belongs to.
 */
function fleet_confirm_record(string $id, int $seconds, string $label, array $clock, string $who, string $node = ''): array {
	if (!fleet_confirm_valid_id($id)) {
		throw new InvalidArgumentException('id: invalid');
	}
	if (($seconds < FLEET_CONFIRM_MIN) || ($seconds > FLEET_CONFIRM_MAX)) {
		throw new InvalidArgumentException('seconds: from ' . FLEET_CONFIRM_MIN . ' to ' . FLEET_CONFIRM_MAX);
	}
	if ((strlen($label) > 120) || preg_match('/[\x00-\x1f\x7f]/', $label)) {
		throw new InvalidArgumentException('label: up to 120 characters and no control characters');
	}
	list($now, $uptime, $boot) = $clock;
	return array('id' => $id, 'label' => $label, 'started' => $now, 'deadline' => $now + $seconds, 'by' => $who, 'node_id' => $node,
	    'boot' => $boot, 'uptime_deadline' => $uptime + $seconds);
}

/*
 * pure: seconds left in the window (0 or less: it has passed). While the
 * firewall stays up its uptime counts, so setting the clock neither cuts a
 * window short nor stretches it; after a reboot only the clock is left.
 */
function fleet_confirm_remaining(array $record, array $clock): int {
	list($now, $uptime, $boot) = $clock;
	return (($boot !== '') && (($record['boot'] ?? '') === $boot)) ? (int)$record['uptime_deadline'] - $uptime : (int)$record['deadline'] - $now;
}

/* pure: the window has passed. */
function fleet_confirm_due(array $record, array $clock): bool {
	return fleet_confirm_remaining($record, $clock) <= 0;
}

/* pure: an open record after a reboot: what is left (never more than the whole window) counts by uptime again. */
function fleet_confirm_rebase(array $record, array $clock): array {
	$left = min(fleet_confirm_remaining($record, $clock), (int)$record['deadline'] - (int)$record['started']);
	return array('boot' => $clock[2], 'uptime_deadline' => $clock[1] + $left) + $record;
}

/* pure: what the controller sees of a record. */
function fleet_confirm_public(array $record): array {
	return array_intersect_key($record, array_flip(array('id', 'label', 'started', 'deadline', 'by')));
}

/* pure: the finished windows with one more, the newest FLEET_CONFIRM_DONE_KEEP of them. */
function fleet_confirm_done_add(array $done, string $id, string $result, int $now): array {
	unset($done[$id]);
	$done[$id] = array('result' => $result, 'time' => $now);
	return array_slice($done, -FLEET_CONFIRM_DONE_KEEP, null, true);
}

/* ------------------------------------------------------------------ */
/* Banner                                                              */
/* ------------------------------------------------------------------ */

/*
 * pure: the "Managed by" banner. $activity is {text, step, steps, by, until}
 * or null; $breakglass an active record or null. Everything is escaped.
 */
function fleet_banner_html(array $m, ?array $activity, ?array $breakglass, int $lock_rules, int $now): string {
	$h = function ($s) { return htmlspecialchars((string)$s, ENT_QUOTES); };
	$html = '<div class="alert alert-info fs-fleet-banner" role="status"><i class="fa-solid fa-network-wired" aria-hidden="true"></i> ' .
	    '<strong>Managed by FreeSense Fleet</strong> (' . $h($m['controller']['url']) . '). Some changes made here may be blocked or reverted by policy.';
	if ($lock_rules > 0) {
		$html .= ' <span class="fs-muted">' . (int)$lock_rules . ' locked rule' . ($lock_rules === 1 ? '' : 's') . '.</span>';
	}
	if (is_array($activity) && ((int)($activity['until'] ?? 0) > $now)) {
		$step = '';
		if (((int)($activity['steps'] ?? 0)) > 0) {
			$step = ', step ' . (int)($activity['step'] ?? 0) . ' of ' . (int)$activity['steps'];
		}
		$html .= '<div><i class="fa-solid fa-spinner" aria-hidden="true"></i> <strong>Fleet is working on this firewall:</strong> ' .
		    $h($activity['text'] ?? '') . $h($step) . (($activity['by'] ?? '') !== '' ? ' (started by ' . $h($activity['by']) . ')' : '') .
		    '. Please do not make changes until it is done.</div>';
	}
	if (is_array($breakglass)) {
		$html .= '<div class="text-danger"><i class="fa-solid fa-triangle-exclamation" aria-hidden="true"></i> <strong>Break-glass is on</strong> until ' .
		    $h(gmdate('Y-m-d H:i', (int)$breakglass['until'])) . ' UTC: policy Lock is suspended (' . $h($breakglass['reason'] ?? '') . ').</div>';
	}
	return $html . '</div>';
}

/* pure: an activity record from the controller, or an InvalidArgumentException. */
function fleet_activity_record(array $body, int $now): array {
	foreach (array_keys($body) as $field) {
		if (!in_array($field, array('text', 'step', 'steps', 'by', 'seconds'), true)) {
			throw new InvalidArgumentException("{$field}: unknown field");
		}
	}
	$text = (string)($body['text'] ?? '');
	$by = (string)($body['by'] ?? '');
	if (($text === '') || (strlen($text) > 160) || preg_match('/[\x00-\x1f\x7f]/', $text)) {
		throw new InvalidArgumentException('text: 1 to 160 characters and no control characters');
	}
	if ((strlen($by) > 80) || preg_match('/[\x00-\x1f\x7f]/', $by)) {
		throw new InvalidArgumentException('by: up to 80 characters and no control characters');
	}
	foreach (array('step', 'steps') as $f) {
		if (isset($body[$f]) && (!is_int($body[$f]) || ($body[$f] < 0) || ($body[$f] > 99))) {
			throw new InvalidArgumentException("{$f}: an integer from 0 to 99");
		}
	}
	$seconds = $body['seconds'] ?? 300;
	if (!is_int($seconds) || ($seconds < 10) || ($seconds > FLEET_ACTIVITY_MAX_SECONDS)) {
		throw new InvalidArgumentException('seconds: from 10 to ' . FLEET_ACTIVITY_MAX_SECONDS);
	}
	return array('text' => $text, 'step' => (int)($body['step'] ?? 0), 'steps' => (int)($body['steps'] ?? 0), 'by' => $by, 'until' => $now + $seconds);
}

/* ------------------------------------------------------------------ */
/* System access: Lock                                                 */
/* ------------------------------------------------------------------ */

/* Lock is skipped for the agent's own saves (joining, leaving, rolling back). */
function fleet_lock_bypass(?bool $set = null): bool {
	static $bypass = false;
	if ($set !== null) {
		$bypass = $set;
	}
	return $bypass;
}

function fleet_breakglass_read(): ?array {
	$r = @json_decode((string)@file_get_contents(FLEET_LOCK_BREAKGLASS), true);
	return (is_array($r) && fleet_breakglass_active($r, time())) ? $r : null;
}

/*
 * The Fleet users and groups may change in this request although they are
 * locked: the other firewall of an HA pair, signed in, sends its own.
 */
function fleet_lock_accounts_bypass(?bool $set = null): bool {
	static $bypass = false;
	if ($set !== null) {
		$bypass = $set;
	}
	return $bypass;
}

/* Whether the bundle locks the Fleet users and groups on this box now. */
function fleet_lock_accounts_active(): bool {
	return !fleet_lock_bypass() && !fleet_lock_accounts_bypass() && (config_get_path('fleet/node_id', '') !== '') &&
	    !empty(fleet_policy_bundle_read()['bundle']['lock_accounts']) && (fleet_breakglass_read() === null);
}

/* What the admin reads when a change to these Fleet users and groups is refused. */
function fleet_lock_accounts_message(array $names): string {
	$one = (count($names) === 1);
	return 'Blocked by Fleet: ' . implode(', ', $names) . ' ' . ($one ? 'is' : 'are') . ' managed by ' . (string)config_get_path('fleet/controller_url') .
	    '; change ' . ($one ? 'it' : 'them') . ' there. A console administrator can suspend Lock with break-glass: freesense-join breakglass.';
}

/*
 * Why this user or group ($kind, $entry as in config.xml) may not be changed
 * here, or null. Asked before anything outside config.xml is touched (the
 * system account, the home directory); write_config() refuses the save too.
 */
function fleet_lock_account_refusal(string $kind, $entry): ?string {
	if (!is_array($entry) || empty($entry['fleet']) || !fleet_lock_accounts_active()) {
		return null;
	}
	return fleet_lock_accounts_message(array($kind . ' ' . (string)($entry['name'] ?? '')));
}

/*
 * Called from write_config() when the box holds a policy bundle: the reason
 * the save in progress must be refused, or null. $candidate: a whole
 * configuration about to be restored, instead of the one in memory. Never throws.
 */
function fleet_lock_refusal(?array $candidate = null): ?string {
	try {
		if (fleet_lock_bypass() || (config_get_path('fleet/node_id', '') === '')) {
			return null;
		}
		$stored = fleet_policy_bundle_read();
		if (($stored === null) || fleet_breakglass_read() !== null) {
			return null;
		}
		$rules = array_values(array_filter((array)$stored['bundle']['rules'], function ($r) {
			return is_array($r) && (($r['mode'] ?? '') === 'lock');
		}));
		$lock_accounts = !empty($stored['bundle']['lock_accounts']) && !fleet_lock_accounts_bypass();
		$new = function ($path, $default = null) use (&$candidate) {
			return ($candidate === null) ? config_get_path($path, $default) : array_get_path($candidate, $path, $default);
		};
		if (empty($rules) && !$lock_accounts) {
			return null;
		}
		require_once('xmlparse.inc');
		$old_config = parse_xml_config(g_get('conf_path') . '/config.xml', array(g_get('xml_rootobj')));
		if (!is_array($old_config)) {
			return null;
		}
		$text = function ($value) {
			return ($value === null) ? null : (is_array($value) ? (empty($value) ? '' : null) : (string)$value);
		};
		if ($lock_accounts) {
			$changed = fleet_lock_accounts_changed((array)$new('system/user', array()), (array)$new('system/group', array()),
			    (array)array_get_path($old_config, 'system/user', array()), (array)array_get_path($old_config, 'system/group', array()));
			if (!empty($changed)) {
				return fleet_lock_accounts_message($changed);
			}
		}
		$violations = fleet_lock_new_violations($rules,
		    function ($path) use ($text, $new) { return $text($new($path)); },
		    function ($path) use ($text, &$old_config) { return $text(array_get_path($old_config, $path)); });
		return empty($violations) ? null : fleet_lock_message($violations, (string)config_get_path('fleet/controller_url'));
	} catch (Throwable $e) {
		/* A broken guard must never stop the box from saving. */
		logger(LOG_ERR, localize_text('Fleet: the policy lock could not be checked: %s', $e->getMessage()));
		return null;
	}
}

/* Suspend Lock; alerts at once. */
function fleet_breakglass_set(int $hours, string $reason, string $who): array {
	$record = fleet_breakglass_record($hours, $reason, time(), $who);
	if (!fleet_node_dir(FLEET_NODE_DIR) || !fleet_node_write(FLEET_LOCK_BREAKGLASS, json_encode($record))) {
		throw new RuntimeException('Break-glass could not be saved.');
	}
	$msg = "FLEET-E321: break-glass is on for {$hours} h by {$who}: {$record['reason']}. Policy Lock is suspended.";
	logger(LOG_ALERT, localize_text('%s', $msg));
	file_notice('fleet-breakglass', $msg, 'Fleet', '', 2, true);
	return $record;
}

/* Take down the notices with this id. */
function fleet_notice_close(string $id): void {
	foreach ((array)get_notices() as $time => $n) {
		if (($n['id'] ?? '') === $id) {
			close_notice($time);
		}
	}
}

function fleet_breakglass_clear(): void {
	@unlink(FLEET_LOCK_BREAKGLASS);
	fleet_notice_close('fleet-breakglass');
	logger(LOG_NOTICE, localize_text('Fleet: break-glass ended; policy Lock is active again.'));
}

/* ------------------------------------------------------------------ */
/* System access: commit-confirm                                       */
/* ------------------------------------------------------------------ */

/* The clocks a window is measured with: array(Unix time, seconds of uptime, an id of this boot or ""). */
function fleet_confirm_clock(): array {
	return array(time(), intdiv(hrtime(true), 1000000000), trim((string)get_single_sysctl('kern.boot_id')));
}

/*
 * Run $fn while no other step of a change window runs. Nothing that holds
 * this lock may wait for it again; the tunnel and configuration locks are
 * taken inside it, never the other way round. Waits up to $wait seconds,
 * then throws FleetLockBusy. "e": programs started meanwhile (nginx, the
 * watchdog) must not keep the lock.
 */
function fleet_confirm_locked(callable $fn, int $wait = 60) {
	$lock = fleet_node_dir(FLEET_CONFIRM_DIR) ? @fopen(FLEET_CONFIRM_LOCK, 'ce') : false;
	return fleet_with_lock($lock, $fn, $wait);
}

/* Run $fn holding the open lock file $lock (false: it could not be opened). */
function fleet_with_lock($lock, callable $fn, int $wait) {
	if ($lock === false) {
		throw new FleetLockBusy('The lock file could not be opened.');
	}
	for ($i = 0; !flock($lock, LOCK_EX | LOCK_NB); $i++) {
		if ($i >= $wait) {
			fclose($lock);
			throw new FleetLockBusy('Another Fleet step is still running on this firewall. Try again in a moment.');
		}
		sleep(1);
	}
	try {
		return $fn();
	} finally {
		flock($lock, LOCK_UN);
		fclose($lock);
	}
}

function fleet_confirm_paths(string $id): array {
	return array('xml' => FLEET_CONFIRM_DIR . "/{$id}.xml", 'json' => FLEET_CONFIRM_DIR . "/{$id}.json");
}

function fleet_confirm_done(): array {
	$d = @json_decode((string)@file_get_contents(FLEET_CONFIRM_DONE), true);
	return is_array($d) ? $d : array();
}

/* How a finished window ended: 'confirmed', 'reverted', or null (still open, or not known). */
function fleet_confirm_result(string $id): ?string {
	return fleet_confirm_done()[$id]['result'] ?? null;
}

/* The record of an open window, or null. */
function fleet_confirm_read(string $id): ?array {
	$r = fleet_confirm_valid_id($id) ? @json_decode((string)@file_get_contents(fleet_confirm_paths($id)['json']), true) : null;
	return (is_array($r) && (fleet_confirm_result($id) === null)) ? $r : null;
}

function fleet_confirm_pending(): array {
	$out = array();
	foreach (glob(FLEET_CONFIRM_DIR . '/c-*.json') ?: array() as $file) {
		$r = fleet_confirm_read(basename($file, '.json'));
		if ($r !== null) {
			$out[] = $r;
		}
	}
	return $out;
}

/* Close a window: remember how it ended first, so it is never open again, then drop its snapshot. */
function fleet_confirm_finish(string $id, string $result): void {
	fleet_node_write(FLEET_CONFIRM_DONE, json_encode(fleet_confirm_done_add(fleet_confirm_done(), $id, $result, time())));
	$paths = fleet_confirm_paths($id);
	@unlink($paths['json']);
	@unlink($paths['xml']);
}

/* Forget every window without reverting: this box leaves the fleet (called with the lock held). */
function fleet_confirm_discard(): void {
	foreach (glob(FLEET_CONFIRM_DIR . '/c-*') ?: array() as $file) {
		@unlink($file);
	}
	@unlink(FLEET_CONFIRM_DONE);
}

/*
 * Snapshot the configuration and start the watchdog. Returns the record.
 * With $id (chosen by the caller) a repeated request gets the window that
 * is already open. DomainException: another window is open, or (code 1)
 * the window $id is finished.
 */
function fleet_confirm_begin(int $seconds, string $label, string $who, ?string $id = null): array {
	/* One window at a time (the check and the write under one lock): two overlapping snapshots would revert each other's changes. */
	return fleet_confirm_locked(function () use ($seconds, $label, $who, $id) {
		return fleet_confirm_begin_locked($seconds, $label, $who, $id);
	});
}

function fleet_confirm_begin_locked(int $seconds, string $label, string $who, ?string $id): array {
	$clock = fleet_confirm_clock();
	$record = fleet_confirm_record($id ?? 'c-' . bin2hex(random_bytes(8)), $seconds, $label, $clock, $who, (string)config_get_path('fleet/node_id', ''));
	$id = $record['id'];
	$result = fleet_confirm_result($id);
	if ($result !== null) {
		throw new DomainException("This change window is finished ({$result}).", 1);
	}
	foreach (fleet_confirm_pending() as $open) {
		if ($open['id'] === $id) {
			return $open;
		}
		/* A record whose rollback kept failing for an hour past its deadline is stale: drop it so the firewall is not stuck. */
		if (fleet_confirm_remaining($open, $clock) <= -3600) {
			$p = fleet_confirm_paths((string)$open['id']);
			@unlink($p['json']);
			@unlink($p['xml']);
			logger(LOG_WARNING, localize_text('FLEET-E310: the change window "%s" could not be reverted for an hour and was dropped.', (string)($open['label'] ?? $open['id'])));
			continue;
		}
		throw new DomainException(sprintf('A change window ("%s") is still open on this firewall. Confirm or cancel it first.', (string)($open['label'] ?? $open['id'])));
	}
	$paths = fleet_confirm_paths($id);
	if (!@copy(g_get('conf_path') . '/config.xml', $paths['xml']) || !fleet_node_write($paths['json'], json_encode($record))) {
		@unlink($paths['xml']);
		throw new RuntimeException('The configuration snapshot could not be saved.');
	}
	@chmod($paths['xml'], 0600);
	mwexec_bg('/usr/local/bin/php /usr/local/sbin/freesense-fleet-watchdog ' . escapeshellarg($id));
	return $record;
}

/*
 * The change worked: keep it. Returns 'confirmed' (also when it was
 * confirmed before), 'reverted', 'reverting' (too late: the snapshot is
 * going back) or 'unknown'.
 */
function fleet_confirm_accept(string $id): string {
	/* A rollback holds the lock for a while: say so at once. */
	if (!empty(fleet_confirm_read($id)['reverting'])) {
		return 'reverting';
	}
	return fleet_confirm_locked(function () use ($id) {
		$record = fleet_confirm_read($id);
		if ($record === null) {
			return fleet_confirm_result($id) ?? 'unknown';
		}
		if (!empty($record['reverting'])) {
			return 'reverting';
		}
		fleet_confirm_finish($id, 'confirmed');
		return 'confirmed';
	}, 20);
}

/* Put the snapshot back (E310): the deadline passed or the controller asked. Returns whether this call did it. */
function fleet_confirm_rollback(string $id, string $why): bool {
	try {
		return fleet_confirm_locked(function () use ($id, $why) {
			return fleet_confirm_rollback_locked($id, $why);
		}, 300);
	} catch (FleetLockBusy $e) {
		return false;
	}
}

function fleet_confirm_rollback_locked(string $id, string $why): bool {
	$record = fleet_confirm_read($id);
	$paths = fleet_confirm_paths($id);
	if (($record === null) || !is_file($paths['xml'])) {
		return false;
	}
	/* The watchdog read the configuration when the window opened: look at it as it is now. */
	config_read_file(true, false);
	if ((string)($record['node_id'] ?? '') !== (string)config_get_path('fleet/node_id', '')) {
		/* The firewall left that fleet: its snapshot would bring the membership and the controller's access back. */
		@unlink($paths['json']);
		@unlink($paths['xml']);
		return false;
	}
	/* From here on a late confirm is refused. */
	fleet_node_write($paths['json'], json_encode(array('reverting' => true) + $record));
	$was = fleet_lock_bypass();
	fleet_lock_bypass(true);
	try {
		$ok = config_restore($paths['xml'], 'Fleet commit-confirm ' . $id, false);
	} finally {
		fleet_lock_bypass($was);
	}
	if ($ok) {
		/* Only a restore that worked uses up the snapshot and the record: a failed one stays for the next try (the watchdog, boot recovery). */
		fleet_confirm_finish($id, 'reverted');
	}
	$msg = $ok ? "FLEET-E310: the change \"{$record['label']}\" was reverted ({$why})." :
	    "FLEET-E310: the change \"{$record['label']}\" could not be reverted ({$why}); the snapshot is kept and tried again.";
	logger(LOG_WARNING, localize_text('%s', $msg));
	file_notice('fleet-confirm', $msg, 'Fleet', '', 1, true);
	if ($ok) {
		mwexec_bg('/etc/rc.reload_all');
	}
	return $ok;
}

/* The watchdog: wait for the deadline; revert unless confirmed. Runs in the background. */
function fleet_confirm_watch(string $id): int {
	while (true) {
		$record = fleet_confirm_read($id);
		if ($record === null) {
			return 0;
		}
		if (fleet_confirm_due($record, fleet_confirm_clock())) {
			/* A restore that fails (a locked config, a full disk) is tried again, a few times. */
			for ($try = 0; $try < 6; $try++) {
				if (fleet_confirm_rollback($id, 'not confirmed in time')) {
					return 0;
				}
				if (fleet_confirm_read($id) === null) {
					return 0;
				}
				sleep(10 * ($try + 1));
			}
			return 1;
		}
		sleep(1);
	}
}

/* At boot: a change nobody confirmed before the box went down is reverted. */
function fleet_confirm_boot(): void {
	$clock = fleet_confirm_clock();
	foreach (fleet_confirm_pending() as $record) {
		if (fleet_confirm_due($record, $clock) || !empty($record['reverting'])) {
			fleet_confirm_rollback($record['id'], 'the firewall restarted before it was confirmed');
		} else {
			fleet_node_write(fleet_confirm_paths($record['id'])['json'], json_encode(fleet_confirm_rebase($record, $clock)));
			mwexec_bg('/usr/local/bin/php /usr/local/sbin/freesense-fleet-watchdog ' . escapeshellarg($record['id']));
		}
	}
}

/* ------------------------------------------------------------------ */
/* System access: activity and banner                                  */
/* ------------------------------------------------------------------ */

function fleet_activity_read(): ?array {
	$r = @json_decode((string)@file_get_contents(FLEET_ACTIVITY_FILE), true);
	return (is_array($r) && ((int)($r['until'] ?? 0) > time())) ? $r : null;
}

/* Print the banner on every WebUI page of a managed firewall. */
function fleet_banner_print(): void {
	$m = fleet_node_membership();
	if (!$m['enrolled']) {
		return;
	}
	$stored = fleet_policy_bundle_read();
	$locks = ($stored === null) ? 0 : count(array_filter((array)$stored['bundle']['rules'], function ($r) {
		return is_array($r) && (($r['mode'] ?? '') === 'lock');
	}));
	echo fleet_banner_html($m, fleet_activity_read(), fleet_breakglass_read(), $locks, time());
}
