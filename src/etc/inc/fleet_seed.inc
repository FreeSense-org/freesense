<?php
/*
 * fleet_seed.inc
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
 * Zero-touch joining from a seed: fleet-join.conf on a USB stick, CD or
 * second disk (next to an optional config.xml, the Deployment Factory's seed
 * image) or in cloud-init user data.
 *
 *   {"version": 1, "link": "https://.../fleet/join#...", "mode": "attended"}
 *   {"version": 1, "link": "...", "mode": "pin", "sealed_key": {"salt", "nonce", "tag", "data"}}
 *   {"version": 1, "link": "...", "mode": "unattended", "key": "FLT-..."}
 *
 * rc.ecl copies the file to /cf/conf/fleet/seed.json early in boot. At the
 * end of boot an unattended seed joins in the background, and tries again
 * while the network, the clock or Tailscale is not ready; an attended or PIN
 * seed waits for console option 17, which asks for the key or the PIN, so
 * boot never stops at a prompt. The seed is deleted once the box joined, and
 * the key is never logged. Functions marked "pure" touch neither the system
 * nor config.xml.
 */

require_once('fleet_join.inc');

define('FLEET_SEED_FILE', FLEET_NODE_DIR . '/seed.json');
define('FLEET_SEED_NAME', 'fleet-join.conf');
define('FLEET_SEED_MODES', array('attended', 'pin', 'unattended'));
/* pure: the PIN as typed or printed ("ab3de-fgh2j-...") in the form it seals with: capitals, no dashes or spaces. */
function fleet_seed_pin_normalise(string $pin): string {
	return strtoupper((string)preg_replace('/[\s-]+/', '', $pin));
}

/* pure: a PIN is 20 characters of a 32-letter alphabet without 0, 1, I and O (100 bits: it is the only thing between a copied USB stick and the join key). */
function fleet_seed_pin_valid(string $pin): bool {
	return (bool)preg_match('/^[2-9A-HJ-NP-Z]{20}$/D', fleet_seed_pin_normalise($pin));
}

/* pure: seal a secret to a PIN or a join key's data (fleet_seal_raw()); the Deployment Factory does the same. */
function fleet_seed_seal_key(string $plain, string $secret): array {
	return array_combine(array('salt', 'nonce', 'tag', 'data'), array_map('base64_encode', fleet_seal_raw($plain, $secret)));
}

/* pure: what fleet_seed_seal_key() sealed, or null for a wrong secret or a damaged seed. */
function fleet_seed_open_key(array $sealed, string $secret): ?string {
	$parts = array();
	foreach (array('salt', 'nonce', 'tag', 'data') as $f) {
		$parts[$f] = base64_decode((string)($sealed[$f] ?? ''), true);
		if (($parts[$f] === false) || ($parts[$f] === '')) {
			return null;
		}
	}
	return fleet_unseal_raw($parts['salt'], $parts['nonce'], $parts['tag'], $parts['data'], $secret);
}

/* pure: parse a seed; returns it checked, or throws FleetJoinError E122 (unusable seed). */
function fleet_seed_parse(string $text): array {
	$seed = json_decode($text, true);
	if (!is_array($seed) || (($seed['version'] ?? null) !== 1) || !in_array($seed['mode'] ?? '', FLEET_SEED_MODES, true) ||
	    !is_string($seed['link'] ?? null)) {
		throw new FleetJoinError('E122', 'The fleet-join.conf seed is not valid.');
	}
	fleet_join_link_parse($seed['link']);
	if (isset($seed['expires']) && !is_int($seed['expires'])) {
		throw new FleetJoinError('E122', 'The fleet-join.conf seed is not valid.');
	}
	if (($seed['mode'] === 'unattended') && (fleet_join_key_normalize((string)($seed['key'] ?? '')) === null)) {
		throw new FleetJoinError('E122', 'The unattended seed holds no valid join key.');
	}
	if (($seed['mode'] === 'pin') && !is_array($seed['sealed_key'] ?? null)) {
		throw new FleetJoinError('E122', 'The PIN seed holds no sealed join key.');
	}
	if (($seed['mode'] !== 'unattended') && isset($seed['key'])) {
		throw new FleetJoinError('E122', 'Only an unattended seed may hold the join key in plain text.');
	}
	if (isset($seed['tailscale'])) {
		$ts = $seed['tailscale'];
		$plain = is_array($ts) && isset($ts['key']);
		if (!is_array($ts) || ($plain === is_array($ts['sealed'] ?? null)) || ($plain && !fleet_seed_tailscale_key_valid((string)$ts['key']))) {
			throw new FleetJoinError('E122', 'The seed\'s Tailscale key is not valid.');
		}
		if ($plain && ($seed['mode'] !== 'unattended')) {
			throw new FleetJoinError('E122', 'Only an unattended seed may hold the Tailscale key in plain text.');
		}
	}
	return $seed;
}

/* pure: a Tailscale auth key. */
function fleet_seed_tailscale_key_valid(string $key): bool {
	return (bool)preg_match('/^tskey-auth-[A-Za-z0-9-]{10,200}$/D', $key);
}

/*
 * pure: the one-time Tailscale key a seed holds, or null (none, or the
 * secret is wrong). Unattended seeds hold it plainly; otherwise it is
 * sealed to the PIN (PIN seeds) or to the join key's data (attended
 * seeds: typing the join key unlocks it too).
 */
function fleet_seed_tailscale_key(array $seed, string $secret): ?string {
	$ts = $seed['tailscale'] ?? null;
	if (!is_array($ts)) {
		return null;
	}
	$key = isset($ts['key']) ? (string)$ts['key'] : fleet_seed_open_key((array)($ts['sealed'] ?? array()), $secret);
	return (($key !== null) && fleet_seed_tailscale_key_valid($key)) ? $key : null;
}

/* Called by rc.ecl for each mounted medium: keep a seed found there. */
function fleet_seed_capture(string $mountpoint): bool {
	foreach (array('/', '/config/') as $dir) {
		$file = rtrim($mountpoint, '/') . $dir . FLEET_SEED_NAME;
		if (!is_file($file) || (filesize($file) > 65536)) {
			continue;
		}
		$text = (string)file_get_contents($file);
		try {
			fleet_seed_parse($text);
		} catch (FleetJoinError $e) {
			echo "\n" . $e->getMessage() . "\n";
			return false;
		}
		if (fleet_node_dir(FLEET_NODE_DIR) && fleet_node_write(FLEET_SEED_FILE, $text)) {
			echo " -> found " . FLEET_SEED_NAME . "\n";
			return true;
		}
	}
	return false;
}

/* The seed waiting on this box, or null. */
function fleet_seed_pending(): ?array {
	if (!is_file(FLEET_SEED_FILE)) {
		return null;
	}
	try {
		$seed = fleet_seed_parse((string)file_get_contents(FLEET_SEED_FILE));
	} catch (FleetJoinError $e) {
		return null;
	}
	/* An expired seed is useless (its invitation is gone too) and holds a secret: delete it. */
	if (isset($seed['expires']) && ($seed['expires'] < time())) {
		fleet_seed_clear();
		return null;
	}
	return $seed;
}

/* Forget the seed (after joining, or when an admin discards it). */
function fleet_seed_clear(): void {
	@unlink(FLEET_SEED_FILE);
}

/*
 * pure: how long an unattended seed waits after its try number $try (from 1)
 * failed with this FLEET-E code, or null when trying again cannot help. It
 * waits for what is often not ready after a first boot: the way to the
 * controller (E105), the clock (E108), the package repository or Tailscale
 * (E133), or another join that is running (E109).
 */
function fleet_seed_retry_delay(string $code, int $try): ?int {
	if (!in_array($code, array('E105', 'E108', 'E109', 'E133'), true)) {
		return null;
	}
	return array(10, 20, 30, 60, 120)[$try - 1] ?? 300;
}

/*
 * Join with the unattended seed, trying again until it joined, the seed
 * expired or was used, or an error that waiting does not solve. Runs in the
 * background from boot. $step: progress. Returns whether this firewall joined.
 */
function fleet_seed_join(callable $step): bool {
	require_once('fleet_agent.inc');
	$told = '';
	for ($try = 1; ; $try++) {
		/* As it is now: an administrator may have joined it by hand meanwhile. */
		config_read_file(true, true);
		$seed = fleet_seed_pending();
		if (($seed === null) || ($seed['mode'] !== 'unattended') || (config_get_path('fleet/node_id', '') !== '')) {
			return false;
		}
		try {
			fleet_join($seed['link'], (string)$seed['key'], $seed, '', null, $step);
			fleet_notice_close('fleet-seed');
			return true;
		} catch (FleetJoinError $e) {
			$delay = fleet_seed_retry_delay($e->fleet_code, $try);
			$text = sprintf('FLEET-%s: %s', $e->fleet_code, $e->getMessage());
		} catch (Throwable $e) {
			$delay = null;
			$text = $e->getMessage();
		}
		if ($text !== $told) {
			$told = $text;
			logger(LOG_WARNING, localize_text('Fleet: joining with the seed failed (%s); %s', $text, ($delay === null) ? 'not tried again' : 'trying again until it works'));
			file_notice('fleet-seed', 'Joining the fleet with the seed failed: ' . $text . (($delay === null) ? '' : ' It is tried again by itself.'), 'Fleet', '', 1, true);
		}
		if ($delay === null) {
			return false;
		}
		sleep($delay);
	}
}

/* At the end of boot: start an unattended join, or tell the admin a seed waits. */
function fleet_seed_boot(): void {
	$seed = fleet_seed_pending();
	if (($seed === null) || (config_get_path('fleet/node_id', '') !== '')) {
		return;
	}
	if ($seed['mode'] === 'unattended') {
		mwexec_bg('/usr/local/bin/php /usr/local/sbin/freesense-join seed');
		return;
	}
	file_notice('fleet-seed', 'A FreeSense Fleet join seed is waiting. Open console option 17 to enter the ' .
	    (($seed['mode'] === 'pin') ? 'PIN' : 'join key') . ' and join.', 'Fleet', '', 1, true);
}
