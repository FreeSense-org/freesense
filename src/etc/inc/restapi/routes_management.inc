<?php
/*
 * restapi/routes_management.inc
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
 * Central management (FreeSense Fleet): what a Fleet controller reads and
 * writes on a managed box, plus the CARP status the fleet dashboard shows.
 * The controller calls these as the box's API-only "fleet-controller" user,
 * which holds the "REST API - management" privilege. The library is
 * fleet_node.inc; the front controller loads it.
 */

function restapi_routes_management() {
	$vault_body = array('type' => 'object', 'required' => array('data', 'sha256', 'owner', 'created'), 'properties' => array(
		'data' => array('type' => 'string', 'description' => 'The encrypted backup, base64-encoded (opaque to this box)'),
		'sha256' => array('type' => 'string', 'description' => 'SHA-256 of the decoded data, hexadecimal'),
		'owner' => array('type' => 'string', 'description' => 'Node id of the box the backup belongs to'),
		'kind' => array('type' => 'string', 'enum' => array('config', 'extended', 'controller')),
		'created' => array('type' => 'integer', 'description' => 'When the backup was taken (UNIX time)'),
		'label' => array('type' => 'string'),
	));
	return array(
		restapi_route('GET', '/v1/status/carp', 'restapi_h_status_carp', array(
			'page' => 'status_carp.php', 'area' => 'status',
			'summary' => 'CARP: enabled, maintenance mode, demotion, the state of every CARP VIP and a summary (master, backup, mixed)')),

		restapi_route('GET', '/v1/management/status', 'restapi_h_mgmt_status', array(
			'page' => 'system_fleet.php', 'area' => 'management',
			'summary' => 'Fleet membership, version, configuration revision and hash, rollback protection, policy bundle, vault use and CARP summary (the heartbeat)')),
		restapi_route('POST', '/v1/management/leave', 'restapi_h_mgmt_leave', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('confirm'), 'properties' => array('confirm' => array('type' => 'boolean'))),
			'summary' => 'Leave the fleet: removes the controller\'s access, the tunnel and the listener after the answer is sent')),
		restapi_route('GET', '/v1/management/commit-confirm', 'restapi_h_mgmt_confirm_list', array(
			'page' => 'system_fleet.php', 'area' => 'management',
			'summary' => 'Changes waiting for confirmation (each is reverted at its deadline)')),
		restapi_route('POST', '/v1/management/commit-confirm', 'restapi_h_mgmt_confirm_begin', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('seconds'), 'properties' => array(
			    'seconds' => array('type' => 'integer', 'description' => 'Time to confirm, 30 to 3600'),
			    'id' => array('type' => 'string', 'description' => 'Optional, chosen by the caller: "c-" and 16 hexadecimal digits. Repeating a request with the same id gives the window it opened'),
			    'label' => array('type' => 'string', 'description' => 'What is being changed (shown if it is reverted)'))),
			'summary' => 'Snapshot the configuration before a risky change; it is restored at the deadline unless confirmed')),
		restapi_route('POST', '/v1/management/commit-confirm/{id}/confirm', 'restapi_h_mgmt_confirm_accept', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'summary' => 'The change worked: keep it. Repeating it gives the same answer; 409 reverted (or reverting) when the snapshot went back first')),
		restapi_route('DELETE', '/v1/management/commit-confirm/{id}', 'restapi_h_mgmt_confirm_rollback', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'summary' => 'Revert to the snapshot now. Repeating it gives the same answer; 409 confirmed when the change was kept')),
		restapi_route('POST', '/v1/management/update', 'restapi_h_mgmt_update', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('confirm', 'operator'), 'properties' => array(
			    'confirm' => array('type' => 'boolean', 'description' => 'Must be true'),
			    'operator' => array('type' => 'string', 'description' => 'Who asked for it on the controller (shown and logged)'))),
			'summary' => 'Start the system update for the Fleet controller (a managed box only; /v1/system/firmware/update needs a ' .
			    'full administrator). Like System > Update: only when an update is available; it reboots when it needs to. ' .
			    'Answers 202 with from and to; follow it with GET /v1/packages/operation.')),
		restapi_route('POST', '/v1/management/reboot', 'restapi_h_mgmt_reboot', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('confirm', 'operator'), 'properties' => array(
			    'confirm' => array('type' => 'boolean', 'description' => 'Must be true'),
			    'operator' => array('type' => 'string', 'description' => 'Who asked for it on the controller (shown and logged)'))),
			'summary' => 'Reboot this firewall for the Fleet controller (a managed box only; /v1/system/reboot needs a full administrator). ' .
			    'Answers 202, shows a notice, then reboots a few seconds later.')),
		restapi_route('POST', '/v1/management/restore', 'restapi_h_mgmt_restore', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('config', 'commit_confirm'), 'properties' => array(
			    'config' => array('type' => 'string', 'description' => 'The whole config.xml to restore'),
			    'commit_confirm' => array('type' => 'string', 'description' => 'ID of the open commit-confirm window this restore runs in'),
			    'description' => array('type' => 'string', 'description' => 'Shown in the configuration history'))),
			'summary' => 'Restore a configuration from the controller (inside a commit-confirm window; Fleet membership is kept)')),
		restapi_route('PUT', '/v1/management/activity', 'restapi_h_mgmt_activity_put', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('text'), 'properties' => array(
			    'text' => array('type' => 'string'), 'step' => array('type' => 'integer'), 'steps' => array('type' => 'integer'),
			    'by' => array('type' => 'string'), 'seconds' => array('type' => 'integer', 'description' => 'How long the notice stays, 10 to 3600'))),
			'summary' => 'Show "Fleet is working on this firewall" on the WebUI and console until it expires')),
		restapi_route('DELETE', '/v1/management/activity', 'restapi_h_mgmt_activity_delete', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'summary' => 'Clear the activity notice')),
		restapi_route('POST', '/v1/auth/handoff', 'restapi_h_mgmt_handoff', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('user', 'operator'), 'properties' => array(
			    'user' => array('type' => 'string', 'description' => 'Local user to sign in as; must be listed in <fleet><handoff_users> by a local administrator'),
			    'operator' => array('type' => 'string', 'description' => 'Who opens the WebUI (recorded in the log)'),
			    'seconds' => array('type' => 'integer', 'description' => 'Validity, 10 to 120 (default 60)'))),
			'summary' => 'A one-time link that opens the WebUI signed in (Fleet "Open WebUI")')),
		restapi_route('GET', '/v1/management/policy-bundle', 'restapi_h_mgmt_bundle_get', array(
			'page' => 'system_fleet.php', 'area' => 'management',
			'summary' => 'The controller-signed policy bundle this box enforces')),
		restapi_route('PUT', '/v1/management/policy-bundle', 'restapi_h_mgmt_bundle_put', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('bundle', 'signature'), 'properties' => array(
			    'bundle' => array('type' => 'string', 'description' => 'The bundle JSON as text: {version, node_id ("*" or this box), rules: [...]}'),
			    'signature' => array('type' => 'string', 'description' => 'base64 ECDSA P-256 / SHA-256 signature of the bundle text by the controller'))),
			'summary' => 'Replace the policy bundle; refused unless signed by this box\'s controller and at least as new as the one held')),
		restapi_route('PUT', '/v1/management/ha-sync-user', 'restapi_h_mgmt_hasync_user_put', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('bcrypt_hash'), 'properties' => array(
			    'bcrypt_hash' => array('type' => 'string', 'description' => 'The bcrypt hash of the password the HA primary syncs with'))),
			'summary' => 'Create or update the fleet-hasync user (only the HA node sync privilege) that an HA primary set up by Fleet logs in as')),
		restapi_route('DELETE', '/v1/management/ha-sync-user', 'restapi_h_mgmt_hasync_user_delete', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'summary' => 'Remove the fleet-hasync user')),
		restapi_route('POST', '/v1/management/ha-link/prepare', 'restapi_h_mgmt_halink_prepare', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('listen_port'), 'properties' => array(
			    'listen_port' => array('type' => 'integer', 'description' => 'The UDP port this firewall listens on for the HA link'))),
			'summary' => 'First step of the encrypted HA link: make the key pair of this firewall and return its public key. Answers 202 while the WireGuard package is being installed; ask again')),
		restapi_route('GET', '/v1/management/ha-link', 'restapi_h_mgmt_halink_get', array(
			'page' => 'system_fleet.php', 'area' => 'management',
			'summary' => 'The encrypted HA link: present, its interface, address, public key and the time of the latest handshake')),
		restapi_route('PUT', '/v1/management/ha-link', 'restapi_h_mgmt_halink_put', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('address', 'bits', 'peer_address', 'peer_public_key'), 'properties' => array(
			    'address' => array('type' => 'string', 'description' => 'The address of this firewall on the link (IPv4)'),
			    'bits' => array('type' => 'integer', 'description' => 'The prefix length; always 30'),
			    'peer_address' => array('type' => 'string', 'description' => 'The address of the other firewall on the link, in the same /30'),
			    'peer_public_key' => array('type' => 'string', 'description' => 'The WireGuard public key of the other firewall'),
			    'peer_endpoint' => array('type' => 'string', 'description' => 'host:port of the other firewall, or empty when this one waits for it to connect'),
			    'keepalive' => array('type' => 'integer', 'description' => 'Persistent keepalive in seconds, 0 to 3600 (default 0)'))),
			'summary' => 'Second step of the encrypted HA link: make the WireGuard tunnel to the other firewall and assign it as the next free optN interface')),
		restapi_route('DELETE', '/v1/management/ha-link', 'restapi_h_mgmt_halink_delete', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'summary' => 'Remove the encrypted HA link (its interface, peer and tunnel); refused while the interface is in use')),
		restapi_route('PUT', '/v1/management/controller-endpoints', 'restapi_h_mgmt_endpoints_put', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('endpoints', 'epoch'), 'properties' => array(
			    'endpoints' => array('type' => 'array', 'items' => array('type' => 'string'), 'description' => 'Where the controller can be reached, host:port, first the primary (1-4)'),
			    'epoch' => array('type' => 'integer', 'description' => 'The controller epoch; a lower one than the stored epoch is refused (FLEET-E412)'))),
			'summary' => 'The controller endpoints (primary and standby controller); the tunnel moves to the next one when the controller stops answering')),
		restapi_route('POST', '/v1/management/probe', 'restapi_h_mgmt_probe', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('host', 'port'), 'properties' => array(
			    'host' => array('type' => 'string', 'description' => 'An IP address or DNS name'),
			    'port' => array('type' => 'integer', 'description' => 'A TCP port'))),
			'summary' => 'Does a TCP port answer, seen from this firewall? (The controller checks its public ports from outside.)')),
		restapi_route('GET', '/v1/management/accounts', 'restapi_h_mgmt_accounts_get', array(
			'page' => 'system_fleet.php', 'area' => 'management',
			'summary' => 'The users and groups Fleet manages here, the local names, and the privileges this version knows')),
		restapi_route('PUT', '/v1/management/accounts', 'restapi_h_mgmt_accounts_put', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('format'), 'properties' => array(
			    'format' => array('type' => 'string', 'description' => '"fleet-users-v1"'),
			    'users' => array('type' => 'array', 'items' => array('type' => 'object'), 'description' => '{name, fullname, bcrypt_hash, ssh_keys, expires (YYYY-MM-DD), disabled, groups}'),
			    'groups' => array('type' => 'array', 'items' => array('type' => 'object'), 'description' => '{name, description, privs}'),
			    'dry_run' => array('type' => 'boolean', 'description' => 'Only return what would change'))),
			'summary' => 'Bring the Fleet-owned users and groups in line (local accounts are never changed)')),
		restapi_route('GET', '/v1/management/paths', 'restapi_h_mgmt_paths', array(
			'page' => 'system_fleet.php', 'area' => 'management',
			'summary' => 'The extra connection paths (direct, tailscale) and where a path could listen')),
		restapi_route('PUT', '/v1/management/paths/{method}', 'restapi_h_mgmt_path_put', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'summary' => 'Add or change a path: one more API listener on the Fleet port, open only to the controller',
			'body' => array('type' => 'object', 'required' => array('address', 'allowed'), 'properties' => array(
			    'address' => array('type' => 'string', 'description' => 'Where to listen: a key from "choices" ("tailscale" for a Tailscale path)'),
			    'allowed' => array('type' => 'array', 'items' => array('type' => 'string'), 'description' => 'The controller\'s address(es) on this path'),
			    'wan' => array('type' => 'boolean', 'description' => 'Confirm a direct path on a WAN interface (otherwise FLEET-E135)'))))),
		restapi_route('DELETE', '/v1/management/paths/{method}', 'restapi_h_mgmt_path_delete', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'summary' => 'Remove a path (the tunnel stays)')),
		restapi_route('POST', '/v1/management/remediate', 'restapi_h_mgmt_remediate', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'body' => array('type' => 'object', 'required' => array('rules'), 'properties' => array(
			    'rules' => array('type' => 'array', 'items' => array('type' => 'string'), 'description' => 'Ids of rules in mode "remediate" from the bundle this box holds'))),
			'summary' => 'Fix policy rules from the held bundle (allow-listed settings only), in one save; one result per rule')),
		restapi_route('GET', '/v1/management/vault', 'restapi_h_mgmt_vault_list', array(
			'page' => 'system_fleet.php', 'area' => 'management',
			'summary' => 'Encrypted backup replicas this box keeps for the fleet, with use and quota')),
		restapi_route('GET', '/v1/management/vault/{id}', 'restapi_h_mgmt_vault_get', array(
			'page' => 'system_fleet.php', 'area' => 'management',
			'summary' => 'One replica (base64) with its metadata and whether it still matches its hash')),
		restapi_route('PUT', '/v1/management/vault/{id}', 'restapi_h_mgmt_vault_put', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true, 'body' => $vault_body,
			'summary' => 'Store or replace a replica (checked against its SHA-256 and the vault quota)')),
		restapi_route('DELETE', '/v1/management/vault/{id}', 'restapi_h_mgmt_vault_delete', array(
			'page' => 'system_fleet.php', 'area' => 'management', 'write' => true,
			'summary' => 'Remove a replica')),
	);
}

function restapi_h_status_carp($req) {
	return array('data' => fleet_carp_status());
}

/* 409 unless the box has joined a fleet (the agent writes <fleet> at join). */
function restapi_mgmt_enrolled() {
	$m = fleet_node_membership();
	if (!$m['enrolled']) {
		throw new RestApiError(409, 'not_enrolled', 'This firewall is not managed by a Fleet controller.');
	}
	return $m;
}

function restapi_h_mgmt_status($req) {
	$m = fleet_node_membership();
	$conf = g_get('conf_path') . '/config.xml';
	$be = be_load();
	$bundle = fleet_policy_bundle_read();
	$carp = fleet_carp_status();
	return array('data' => array(
		'membership' => $m,
		'hostname' => config_get_path('system/hostname') . '.' . config_get_path('system/domain'),
		'version' => trim((string)@file_get_contents('/etc/version')),
		'platform' => php_uname('m'),
		'time' => time(),
		/* The controller sees a reboot happened (and finished) when this changes. */
		'boot_time' => fleet_boottime_parse((string)get_single_sysctl('kern.boottime')),
		'config_revision' => array(
			'time' => (int)config_get_path('revision/time', 0),
			'description' => (string)config_get_path('revision/description', ''),
			'sha256' => (string)@hash_file('sha256', $conf),
			'config_version' => (string)config_get_path('version', ''),
		),
		'rollback_protection' => fleet_rollback_protection($be['available'] && $be['compatible'],
		    (array)config_get_path('system/bootenv', [])),
		'policy_bundle' => ($bundle === null) ? null :
		    array('version' => (int)$bundle['bundle']['version'], 'received' => (int)$bundle['received']),
		'vault' => fleet_vault_usage($m),
		'breakglass' => fleet_breakglass_read(),
		'pending_confirms' => count(fleet_confirm_pending()),
		'activity' => fleet_activity_read(),
		'carp' => $carp['summary'],
		/* Each CARP address and its state, so the controller can find HA pairs and split-brain. */
		'carp_vips' => array_map(function ($v) {
			return array('interface' => $v['interface'], 'vhid' => $v['vhid'], 'address' => $v['address'], 'state' => $v['state'], 'advskew' => $v['advskew']);
		}, $carp['vips']),
		'carp_maintenance' => $carp['maintenance'],
		'hasync' => fleet_hasync_summary((array)config_get_path('hasync', [])),
		'webgui_cert_sha256' => fleet_webgui_cert_sha256(),
		/* Where this firewall reaches the controller (more than one with a standby controller), and the newest controller epoch it has seen. */
		'controller_endpoints' => fleet_controller_endpoints(),
		'controller_endpoint' => fleet_endpoint_current(),
		'controller_epoch' => (int)config_get_path('fleet/controller_epoch', 0),
		'api_level' => RESTAPI_LEVEL,
		'paths' => array_map(function ($p) { return array('key' => $p['key'], 'addresses' => $p['addresses']); }, fleet_paths()),
	) + fleet_handoff_offer());
}

/* The controller removes a box from the fleet. The answer goes out first; the tunnel and listener it came through are taken down after. */
function restapi_h_mgmt_leave($req) {
	restapi_mgmt_enrolled();
	if (($req['body']['confirm'] ?? false) !== true) {
		throw new RestApiError(400, 'confirmation_required', 'Leaving the fleet requires {"confirm": true}.');
	}
	register_shutdown_function(function () {
		if (function_exists('fastcgi_finish_request')) {
			fastcgi_finish_request();
		}
		fleet_leave('leave');
	});
	return array('data' => array('leaving' => true));
}

function restapi_h_mgmt_confirm_list($req) {
	return array('data' => array_map('fleet_confirm_public', fleet_confirm_pending()));
}

function restapi_h_mgmt_confirm_begin($req) {
	restapi_mgmt_enrolled();
	restapi_reject_unknown_fields($req['body'], array('seconds', 'label', 'id'));
	if (!is_int($req['body']['seconds'] ?? null)) {
		throw restapi_field_error('seconds', 'An integer from ' . FLEET_CONFIRM_MIN . ' to ' . FLEET_CONFIRM_MAX . ' is required.');
	}
	$id = $req['body']['id'] ?? null;
	if (($id !== null) && !fleet_confirm_valid_id($id)) {
		throw restapi_field_error('id', '"c-" and 16 hexadecimal digits (lower case).');
	}
	try {
		$record = fleet_confirm_begin($req['body']['seconds'], (string)($req['body']['label'] ?? ''), (string)$req['user']['name'], $id);
	} catch (InvalidArgumentException $e) {
		list($field, $message) = array_pad(explode(': ', $e->getMessage(), 2), 2, '');
		throw restapi_field_error($field, $message);
	} catch (DomainException $e) {
		throw new RestApiError(409, ($e->getCode() === 1) ? 'confirm_finished' : 'confirm_open', $e->getMessage());
	} catch (FleetLockBusy $e) {
		throw new RestApiError(503, 'busy', $e->getMessage());
	} catch (RuntimeException $e) {
		throw new RestApiError(500, 'snapshot_failed', $e->getMessage());
	}
	return array('data' => fleet_confirm_public($record), 'status' => 201);
}

/*
 * The system update for the Fleet controller: the same checks and the same
 * background update as System > Update, allowed for the management write
 * privilege that only a managed box grants.
 */
function restapi_h_mgmt_update($req) {
	restapi_mgmt_enrolled();
	restapi_reject_unknown_fields($req['body'], array('confirm', 'operator'));
	if (($req['body']['confirm'] ?? false) !== true) {
		throw restapi_field_error('confirm', 'Updating requires {"confirm": true}.');
	}
	$operator = (string)($req['body']['operator'] ?? '');
	if (($operator === '') || (strlen($operator) > 80) || preg_match('/[\x00-\x1f\x7f]/', $operator)) {
		throw restapi_field_error('operator', 'Who asks for the update, 1 to 80 characters.');
	}
	/* routes_operations.inc is loaded by api/index.php. */
	list($answer, $from, $to) = restapi_firmware_update_start();
	logger(LOG_NOTICE, localize_text('Fleet: system update from %1$s to %2$s requested by %3$s.', $from, $to, $operator));
	@file_put_contents(FLEET_ACTIVITY_FILE, json_encode(fleet_activity_record(array('text' => "Updating to {$to}", 'by' => $operator, 'seconds' => 3600),
	    time())), LOCK_EX);
	$answer['data']['from'] = $from;
	$answer['data']['to'] = $to;
	return $answer;
}

/*
 * Reboot for the Fleet controller. The general reboot route needs a full
 * administrator, which the fleet-controller user never is; this one needs
 * the management write privilege, which only a managed box grants.
 */
function restapi_h_mgmt_reboot($req) {
	restapi_mgmt_enrolled();
	restapi_reject_unknown_fields($req['body'], array('confirm', 'operator'));
	if (($req['body']['confirm'] ?? false) !== true) {
		throw restapi_field_error('confirm', 'Rebooting requires {"confirm": true}.');
	}
	$operator = (string)($req['body']['operator'] ?? '');
	if (($operator === '') || (strlen($operator) > 80) || preg_match('/[\x00-\x1f\x7f]/', $operator)) {
		throw restapi_field_error('operator', 'Who asks for the reboot, 1 to 80 characters.');
	}
	logger(LOG_NOTICE, localize_text('Fleet: reboot requested by %s.', $operator));
	/* "Fleet is working on this firewall: Rebooting" on its WebUI and console until it is back. */
	@file_put_contents(FLEET_ACTIVITY_FILE, json_encode(fleet_activity_record(array('text' => 'Rebooting', 'by' => $operator, 'seconds' => 300), time())), LOCK_EX);
	if (g_get('debug')) {
		return array('status' => 202, 'data' => array('rebooting' => false, 'message' => 'Not actually rebooting (DEBUG is set true).'));
	}
	/* diag_system.inc and routes_operations.inc are loaded by api/index.php. */
	restapi_ops_after_response(RESTAPI_OPS_DELAY, function () {
		diag_reboot_run('reboot');
	});
	return array('status' => 202, 'data' => array('rebooting' => true, 'after_seconds' => RESTAPI_OPS_DELAY));
}

/*
 * Restore a configuration sent by the controller. Only inside an open
 * commit-confirm window: if the box cannot be reached afterwards, the
 * watchdog puts the snapshot back by itself.
 */
function restapi_h_mgmt_restore($req) {
	restapi_mgmt_enrolled();
	restapi_reject_unknown_fields($req['body'], array('config', 'commit_confirm', 'description'));
	$id = (string)($req['body']['commit_confirm'] ?? '');
	if (!fleet_confirm_valid_id($id) || (fleet_confirm_read($id) === null)) {
		throw restapi_field_error('commit_confirm', 'Open a commit-confirm window first (POST /v1/management/commit-confirm) and pass its id.');
	}
	if (!is_string($req['body']['config'] ?? null) || ($req['body']['config'] === '')) {
		throw restapi_field_error('config', 'The whole config.xml is required.');
	}
	$description = trim((string)($req['body']['description'] ?? ''));
	if (($description === '') || (strlen($description) > 200) || preg_match('/[\x00-\x1f\x7f]/', $description)) {
		$description = 'Restored by FreeSense Fleet';
	}
	try {
		/* Under the window's lock: the deadline cannot revert half-way through, only before (then nothing is restored) or after. */
		fleet_confirm_locked(function () use ($id, $req, $description) {
			if (!empty(fleet_confirm_read($id)['reverting']) || (fleet_confirm_read($id) === null)) {
				throw new RestApiError(409, 'reverted', 'The change window ended before the configuration was restored; nothing was changed.');
			}
			fleet_restore_apply($req['body']['config'], $description);
		});
	} catch (FleetLockBusy $e) {
		throw new RestApiError(503, 'busy', $e->getMessage());
	} catch (InvalidArgumentException $e) {
		throw restapi_field_error('config', $e->getMessage());
	} catch (RuntimeException $e) {
		throw new RestApiError(500, 'restore_failed', $e->getMessage());
	}
	return array('data' => array('restored' => true, 'commit_confirm' => $id,
	    'note' => 'Rules and aliases are active now; interface and service settings apply fully after a reboot.'));
}

function restapi_h_mgmt_confirm_accept($req) {
	try {
		$result = fleet_confirm_accept((string)$req['params']['id']);
	} catch (FleetLockBusy $e) {
		throw new RestApiError(503, 'busy', $e->getMessage());
	}
	if ($result === 'confirmed') {
		return array('data' => array('confirmed' => true));
	}
	if ($result === 'unknown') {
		throw new RestApiError(404, 'not_found', 'No such pending change.');
	}
	throw new RestApiError(409, $result, ($result === 'reverted') ? 'Too late: the change was put back.' : 'Too late: the change is being put back.');
}

function restapi_h_mgmt_confirm_rollback($req) {
	$id = (string)$req['params']['id'];
	$known = (fleet_confirm_read($id) !== null);
	$done = $known && fleet_confirm_rollback($id, 'the controller asked for it');
	$result = $done ? 'reverted' : fleet_confirm_result($id);
	if ($result === 'reverted') {
		return array('data' => array('reverted' => true));
	}
	if ($result === 'confirmed') {
		throw new RestApiError(409, 'confirmed', 'The change was confirmed, so it stays.');
	}
	if (!$known) {
		throw new RestApiError(404, 'not_found', 'No such pending change.');
	}
	throw new RestApiError(500, 'restore_failed', 'The snapshot could not be restored.');
}

function restapi_h_mgmt_activity_put($req) {
	restapi_mgmt_enrolled();
	try {
		$record = fleet_activity_record($req['body'], time());
	} catch (InvalidArgumentException $e) {
		list($field, $message) = array_pad(explode(': ', $e->getMessage(), 2), 2, '');
		throw restapi_field_error($field, $message);
	}
	if (@file_put_contents(FLEET_ACTIVITY_FILE, json_encode($record), LOCK_EX) === false) {
		throw new RestApiError(500, 'write_failed', 'The notice could not be saved.');
	}
	return array('data' => $record);
}

function restapi_h_mgmt_activity_delete($req) {
	@unlink(FLEET_ACTIVITY_FILE);
	return array('data' => null);
}
function restapi_h_mgmt_handoff($req) {
	restapi_mgmt_enrolled();
	try {
		$request = fleet_handoff_request($req['body'], fleet_handoff_allowed_users((string)config_get_path('fleet/handoff_users', '')));
		list($token, $expires) = fleet_handoff_issue($request);
	} catch (DomainException $e) {
		throw new RestApiError(403, 'handoff_not_allowed', $e->getMessage());
	} catch (InvalidArgumentException $e) {
		list($field, $message) = array_pad(explode(': ', $e->getMessage(), 2), 2, '');
		throw restapi_field_error($field, $message);
	}
	logger(LOG_NOTICE, localize_text('Fleet: one-time WebUI link issued for %1$s (operator %2$s).', $request['user'], $request['operator']));
	return array('data' => array('path' => '/?fleet_handoff=' . $token, 'expires' => $expires), 'status' => 201);
}
function restapi_h_mgmt_bundle_get($req) {
	$stored = fleet_policy_bundle_read();
	if ($stored === null) {
		throw new RestApiError(404, 'not_found', 'This firewall holds no policy bundle.');
	}
	return array('data' => array('bundle' => $stored['bundle'], 'signature' => $stored['signature'],
	    'received' => (int)$stored['received']));
}

/* InvalidArgumentException "<code>: <message>" from fleet_node.inc -> a RestApiError. */
function restapi_mgmt_error(InvalidArgumentException $e, $status, $default_code) {
	if (preg_match('/^([a-z_]+): (.*)$/s', $e->getMessage(), $m)) {
		return new RestApiError($status, $m[1], $m[2]);
	}
	return new RestApiError($status, $default_code, $e->getMessage());
}

function restapi_h_mgmt_hasync_user_put($req) {
	restapi_mgmt_enrolled();
	restapi_reject_unknown_fields($req['body'], array('bcrypt_hash'));
	try {
		return array('data' => array('user' => FLEET_HASYNC_USER, 'result' => fleet_hasync_user_set((string)($req['body']['bcrypt_hash'] ?? ''))));
	} catch (InvalidArgumentException $e) {
		throw restapi_mgmt_error($e, 422, 'invalid_hash');
	}
}

function restapi_h_mgmt_hasync_user_delete($req) {
	restapi_mgmt_enrolled();
	return array('data' => array('user' => FLEET_HASYNC_USER, 'result' => fleet_hasync_user_set(null)));
}

/* The HA link steps run the package install and the service start: they may take a minute. */
function restapi_h_mgmt_halink_prepare($req) {
	restapi_mgmt_enrolled();
	restapi_reject_unknown_fields($req['body'], array('listen_port'));
	require_once('fleet_halink.inc');
	$port = $req['body']['listen_port'] ?? null;
	if (!is_int($port)) {
		throw new RestApiError(422, 'invalid_port', 'listen_port must be a UDP port.');
	}
	/* The package install takes longer than a request may: it runs after the answer, and the caller asks again until it gets the key. */
	if (!fleet_halink_installed()) {
		if (!fleet_halink_installing()) {
			restapi_ops_after_response(1, function () {
				try {
					fleet_halink_install();
				} catch (RuntimeException $e) {
					log_error('Fleet HA link: ' . $e->getMessage());
				}
			});
		}
		return array('status' => 202, 'data' => array('installing' => true));
	}
	set_time_limit(300);
	try {
		list($public, $port) = fleet_halink_prepare($port);
	} catch (InvalidArgumentException $e) {
		throw new RestApiError(422, 'invalid_port', $e->getMessage());
	} catch (RuntimeException $e) {
		throw new RestApiError(500, 'halink_failed', $e->getMessage());
	}
	return array('data' => array('public_key' => $public, 'listen_port' => $port));
}

function restapi_h_mgmt_halink_get($req) {
	restapi_mgmt_enrolled();
	require_once('fleet_halink.inc');
	return array('data' => fleet_halink_status());
}

function restapi_h_mgmt_halink_put($req) {
	restapi_mgmt_enrolled();
	restapi_reject_unknown_fields($req['body'], array('address', 'bits', 'peer_address', 'peer_public_key', 'peer_endpoint', 'keepalive'));
	require_once('fleet_halink.inc');
	$b = (array)$req['body'] + array('peer_endpoint' => '', 'keepalive' => 0);
	set_time_limit(300);
	try {
		list($interface, $tunnel) = fleet_halink_set($b);
	} catch (InvalidArgumentException $e) {
		throw new RestApiError(422, 'invalid_link', $e->getMessage());
	} catch (DomainException $e) {
		throw new RestApiError(409, 'not_prepared', $e->getMessage());
	} catch (RuntimeException $e) {
		throw new RestApiError(500, 'halink_failed', $e->getMessage());
	}
	return array('data' => array('interface' => $interface, 'tunnel' => $tunnel));
}

function restapi_h_mgmt_halink_delete($req) {
	restapi_mgmt_enrolled();
	require_once('fleet_halink.inc');
	try {
		return array('data' => array('result' => fleet_halink_delete()));
	} catch (RuntimeException $e) {
		throw new RestApiError(409, 'in_use', $e->getMessage());
	}
}

function restapi_h_mgmt_endpoints_put($req) {
	restapi_mgmt_enrolled();
	restapi_reject_unknown_fields($req['body'], array('endpoints', 'epoch'));
	if (!is_int($req['body']['epoch'] ?? null) || ($req['body']['epoch'] < 0)) {
		throw new RestApiError(422, 'invalid_epoch', 'epoch must be a whole number, 0 or more.');
	}
	try {
		return array('data' => array('result' => fleet_endpoints_set((array)($req['body']['endpoints'] ?? array()), $req['body']['epoch'])));
	} catch (InvalidArgumentException $e) {
		throw restapi_mgmt_error($e, 422, 'invalid_endpoints');
	} catch (DomainException $e) {
		throw new RestApiError(409, 'superseded', $e->getMessage());
	}
}

/* pure: a host the probe may connect to (IP address or DNS name), as a stream address with $port; null when it is not one. */
function restapi_probe_address(string $host, int $port): ?string {
	if (($port < 1) || ($port > 65535)) {
		return null;
	}
	if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
		return "tcp://[{$host}]:{$port}";
	}
	if (filter_var($host, FILTER_VALIDATE_IP) || preg_match('/^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/D', $host)) {
		return "tcp://{$host}:{$port}";
	}
	return null;
}

function restapi_h_mgmt_probe($req) {
	restapi_mgmt_enrolled();
	restapi_reject_unknown_fields($req['body'], array('host', 'port'));
	$address = restapi_probe_address((string)($req['body']['host'] ?? ''), is_int($req['body']['port'] ?? null) ? $req['body']['port'] : 0);
	if ($address === null) {
		throw new RestApiError(422, 'invalid_target', 'host must be an IP address or DNS name and port a TCP port.');
	}
	$start = microtime(true);
	$fp = @stream_socket_client($address, $errno, $errstr, 5);
	$open = ($fp !== false);
	if ($open) {
		fclose($fp);
	}
	return array('data' => array('open' => $open, 'ms' => (int)round((microtime(true) - $start) * 1000), 'error' => $open ? '' : ($errstr ?: "error {$errno}")));
}

function restapi_h_mgmt_accounts_get($req) {
	restapi_mgmt_enrolled();
	require_once('fleet_accounts.inc');
	return array('data' => fleet_accounts_state());
}

function restapi_h_mgmt_accounts_put($req) {
	restapi_mgmt_enrolled();
	require_once('fleet_accounts.inc');
	restapi_reject_unknown_fields($req['body'], array('format', 'users', 'groups', 'dry_run'));
	try {
		return array('data' => fleet_accounts_apply($req['body'], !empty($req['body']['dry_run'])));
	} catch (InvalidArgumentException $e) {
		throw restapi_mgmt_error($e, 422, 'invalid_accounts');
	}
}

function restapi_h_mgmt_remediate($req) {
	restapi_mgmt_enrolled();
	restapi_reject_unknown_fields($req['body'], array('rules'));
	$ids = $req['body']['rules'] ?? null;
	if (!is_array($ids) || empty($ids) || (count($ids) > FLEET_REMEDIATE_MAX) ||
	    (count(array_filter($ids, function ($id) { return is_string($id) && preg_match('/^[A-Z][A-Z0-9]{1,5}-[0-9]{3}$/D', $id); })) !== count($ids))) {
		throw new RestApiError(422, 'invalid_rules', 'rules must be 1 to ' . FLEET_REMEDIATE_MAX . ' rule ids such as OPS-001');
	}
	return array('data' => fleet_remediate_run(array_values(array_unique($ids))));
}

function restapi_h_mgmt_bundle_put($req) {
	$m = restapi_mgmt_enrolled();
	restapi_reject_unknown_fields($req['body'], array('bundle', 'signature'));
	try {
		$record = fleet_policy_bundle_store($req['body'], $m);
	} catch (InvalidArgumentException $e) {
		$err = restapi_mgmt_error($e, 422, 'invalid_bundle');
		if (in_array($err->error_code, array('stale_bundle', 'no_signing_key'), true)) {
			$err->status = 409;
		}
		throw $err;
	}
	logger(LOG_NOTICE, localize_text('Fleet: policy bundle version %d received.', (int)$record['bundle']['version']));
	return array('data' => array('version' => (int)$record['bundle']['version'], 'received' => (int)$record['received']));
}

function restapi_mgmt_vault_id($req) {
	$id = (string)$req['params']['id'];
	if (!fleet_vault_valid_id($id)) {
		throw new RestApiError(404, 'not_found', 'No such replica.');
	}
	return $id;
}

function restapi_h_mgmt_vault_list($req) {
	$list = fleet_vault_list();
	return array('data' => array_values($list), 'meta' => fleet_vault_usage(fleet_node_membership(), $list));
}

function restapi_h_mgmt_vault_get($req) {
	$replica = fleet_vault_get(restapi_mgmt_vault_id($req));
	if ($replica === null) {
		throw new RestApiError(404, 'not_found', 'No such replica.');
	}
	$replica['data'] = base64_encode($replica['bytes']);
	unset($replica['bytes']);
	return array('data' => $replica);
}

function restapi_h_mgmt_vault_put($req) {
	$m = restapi_mgmt_enrolled();
	$id = restapi_mgmt_vault_id($req);
	try {
		$meta = fleet_vault_put($id, $req['body'], $m);
	} catch (InvalidArgumentException $e) {
		list($field, $message) = array_pad(explode(': ', $e->getMessage(), 2), 2, '');
		throw restapi_field_error($field, $message);
	} catch (LengthException $e) {
		throw new RestApiError(507, 'quota_exceeded', $e->getMessage(), array('vault' => fleet_vault_usage($m)));
	}
	return array('data' => $meta, 'status' => $meta['replaced'] ? 200 : 201);
}

function restapi_h_mgmt_vault_delete($req) {
	if (!fleet_vault_delete(restapi_mgmt_vault_id($req))) {
		throw new RestApiError(404, 'not_found', 'No such replica.');
	}
	return array('data' => null);
}

function restapi_h_mgmt_paths($req) {
	restapi_mgmt_enrolled();
	return array('data' => array('paths' => fleet_paths(), 'choices' => fleet_path_choices()));
}

function restapi_h_mgmt_path_put($req) {
	restapi_mgmt_enrolled();
	restapi_reject_unknown_fields($req['body'], array('address', 'allowed', 'wan'));
	$method = (string)($req['params']['method'] ?? '');
	$allowed = $req['body']['allowed'] ?? null;
	try {
		$path = fleet_path_set($method, (string)($req['body']['address'] ?? ''), is_array($allowed) ? $allowed : array(), ($req['body']['wan'] ?? false) === true);
	} catch (InvalidArgumentException $e) {
		throw new RestApiError(422, 'invalid_path', $e->getMessage());
	}
	return array('data' => $path);
}

function restapi_h_mgmt_path_delete($req) {
	restapi_mgmt_enrolled();
	$method = (string)($req['params']['method'] ?? '');
	if (!in_array($method, FLEET_PATH_METHODS, true)) {
		throw new RestApiError(404, 'not_found', 'The connection method is direct or tailscale.');
	}
	return array('data' => array('removed' => fleet_path_remove($method)));
}
