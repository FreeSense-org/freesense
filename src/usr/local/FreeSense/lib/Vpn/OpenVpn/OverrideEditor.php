<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

/** VPN > OpenVPN > Client Specific Overrides editor: the checks and the stored record of the pinned openvpn_csc_save(). */
final readonly class OverrideEditor {
	public const array RESET = ['default' => 'Keep all server options (default)', 'push_reset' => 'Reset all options', 'remove_specified' => 'Remove specified options'];
	public const array REMOVE = ['remove_route' => 'Local Routes & Gateways', 'remove_iroute' => 'Remote Routes', 'remove_redirect_gateway' => 'Redirect Gateways',
		'remove_inactive' => 'Inactivity Timeout', 'remove_ping' => 'Client Ping', 'remove_ping_action' => 'Ping Action', 'remove_dnsdomain' => 'DNS Domains',
		'remove_dnsservers' => 'DNS Servers', 'remove_blockoutsidedns' => 'Block Outside DNS', 'remove_ntpservers' => 'NTP Options',
		'remove_netbios_ntype' => 'NetBIOS Type', 'remove_netbios_scope' => 'NetBIOS Scope', 'remove_wins' => 'WINS Options'];
	public const array PING_ACTIONS = ['default' => 'Default'] + FieldRules::PING_ACTIONS;

	/** @return array<string,mixed> */
	public static function values(OpenVpnEntry $c): array {
		$form = [];
		foreach ($c->values as $name => $value) {
			$form[$name] = in_array($name, ['block', 'gwredir', 'gwredir6', 'push_blockoutsidedns', 'push_register_dns', 'netbios_enable'], true) ? $c->on($name) : $value;
		}
		$form['disable'] = $c->has('disable');
		$form['keep_minimal'] = $c->has('keep_minimal');
		$form['override_options'] = $c->value('remove_options') !== '' ? 'remove_specified' : ($c->has('push_reset') ? 'push_reset' : 'default');
		$form['remove_options'] = $c->value('remove_options') === '' ? [] : explode(',', $c->value('remove_options'));
		$form['server_list'] = array_values(array_filter(explode(',', $c->value('server_list')), static fn(string $id): bool => $id !== ''));
		$form['ping_action'] = $c->value('ping_action') !== '' ? $c->value('ping_action') : 'default';
		$form['dns_domain_enable'] = $c->on('dns_domain');
		$form['dns_server_enable'] = $c->on('dns_server1') || $c->on('dns_server2') || $c->on('dns_server3') || $c->on('dns_server4');
		$form['ntp_server_enable'] = $c->on('ntp_server1') || $c->on('ntp_server2');
		$form['wins_server_enable'] = $c->on('wins_server1') || $c->on('wins_server2');
		$form['nbdd_server_enable'] = $c->on('nbdd_server1') || $c->on('nbdd_server2');
		return $form;
	}

	/** @return array<string,string|bool|null> */
	public function record(EditorOptions $options, ?OpenVpnEntry $current, array $values, bool $advanced, array $aliases = []): array {
		$f = new FieldRules($values, $aliases);
		$custom = $f->text('custom_options');
		if (!$advanced && $custom !== ($current?->value('custom_options') ?? '')) {
			$f->fail('custom_options', 'This user does not have sufficient privileges to edit Advanced options on this instance.');
		}
		$servers = $f->items('server_list');
		if (array_diff($servers, array_keys($options->tlsServers)) !== []) {
			$f->fail('server_list', 'The server list contains an invalid entry.');
		}
		$reset = $f->text('override_options') === '' ? 'default' : $f->text('override_options');
		$f->choice('override_options', self::RESET, 'The selected Reset Server Options value is not valid.');
		$remove = $f->items('remove_options');
		if ($reset === 'remove_specified' && array_diff($remove, array_keys(self::REMOVE)) !== []) {
			$f->fail('remove_options', 'The Remove Options list contains an invalid entry.');
		}
		$f->tunnel('tunnel_network', 4);
		$f->tunnel('tunnel_networkv6', 6);
		if (!$f->on('gwredir')) {
			$f->networks('local_network', 'IPv4 Local Network', 4);
		}
		if (!$f->on('gwredir6')) {
			$f->networks('local_networkv6', 'IPv6 Local Network', 6);
		}
		$f->ipAddress('gateway', 'The specified IPv4 gateway address is invalid.', 4);
		$f->ipAddress('gateway6', 'The specified IPv6 gateway address is invalid.', 6);
		$f->networks('remote_network', 'IPv4 Remote Network', 4);
		$f->networks('remote_networkv6', 'IPv6 Remote Network', 6);
		$f->digits('inactive_seconds', 'The supplied "Inactivity Timeout" value is invalid.');
		$f->digits('ping_seconds', 'The supplied "Ping Interval" value is invalid.');
		$action = $f->text('ping_action');
		if ($action !== '' && $action !== 'default') {
			$f->choice('ping_action', FieldRules::PING_ACTIONS, 'The field "Ping Action" contains an invalid selection.');
			$f->check(preg_match('/\A[0-9]{1,9}\z/', $f->text('ping_action_seconds')) === 1, 'ping_action_seconds', 'The supplied "Ping Action" timeout value is invalid.');
		}
		$f->pushedOptions();
		$common = $f->text('common_name');
		$f->check($common !== '', 'common_name', 'The field Common name is required.');
		$f->check($common === '' || (strlen($common) <= 255 && OverrideWriter::fileName($common) === $common && preg_match('/[\s"\\\\]/', $common) !== 1),
			'common_name', 'Enter the certificate common name or user name, without slashes, spaces or quotes.');
		if (preg_match('/[\x00-\x09\x0B-\x1F\x7F]/', $custom) === 1) {
			$f->fail('custom_options', 'Custom options may not contain control characters.');
		}
		$f->throwIfAny();

		$record = [];
		if ($reset === 'push_reset') {
			$record['push_reset'] = true;
		} elseif ($reset === 'remove_specified' && $remove !== []) {
			$record['remove_options'] = implode(',', $remove);
		}
		if ($f->on('keep_minimal') && (isset($record['push_reset']) || isset($record['remove_options']))) {
			$record['keep_minimal'] = true;
		}
		$record['server_list'] = implode(',', $servers);
		$record['custom_options'] = $custom;
		if ($f->on('disable')) {
			$record['disable'] = true;
		}
		$record += ['common_name' => $common, 'block' => $f->yes('block'), 'description' => $f->text('description'),
			'tunnel_network' => $f->text('tunnel_network'), 'tunnel_networkv6' => $f->text('tunnel_networkv6'),
			'gateway' => $f->text('gateway'), 'gateway6' => $f->text('gateway6')];
		$record += $f->on('gwredir') ? ['gwredir' => 'yes'] : ['local_network' => $f->text('local_network')];
		$record += $f->on('gwredir6') ? ['gwredir6' => 'yes'] : ['local_networkv6' => $f->text('local_networkv6')];
		$record += ['remote_network' => $f->text('remote_network'), 'remote_networkv6' => $f->text('remote_networkv6')];
		if (preg_match('/\A[0-9]{1,9}\z/', $f->text('inactive_seconds')) === 1) {
			$record['inactive_seconds'] = $f->text('inactive_seconds');
		}
		if (preg_match('/\A[0-9]{1,9}\z/', $f->text('ping_seconds')) === 1) {
			$record['ping_seconds'] = $f->text('ping_seconds');
		}
		if ($action !== '' && $action !== 'default') {
			$record['ping_action'] = $action;
			$record['ping_action_seconds'] = $f->text('ping_action_seconds');
		}
		$record += $f->pushedRecord(true);
		if ($f->on('ntp_server_enable')) {
			$record['ntp_server1'] = trim($f->text('ntp_server1'));
			$record['ntp_server2'] = trim($f->text('ntp_server2'));
		}
		$record += $f->netbiosRecord();
		return $record;
	}
}
