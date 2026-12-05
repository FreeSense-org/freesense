<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use InvalidArgumentException;
use JsonException;

/**
 * The services an operator can see and control under Status > Services and on the dashboard (the pinned get_services()):
 * for each one the owner command that reports its state and the commands that start, stop and restart it.
 * A service without a command for an action does not offer that action. Commands are fixed argument vectors.
 */
final readonly class ServiceCatalog {
	public const array ACTIONS = ['start', 'stop', 'restart'];

	private const string RC = '/usr/sbin/service';
	private const string SBIN = '/usr/local/sbin/freesense-';

	/**
	 * id => [name, description, probe, status, start, stop, restart]. A null restart means stop, then start.
	 * @return array<string,array{0:string,1:string,2:string,3:list<string>,4:?list<string>,5:?list<string>,6:?list<string>}>
	 */
	private static function table(): array {
		$owner = static fn(string $name, string ...$arguments): array => [self::SBIN . $name, ...$arguments];
		$rc = static fn(string $name, string $verb): array => [self::RC, $name, $verb];
		return [
			'dhcp4' => ['DHCPv4', 'Kea DHCP service', 'phrase', $owner('dhcp4', 'status'), $owner('dhcp4', 'apply'), $owner('dhcp4', 'stop'), $owner('dhcp4', 'apply')],
			'kea6' => ['DHCPv6 Server', 'Kea DHCPv6 service', 'phrase', $owner('kea6', 'status'), $owner('kea6', 'apply'), $owner('kea6', 'stop'), $owner('kea6', 'apply')],
			'dhcrelay' => ['DHCP Relay', 'DHCP and DHCPv6 relay (dhcrelay)', 'relay', $owner('dhcp-relay', 'status'), $owner('dhcp-relay', 'apply'), $owner('dhcp-relay', 'stop'), $owner('dhcp-relay', 'apply')],
			'resolver' => ['DNS Resolver', 'Unbound DNS resolver', 'phrase', $owner('resolver', 'status'), $owner('resolver', 'apply'), $owner('resolver', 'stop'), $owner('resolver', 'apply')],
			'dns-forwarder' => ['DNS Forwarder', 'dnsmasq DNS forwarder', 'phrase', $owner('dns-forwarder', 'status'), $owner('dns-forwarder', 'apply'), $owner('dns-forwarder', 'stop'), $owner('dns-forwarder', 'apply')],
			'ntpd' => ['NTP', 'NTP clock daemon (ntpd)', 'rc', $rc('ntpd', 'onestatus'), $owner('ntp', 'apply'), $rc('ntpd', 'onestop'), $owner('ntp', 'apply')],
			'radvd' => ['Router Advertisement', 'IPv6 router advertisements on the LAN', 'running-json', $owner('ra', 'status'), $owner('ra', 'start'), $owner('ra', 'stop'), null],
			'syslogd' => ['System Logger', 'Local and remote system log daemon (syslogd)', 'rc', $rc('syslogd', 'onestatus'), $rc('syslogd', 'onestart'), $rc('syslogd', 'onestop'), $rc('syslogd', 'onerestart')],
			'sshd' => ['Secure Shell', 'Secure Shell daemon (sshd)', 'rc', $rc('sshd', 'onestatus'), $rc('sshd', 'onestart'), $rc('sshd', 'onestop'), $rc('sshd', 'onerestart')],
			'dpinger' => ['Gateway Monitoring', 'Gateway monitoring daemon', 'phrase', $owner('gateway-monitor', 'running'), $owner('gateway-monitor', 'start'), $owner('gateway-monitor', 'stop'), null],
			'ipsec' => ['IPsec', 'IPsec VPN (strongSwan)', 'phrase', $owner('ipsec', 'status'), $owner('ipsec', 'apply'), $owner('ipsec', 'stop'), $owner('ipsec', 'apply')],
			'openvpn' => ['OpenVPN', 'OpenVPN servers and clients', 'openvpn', $owner('openvpn', 'status'), $owner('openvpn', 'apply'), $owner('openvpn', 'stop'), $owner('openvpn', 'apply', 'force')],
			'ppp' => ['PPP', 'PPPoE, PPTP and L2TP links (mpd5)', 'ppp', $owner('ppp', 'status'), $owner('ppp', 'start'), null, $owner('ppp', 'start')],
			'upnp' => ['UPnP IGD & PCP', 'UPnP daemon (miniupnpd)', 'phrase', $owner('upnp', 'status'), $owner('upnp', 'apply'), $owner('upnp', 'stop'), $owner('upnp', 'apply')],
			'igmpproxy' => ['IGMP Proxy', 'IGMP proxy (igmpproxy)', 'phrase', $owner('igmpproxy', 'status'), $owner('igmpproxy', 'apply'), $owner('igmpproxy', 'stop'), $owner('igmpproxy', 'apply')],
			'snmp' => ['SNMP', 'SNMP daemon (bsnmpd)', 'phrase', $owner('snmp', 'status'), $owner('snmp', 'apply'), $owner('snmp', 'stop'), $owner('snmp', 'apply')],
			'captiveportal' => ['Captive Portal', 'Captive portal listeners', 'phrase', $owner('portal', 'status'), $owner('portal', 'apply'), $owner('portal', 'stop'), $owner('portal', 'apply')],
			'filterlog' => ['Firewall Logs', 'Firewall log collector', 'json-state', $owner('filterlog', 'status'), $owner('filterlog', 'start'), $owner('filterlog', 'stop'), null],
		];
	}

	/** What each phrase owner prints when running and when stopped, and the exit status of its stopped report. */
	private const array PHRASE = [
		'dhcp4' => ['DHCPv4 running with verified LAN binding.', 'DHCPv4 stopped.', 1],
		'kea6' => ['DHCPv6 server running with verified subnets.', 'DHCPv6 server stopped.', 1],
		'resolver' => ['Resolver running.', 'Resolver stopped.', 0],
		'dns-forwarder' => ['DNS Forwarder running.', 'DNS Forwarder stopped.', 0],
		'dpinger' => ['Gateway monitor running.', 'Gateway monitor stopped.', 1],
		'ipsec' => ['IPsec running.', 'IPsec stopped.', 1],
		'upnp' => ['UPnP running.', 'UPnP stopped.', 1],
		'igmpproxy' => ['IGMP proxy running.', 'IGMP proxy stopped.', 1],
		'snmp' => ['SNMP running.', 'SNMP stopped.', 1],
		'captiveportal' => ['Captive portal running.', 'Captive portal stopped.', 1],
	];

	/** @return list<string> every service identifier, in display order */
	public static function ids(): array {
		return array_keys(self::table());
	}

	public static function known(string $id): bool {
		return isset(self::table()[$id]);
	}

	/** @return array{id:string,name:string,description:string,actions:list<string>} */
	public static function describe(string $id): array {
		[$name, $description, , , $start, $stop, $restart] = self::table()[$id] ?? throw new InvalidArgumentException('Unknown service.');
		$offered = array_keys(array_filter(['start' => $start, 'stop' => $stop, 'restart' => $restart ?? ($start !== null && $stop !== null ? [] : null)],
			static fn(?array $argv): bool => $argv !== null));
		return ['id' => $id, 'name' => $name, 'description' => $description, 'actions' => $offered];
	}

	/** @return list<string> the argument vector that reports the state of the service */
	public static function status(string $id): array {
		return (self::table()[$id] ?? throw new InvalidArgumentException('Unknown service.'))[3];
	}

	/**
	 * The command sequence of an action: one vector, or stop then start. Empty when the service does not offer the action.
	 * @return list<list<string>>
	 */
	public static function commands(string $id, string $action): array {
		$row = self::table()[$id] ?? throw new InvalidArgumentException('Unknown service.');
		if (!in_array($action, self::ACTIONS, true)) {
			throw new InvalidArgumentException('Unknown service action.');
		}
		[, , , , $start, $stop, $restart] = $row;
		return match ($action) {
			'start' => $start === null ? [] : [$start],
			'stop' => $stop === null ? [] : [$stop],
			default => $restart !== null ? [$restart] : ($start !== null && $stop !== null ? [$stop, $start] : []),
		};
	}

	/** The normalized state of a service from the output of its status command: running, stopped, disabled, degraded or unavailable. */
	public static function state(string $id, CommandOutput $result): string {
		$output = trim($result->stdout);
		$kind = (self::table()[$id] ?? throw new InvalidArgumentException('Unknown service.'))[2];
		try {
			return match ($kind) {
				'phrase' => match ([$result->exitCode, $output]) {
					[0, self::PHRASE[$id][0]] => 'running',
					[self::PHRASE[$id][2], self::PHRASE[$id][1]] => 'stopped',
					default => 'unavailable',
				},
				'relay' => str_contains($output, 'relay running.') ? 'running' : (str_contains($output, 'relay stopped.') ? 'stopped' : 'unavailable'),
				'rc' => match ($result->exitCode) { 0 => 'running', 1 => 'stopped', default => 'unavailable' },
				'running-json' => self::runningJson($result, $output),
				'json-state' => match ([$result->exitCode, json_decode($output, true, flags: JSON_THROW_ON_ERROR)['state'] ?? null]) {
					[0, 'running'] => 'running',
					[1, 'stopped'] => 'stopped',
					default => 'unavailable',
				},
				'openvpn' => $result->exitCode === 0 ? self::aggregate(self::openVpnStates(self::decode($output))) : 'unavailable',
				'ppp' => $result->exitCode === 0 ? self::aggregate(self::pppStates(self::decode($output))) : 'unavailable',
			};
		} catch (JsonException) {
			return 'unavailable';
		}
	}

	private static function runningJson(CommandOutput $result, string $output): string {
		$data = json_decode($output, true, flags: JSON_THROW_ON_ERROR);
		return match ([$result->exitCode, is_array($data) ? ($data['running'] ?? null) : null]) {
			[0, true] => 'running',
			[1, false] => 'stopped',
			default => 'unavailable',
		};
	}

	private static function decode(string $output): array {
		$data = json_decode($output, true, flags: JSON_THROW_ON_ERROR);
		return is_array($data) ? $data : throw new JsonException('Not an object.');
	}

	/** @return list<bool> */
	private static function openVpnStates(array $report): array {
		$states = [];
		foreach ((array)($report['servers'] ?? []) as $server) {
			$states[] = ($server['running'] ?? false) === true;
		}
		foreach ([...(array)($report['peers'] ?? []), ...(array)($report['clients'] ?? [])] as $instance) {
			$states[] = is_array($instance['link'] ?? null);
		}
		return $states;
	}

	/** @return list<bool> */
	private static function pppStates(array $report): array {
		return array_map(static fn(mixed $link): bool => is_array($link) && ($link['running'] ?? false) === true, (array)($report['links'] ?? []));
	}

	/** @param list<bool> $states one entry per configured instance */
	private static function aggregate(array $states): string {
		return match (true) {
			$states === [] => 'disabled',
			!in_array(false, $states, true) => 'running',
			!in_array(true, $states, true) => 'stopped',
			default => 'degraded',
		};
	}
}
