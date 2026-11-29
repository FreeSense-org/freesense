<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;

/**
 * Services > DHCP Relay and DHCPv6 Relay as pinned services_dhcp_relay.inc: /freesense/dhcrelay or /freesense/dhcrelay6 with
 * enable, interface (comma list of roles), agentoption, server (comma list) and carpstatusvip. 2.0 has no CARP addresses yet, so
 * the CARP Status VIP offers "none" and keeps a saved value (the pinned code then assumes MASTER when the state is unknown).
 */
final class RelaySettings {
	public const int MAX_SERVERS = 16;

	public static function section(int $family): string {
		return $family === 6 ? 'dhcrelay6' : 'dhcrelay';
	}

	private static function record(DOMDocument $doc, int $family): ?DOMElement {
		$node = (new DOMXPath($doc))->query('/freesense/' . self::section($family))->item(0);
		return $node instanceof DOMElement ? $node : null;
	}

	/** Downstream choices: enabled interfaces with an address of the family, no tunnels (pinned dhcp_relay_interface_list()). */
	public static function interfaces(DOMDocument $doc, int $family): array {
		$result = [];
		foreach (InterfaceBinding::selectableBindings($doc) as $role => $binding) {
			$value = (string)$binding->field($family === 6 ? 'ipaddrv6' : 'ipaddr');
			$literal = IpLiteral::parse($value);
			$has = $literal?->version() === $family || ($family === 4 ? in_array($value, ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'], true)
				: in_array($value, ['dhcp6', 'slaac', 'track6', '6rd', '6to4'], true));
			if ($has && !preg_match('/\A(?:ovpn|ipsec|gif|gre|enc|lo)/', $binding->device)) {
				$result[$role] = ($binding->field('descr') ?: strtoupper($role)) . ' (' . $binding->device . ')';
			}
		}
		return $result;
	}

	public static function carpChoices(DOMDocument $doc, int $family): array {
		$saved = self::read($doc, $family)['carpStatusVip'];
		$carp = [];
		foreach (\FreeSense\Network\VirtualIp\VirtualIps::entries($doc) as $row) {
			if (($row['mode'] ?? '') === 'carp' && str_contains($row['address'], ':') === ($family === 6)) {
				$carp[] = '_vip' . $row['id'];
			}
		}
		return array_values(array_unique(['none', ...$carp, $saved]));
	}

	public static function read(DOMDocument $doc, int $family): array {
		$record = self::record($doc, $family);
		$text = static fn(string $name): ?string => $record === null ? null : Dhcp6Fields::scalar($record, $name);
		$split = static fn(?string $value): array => array_values(array_filter(array_map('trim', explode(',', (string)$value)), static fn(string $item): bool => $item !== ''));
		$values = ['enabled' => $text('enable') !== null, 'interfaces' => $split($text('interface')),
			'agentOption' => $text('agentoption') !== null, 'servers' => $split($text('server')),
			'carpStatusVip' => ($text('carpstatusvip') ?? '') === '' ? 'none' : $text('carpstatusvip')];
		return $values + ['serverEnabled' => ServerRelayExclusion::serverEnabled($doc, $family),
			'revision' => hash('sha256', json_encode([$record === null ? '' : $doc->saveXML($record), self::interfaces($doc, $family),
				ServerRelayExclusion::serverEnabled($doc, $family)], JSON_THROW_ON_ERROR))];
	}

	public static function replace(DOMDocument $doc, int $family, array $values): array {
		$before = self::read($doc, $family);
		if (!hash_equals($before['revision'], $values['revision'])) {
			throw new DomainException('The relay settings changed. Refresh before saving.');
		}
		$values = self::validate($doc, $family, $values);
		$record = self::record($doc, $family) ?? $doc->documentElement->appendChild($doc->createElement(self::section($family)));
		$edit = new XmlEdit($record);
		$edit->flag('enable', $values['enabled']);
		$edit->text('interface', $values['interfaces'] === [] ? null : implode(',', $values['interfaces']));
		$edit->flag('agentoption', $values['agentOption']);
		$edit->text('server', implode(',', $values['servers']));
		$edit->text('carpstatusvip', $values['carpStatusVip']);
		return self::read($doc, $family);
	}

	public static function validate(DOMDocument $doc, int $family, array $values): array {
		$offered = self::interfaces($doc, $family);
		$saved = self::read($doc, $family)['interfaces'];
		foreach ($values['interfaces'] as $role) {
			// A saved role that lost its address stays selectable for disabling; a new one must be offered.
			if (!is_string($role) || (!isset($offered[$role]) && !in_array($role, $saved, true))) {
				throw new InvalidField('interfaces', sprintf('%s is not an interface the relay can use.', is_string($role) ? $role : '?'));
			}
		}
		if (count($values['interfaces']) !== count(array_unique($values['interfaces']))) {
			throw new InvalidField('interfaces', 'Choose each downstream interface once.');
		}
		$servers = [];
		foreach ($values['servers'] as $server) {
			$ip = is_string($server) ? IpLiteral::parse($server) : null;
			if ($ip?->version() !== $family || $ip->prefix !== null) {
				throw new InvalidField('servers', $family === 6 ? sprintf('Upstream Server IP address %s is not a valid IPv6 address.', (string)$server)
					: sprintf('Upstream Server address %s is not a valid IPv4 address.', (string)$server));
			}
			$servers[] = $ip->selector();
		}
		if (count($servers) !== count(array_unique($servers)) || count($servers) > self::MAX_SERVERS) {
			throw new InvalidField('servers', 'Enter up to sixteen distinct upstream servers.');
		}
		if (!in_array($values['carpStatusVip'], self::carpChoices($doc, $family), true)) {
			throw new InvalidField('carpStatusVip', 'A valid CARP Status VIP must be selected.');
		}
		if ($values['enabled']) {
			if ($values['interfaces'] === []) {
				throw new InvalidField('interfaces', 'The field Interface is required.');
			}
			if ($servers === []) {
				throw new InvalidField('servers', 'At least one Upstream Server must be specified.');
			}
			ServerRelayExclusion::requireNoServer($doc, $family);
		}
		return ['servers' => $servers] + $values;
	}
}
