<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Validation\InvalidField;

/**
 * The single owner of the pinned rule that a DHCP server and a DHCP relay of the same family never run together
 * (dhcp_relay_dhcpd_enabled(), dhcp6_server_relay_enabled()): the relay cannot be enabled while the server is enabled on any
 * enabled interface, and the server cannot be enabled while the relay is enabled. Every writer and the services call it.
 */
final class ServerRelayExclusion {
	public static function serverEnabled(DOMDocument $doc, int $family): bool {
		$path = new DOMXPath($doc);
		foreach ($path->query('/freesense/' . ($family === 6 ? 'dhcpdv6' : 'dhcpd') . '/*') as $record) {
			if (!$record instanceof DOMElement || $path->query('enable', $record)->length === 0) {
				continue;
			}
			$interface = $path->query('/freesense/interfaces/' . $record->tagName)->item(0);
			if ($interface !== null && $path->query('enable', $interface)->length > 0) {
				return true;
			}
		}
		return false;
	}

	public static function relayEnabled(DOMDocument $doc, int $family): bool {
		$path = new DOMXPath($doc);
		$section = $family === 6 ? 'dhcrelay6' : 'dhcrelay';
		return $path->query("/freesense/$section/enable")->length > 0 && trim($path->evaluate("string(/freesense/$section/interface)")) !== '';
	}

	/** Called by a server writer before it enables the server. */
	public static function requireNoRelay(DOMDocument $doc, int $family, string $field = 'enabled'): void {
		if (self::relayEnabled($doc, $family)) {
			throw new InvalidField($field, $family === 6
				? 'DHCPv6 Relay is currently enabled. DHCPv6 Server cannot be enabled while the DHCPv6 Relay is enabled on any interface.'
				: 'DHCP Relay is currently enabled. DHCP Server cannot be enabled while the DHCP Relay is enabled on any interface.');
		}
	}

	/** Called by the relay writer before it enables the relay. */
	public static function requireNoServer(DOMDocument $doc, int $family, string $field = 'enabled'): void {
		if (self::serverEnabled($doc, $family)) {
			throw new InvalidField($field, $family === 6
				? 'DHCPv6 Relay cannot be enabled while the DHCPv6 Server is enabled on any interface.'
				: 'DHCP Relay cannot be enabled while DHCP Server is enabled on any interface.');
		}
	}
}
