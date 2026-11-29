<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\Ppp\PppLink;
use InvalidArgumentException;

/**
 * Which DHCP client may install the IPv4 default route, as 1.2 gave it to the default gateway's interface only: the WAN when
 * it has a gateway of its own; otherwise the first DHCP interface, unless a default gateway is selected. Every other DHCP
 * client takes its address only (SECONDARY_SCRIPT), so a lease that arrives first cannot take the route from the WAN.
 */
final class DhcpDefaultRoute {
	public const string SECONDARY_SCRIPT = '/usr/local/libexec/freesense-dhclient-script';

	/** The role whose gateway is the default route when nothing is selected, or null. */
	private static function natural(DOMDocument $doc): ?string {
		try {
			$bindings = InterfaceBinding::selectableBindings($doc);
		} catch (InvalidArgumentException) {
			return null;
		}
		$wan = $bindings['wan'] ?? null;
		if ($wan !== null) {
			$mode = trim($wan->field('ipaddr') ?? '');
			if ($mode === 'dhcp' || in_array($mode, PppLink::MODES, true) || trim($wan->field('upstream4') ?? '') !== ''
				|| trim($wan->field('gateway') ?? '') !== '') {
				return 'wan';
			}
		}
		foreach ($bindings as $role => $binding) {
			if (trim($binding->field('ipaddr') ?? '') === 'dhcp') {
				return $role;
			}
		}
		return null;
	}

	/** Whether the client of this DHCP interface installs the default route. */
	public static function owns(DOMDocument $doc, string $role): bool {
		if (self::natural($doc) !== $role) {
			return false;
		}
		// A selected default gateway owns the route (a DHCP WAN refuses a selection, WanAddress).
		return $role === 'wan' || DefaultGatewaySelection::read($doc)['defaultgw4'] === '';
	}

	/** Whether a DHCP client owns the default route, so that no other default gateway can be selected. */
	public static function dhcpOwns(DOMDocument $doc): bool {
		if ((new DOMXPath($doc))->query('/freesense/interfaces/wan/upstream4[normalize-space(.)="dhcp"]')->length > 0) {
			return true;
		}
		$role = self::natural($doc);
		return $role !== null && trim((new DOMXPath($doc))->evaluate("string(/freesense/interfaces/$role/ipaddr)")) === 'dhcp';
	}
}
