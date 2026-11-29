<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * Which interface devices ALTQ can shape. The drivers of FreeBSD that support ALTQ (altq(4); every iflib driver does when
 * ALTQ is in the kernel, as ours is), VLANs, PPP and tunnel devices. Hyper-V (hn) and VirtIO (vtnet) need the ALTQ loader
 * setting of System > Advanced > Networking (`system/hn_altq_enable`), as 1.2.
 */
final class AltqCapability {
	private const array DRIVERS = ['ae', 'age', 'alc', 'ale', 'an', 'aue', 'ax', 'axe', 'bce', 'bfe', 'bge', 'bnxt', 'bridge', 'bxe',
		'cas', 'cpsw', 'dc', 'de', 'ed', 'em', 'ep', 'epair', 'et', 'fxp', 'gem', 'hme', 'iavf', 'ice', 'igb', 'igc', 'ix', 'ixl', 'ixv',
		'jme', 'l2tp', 'le', 'lem', 'msk', 'mxge', 'my', 'ndis', 'nfe', 'ng', 'nge', 'npe', 'nve', 'ql', 'ovpnc', 'ovpns', 'ppp', 'pppoe',
		'pptp', 're', 'rl', 'sf', 'sge', 'sis', 'sk', 'ste', 'stge', 'ti', 'tun', 'txp', 'udav', 'ural', 'vge', 'vlan', 'vmx', 'vr', 'vte', 'xl'];
	private const array OPTIONAL = ['hn', 'vtnet'];

	public static function capable(string $device, bool $hypervisorAltq): bool {
		if (str_contains($device, '.') || str_contains($device, '_wlan')) return true;
		$family = preg_replace('/[0-9]+\z/', '', $device);
		return in_array($family, self::OPTIONAL, true) ? $hypervisorAltq : in_array($family, self::DRIVERS, true);
	}

	public static function hypervisorAltq(DOMDocument $document): bool {
		return (new DOMXPath($document))->query('/*/system/hn_altq_enable')->length > 0;
	}

	/** The device of an assigned, enabled role, or null. */
	public static function device(DOMDocument $document, string $role): ?string {
		try {
			return InterfaceBinding::forRole($document, $role)->device;
		} catch (InvalidArgumentException | \DomainException) {
			return null;
		}
	}
}
