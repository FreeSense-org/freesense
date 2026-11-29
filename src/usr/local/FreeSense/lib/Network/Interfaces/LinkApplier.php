<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\System\CommandOutput;

/**
 * Put the saved MAC address, speed/duplex and MTU of an interface on its port, before it gets its addresses (1.2
 * interface_configure). A refused value is reported and never stops the interface from coming up. A removed MAC
 * address or MTU returns to the adapter's own at the next boot.
 */
final readonly class LinkApplier {
	private Closure $command;

	/** @param ?Closure(list<string>): CommandOutput $command */
	public function __construct(?Closure $command = null) {
		$this->command = $command ?? CommandOutput::read(...);
	}

	/**
	 * @param array<string,array<string,mixed>> $devices observed ports
	 * @return list<string> what could not be set
	 */
	public function apply(DOMDocument $doc, string $role, array $devices): array {
		$path = new DOMXPath($doc);
		$element = $path->query('/freesense/interfaces/' . $role)->item(0);
		if (!$element instanceof DOMElement) {
			return [];
		}
		$device = trim((string)$path->evaluate('string(device)', $element)) ?: trim((string)$path->evaluate('string(if)', $element));
		if (!InterfaceBinding::validDevice($device) || !isset($devices[$device])
			|| in_array(trim((string)$path->evaluate('string(ipaddr)', $element)), InterfaceSettings::LATER_TYPES, true)) {
			return [];
		}
		$saved = LinkSettings::saved($element);
		$failed = [];
		$run = function (array $argv, string $what) use (&$failed, $role): void {
			if (($this->command)($argv)->exitCode !== 0) {
				$failed[] = strtoupper($role) . ": the port refused the saved $what.";
			}
		};
		$mac = strtolower($saved['spoofmac']);
		if (preg_match('/\A[0-9a-f]{2}(?::[0-9a-f]{2}){5}\z/D', $mac) === 1 && $mac !== strtolower((string)($devices[$device]['mac'] ?? ''))) {
			$run(['/sbin/ifconfig', $device, 'link', $mac], 'MAC address');
		}
		if (preg_match('/\A([A-Za-z0-9][A-Za-z0-9\/_.+-]{0,31})(?: ([A-Za-z0-9][A-Za-z0-9,_-]{0,63}))?\z/D', $saved['mediaopt'], $media) === 1) {
			$run(['/sbin/ifconfig', $device, 'media', $media[1], ...(isset($media[2]) ? ['mediaopt', $media[2]] : [])], 'speed and duplex');
		}
		$mtu = (int)$saved['mtu'];
		if ($mtu >= 576 && $mtu <= 9000 && $mtu !== (int)($devices[$device]['mtu'] ?? 0)) {
			$parent = LinkSettings::vlanParent($doc, $device);
			if ($parent !== null && isset($devices[$parent]) && (int)($devices[$parent]['mtu'] ?? 0) < $mtu) {
				$run(['/sbin/ifconfig', $parent, 'mtu', (string)$mtu], 'MTU on the parent port');
			}
			$run(['/sbin/ifconfig', $device, 'mtu', (string)$mtu], 'MTU');
		}
		return $failed;
	}
}
