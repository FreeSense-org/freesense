<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use DomainException;

final class ListenerAddresses {
	/** Each configured address must be usable and belong to exactly the selected live device. */
	public static function requireReady(InterfaceSnapshot $snapshot, array $bindings, string $service): void {
		foreach ($bindings as $row) {
			$device = $row['device'];
			InterfaceBinding::requireLinkFlags($snapshot->devices, $device);
			$address = inet_pton($row['address']);
			if ($address === false) throw new DomainException("An approved $service listener must have a numeric address.");
			$family = strlen($address) === 4 ? 'inet' : 'inet6';
			$owners = [];
			foreach ($snapshot->devices as $name => $link) {
				foreach ($link[$family] as $entry) {
					if (inet_pton($entry['address']) !== $address) continue;
					if (array_intersect($entry['flags'] ?? [], ['duplicated','tentative','detached','deprecated'])) {
						throw new DomainException("An approved $service listener address is not ready.");
					}
					$owners[] = $name;
				}
			}
			if ($owners !== [$device] || ($snapshot->devices[$device]['status'] ?? 'active') !== 'active') {
				throw new DomainException("The approved $service address must be active on its exact device.");
			}
		}
	}
}
