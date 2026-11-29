<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use DOMDocument;

/** The decisions of the freesense-devices command that need no kernel. */
final class DeviceCommand {
	/**
	 * Whether an address on this device can change what a tunnel is sent from. A tunnel's own inner addresses cannot, which also
	 * keeps a tunnel that is being built from calling for itself again.
	 */
	public static function follows(DOMDocument $doc, string $device): bool {
		$tunnels = [];
		foreach ([new GifKind(), new GreKind(), new VxlanKind()] as $kind) {
			foreach (DeviceCatalog::records($doc, $kind) as $record) {
				array_push($tunnels, ...$kind->names($record));
			}
		}
		return $tunnels !== [] && !in_array($device, $tunnels, true);
	}

	/** @param array{pending: array<string,string>, failed: list<string>} $result what was refused, one sentence per device */
	public static function report(array $result): string {
		return substr(implode(' ', array_map(static fn(string $name): string => "$name: " . ($result['pending'][$name] ?? 'refused.'),
			$result['failed'])), 0, 4000);
	}
}
