<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** Profile default, imported checksum default, per-adapter override and the virtual-adapter checksum guard. */
final readonly class EffectiveSettingsResolver {
	/** Drivers whose checksum offload stays off unless the adapter turns it on itself (FreeBSD PR 165059). */
	public function checksumGuarded(string $device): bool {
		return stripos($device, 'vtnet') === 0 || stripos($device, 'ena') === 0;
	}

	public function resolve(string $device, NicProfile $profile, bool $checksumDefaultOff, AdapterSettings $saved): EffectiveSettings {
		$result = $profile->offloads();
		if ($checksumDefaultOff) {
			$result['checksum'] = 'off';
		}
		foreach (array_keys($result) as $setting) {
			$override = $saved->offloads[$setting] ?? 'inherit';
			if ($override !== 'inherit') {
				$result[$setting] = $override;
			}
		}
		if ($this->checksumGuarded($device) && ($saved->offloads['checksum'] ?? 'inherit') !== 'on') {
			$result['checksum'] = 'off';
		}
		return new EffectiveSettings($profile, $result);
	}
}
