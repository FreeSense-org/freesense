<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** One network adapter as the system reports it right now. */
final readonly class NicAdapter {
	public function __construct(
		public NicLink $link,
		public NicDriverReadings $driver,
		public int $cpuCount,
		public string $vmGuest,
	) {}

	public function device(): string {
		return $this->link->device;
	}

	/** The saved-settings key, an XML tag name: it never starts with a digit (as the pinned nic_settings_device_id()). */
	public function id(): string {
		$identity = $this->link->mac !== '' ? $this->link->mac : $this->link->device;
		return 'nic_' . strtolower((string)preg_replace('/[^a-z0-9]+/i', '_', trim($identity)));
	}

	public function driverName(): string {
		return $this->driver->tuning->driver !== '' ? $this->driver->tuning->driver : (NicTuningDetector::split($this->link->device)['driver'] ?? '');
	}

	public function capabilities(): AdapterCapabilities {
		return $this->link->adapterCapabilities();
	}

	public function tuning(): DetectedTuning {
		return $this->driver->tuning;
	}

	/** Whether any flag of the setting is enabled now. */
	public function offloadOn(OffloadSetting $setting): bool {
		$enabled = $this->link->enabledFlags();
		$flags = match ($setting) {
			OffloadSetting::Checksum => ['txcsum', 'rxcsum', 'txcsum6', 'rxcsum6'],
			OffloadSetting::Tso => ['tso4', 'tso6'],
			OffloadSetting::Lro => ['lro'],
			OffloadSetting::Vlan => ['vlanhwtag'],
			OffloadSetting::Wol => ['wol_magic'],
			OffloadSetting::Ipsec => ['ipsec'],
		};
		return array_intersect($flags, $enabled) !== [];
	}

	/** @return list<string> */
	public function hints(): array {
		return NicTuningDetector::notes($this->driver->tuning, $this->cpuCount, $this->vmGuest);
	}
}
