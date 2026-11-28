<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

use InvalidArgumentException;

/** The hardware capability names an adapter reports (txcsum, tso4, jumbomtu, ...). */
final readonly class AdapterCapabilities {
	/** @var array<string,true> */
	private array $caps;

	/** @param list<string> $names */
	public function __construct(array $names) {
		$caps = [];
		foreach ($names as $name) {
			if (!is_string($name) || $name === '') {
				throw new InvalidArgumentException('A capability name must be a non-empty string.');
			}
			$caps[$name] = true;
		}
		$this->caps = $caps;
	}

	/** Accepts a list of names or the pinned name => flag map. */
	public static function fromReported(array $caps): self {
		return new self(array_is_list($caps) ? $caps : array_map('strval', array_keys($caps)));
	}

	public function supports(OffloadSetting $setting): bool {
		foreach ($setting->capabilities() as $cap) {
			if (isset($this->caps[$cap])) {
				return true;
			}
		}
		return false;
	}

	public function jumbo(): bool {
		return isset($this->caps['jumbomtu']);
	}
}
