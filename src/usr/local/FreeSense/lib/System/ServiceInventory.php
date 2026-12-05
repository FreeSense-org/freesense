<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use Closure;
use FreeSense\Http\Packages\PackageServiceStatus;
use InvalidArgumentException;
use JsonException;
use RuntimeException;

/** Observe shipped service owners and expose only their normalized status. */
final readonly class ServiceInventory {
	private ?Closure $read;

	public function __construct(?Closure $read = null) {
		$this->read = $read ?? (PHP_OS === 'FreeBSD' ? CommandOutput::read(...) : null);
	}

	public function snapshot(array $packages = []): array {
		$rows = [];
		foreach (ServiceCatalog::ids() as $id) {
			$service = ServiceCatalog::describe($id);
			$rows[] = $service + ['state' => $this->observe($id)];
		}
		foreach ($packages as $package) {
			if ($package->serviceLabel === null) {
				continue;
			}
			$state = 'unavailable';
			try {
				$provider = $package->provider();
				if ($provider instanceof PackageServiceStatus) {
					$observed = $provider->serviceState();
					if (in_array($observed, ['running', 'stopped', 'disabled', 'degraded'], true)) {
						$state = $observed;
					}
				}
			} catch (RuntimeException|JsonException|InvalidArgumentException) {
				// Package state is optional and must not obscure System services.
			}
			$rows[] = ['id' => 'package-' . $package->id, 'name' => $package->menuTitle ?? $package->title,
				'description' => $package->serviceLabel, 'actions' => [], 'state' => $state];
		}
		return $rows;
	}

	/** The state of one catalogued service as its owner reports it; an owner that cannot be asked is unavailable. */
	public function observe(string $id): string {
		if ($this->read === null) {
			return 'unavailable';
		}
		try {
			return ServiceCatalog::state($id, ($this->read)(['/usr/bin/timeout', '-s', 'KILL', '2', ...ServiceCatalog::status($id)], 65536));
		} catch (RuntimeException|JsonException) {
			// An unavailable owner should not obscure the other service rows.
			return 'unavailable';
		}
	}
}
