<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Hardware;

use FreeSense\System\Native\SystemFacts;
use InvalidArgumentException;
use RuntimeException;

/**
 * The temperature sensors the kernel exposes, for the thermal dashboard widget and the System widget (the pinned
 * thermal_sensors widget): per-core `dev.cpu.N.temperature` (coretemp, amdtemp), ACPI thermal zones
 * `hw.acpi.thermal.tzN.temperature` and the PCH sensor `dev.pchtherm.N.temperature`. A sensor the machine lacks is absent;
 * a machine without any (most virtual machines) gives an empty list.
 */
final readonly class ThermalSensors {
	/** @var array<string,array{0:string,1:string}> sysctl tree => [kind, name pattern] */
	private const array TREES = [
		'dev.cpu' => ['core', '/\Adev\.cpu\.([0-9]{1,3})\.temperature\z/D'],
		'hw.acpi.thermal' => ['zone', '/\Ahw\.acpi\.thermal\.tz([0-9]{1,3})\.temperature\z/D'],
		'dev.pchtherm' => ['pch', '/\Adev\.pchtherm\.([0-9]{1,3})\.temperature\z/D'],
	];

	public function __construct(private SystemFacts $facts) {}

	/** Degrees Celsius from a kernel reading: deci-Kelvin as an integer, or text such as `52.0C`. Null when unreadable. */
	public static function celsius(int|string|array $raw): ?float {
		if (is_array($raw)) {
			return null;
		}
		if (is_int($raw) || preg_match('/\A[0-9]{3,5}\z/D', trim($raw)) === 1) {
			$tenths = (int)$raw;
			// Deci-Kelvin: zero Celsius is 2731 (0.1 K units), anything below 1000 is not a plausible reading.
			return $tenths >= 1000 && $tenths <= 6000 ? round(($tenths - 2731.5) / 10, 1) : null;
		}
		return preg_match('/\A(-?[0-9]{1,3}(?:\.[0-9]{1,2})?)\s*C\z/D', trim($raw), $match) === 1 ? (float)$match[1] : null;
	}

	/** @return list<array{id:string,kind:string,label:string,celsius:float}> */
	public function read(): array {
		$sensors = [];
		foreach (self::TREES as $prefix => [$kind, $pattern]) {
			try {
				$values = $this->facts->sysctlTree($prefix);
			} catch (RuntimeException|InvalidArgumentException) {
				continue;
			}
			foreach ($values as $name => $raw) {
				if (preg_match($pattern, (string)$name, $match) !== 1 || ($celsius = self::celsius($raw)) === null) {
					continue;
				}
				$sensors[] = ['id' => "$kind$match[1]", 'kind' => $kind, 'label' => match ($kind) {
					'core' => 'CPU core ' . $match[1], 'zone' => 'Thermal zone ' . $match[1], default => 'PCH ' . $match[1],
				}, 'celsius' => $celsius];
			}
		}
		usort($sensors, static fn(array $a, array $b): int => [$a['kind'], (int)substr($a['id'], strlen($a['kind']))]
			<=> [$b['kind'], (int)substr($b['id'], strlen($b['kind']))]);
		return $sensors;
	}

	/** The hottest sensor, or null. */
	public function hottest(): ?float {
		$all = array_column($this->read(), 'celsius');
		return $all === [] ? null : max($all);
	}
}
