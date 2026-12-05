<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use Closure;
use DOMDocument;
use FreeSense\Network\Wireless\WirelessSettings;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;
use Throwable;

/**
 * Interfaces > Wireless: `wireless/clone` entries with if (the wireless adapter), mode (bss, adhoc or hostap), descr and cloneif
 * (`<adapter>_wlan<N>`), the net80211 clone the interface is assigned to. The adapter itself has no network interface of its own
 * (the kernel lists it in `net.wlan.devices`), so a unit waits for it by that list, not by the observed devices. The settings of
 * the network (SSID, channel, WPA, ...) belong to the assigned interface (WirelessSettings); the mode lives here and the
 * interface page changes it through this record.
 */
final readonly class WirelessKind implements DeviceKind {
	/** @var Closure(): array<string,string> adapter => its label, as net.wlan.devices lists it */
	private Closure $adapters;

	/** @param ?Closure(): array<string,string> $adapters */
	public function __construct(?Closure $adapters = null) {
		$this->adapters = $adapters ?? self::kernelAdapters(...);
	}

	/** @return array<string,string> */
	public static function kernelAdapters(): array {
		if (PHP_OS !== 'FreeBSD') {
			return [];
		}
		$read = static function (string $name): string {
			try {
				return trim(CommandOutput::read(['/sbin/sysctl', '-n', $name], 4096)->stdout);
			} catch (Throwable) {
				return '';
			}
		};
		$adapters = [];
		foreach (preg_split('/\s+/', $read('net.wlan.devices'), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $port) {
			if (preg_match('/\A([a-z]+)([0-9]+)\z/', $port, $match) !== 1) {
				continue;
			}
			$description = $read("dev.{$match[1]}.{$match[2]}.%desc");
			$adapters[$port] = $description === '' ? $port : "$port ( $description )";
		}
		return $adapters;
	}

	/** Adapters the operator can build a clone on: the kernel's list, and observed ports that report themselves as 802.11. @return array<string,string> */
	public function adapters(array $observed): array {
		$adapters = ($this->adapters)();
		foreach ($observed as $name => $device) {
			$name = (string)$name;
			if (!isset($adapters[$name]) && !str_contains($name, '_wlan') && preg_match('/\Awlan[0-9]/', $name) !== 1
				&& (isset($device['ssid']) || str_starts_with((string)($device['media'] ?? ''), 'IEEE 802.11'))) {
				$adapters[$name] = $name;
			}
		}
		ksort($adapters, SORT_NATURAL);
		return $adapters;
	}

	public function key(): string {
		return 'wireless';
	}

	public function path(): array {
		return ['wireless', 'clone'];
	}

	public function names(array $record): array {
		return [(string)($record['cloneif'] ?? '')];
	}

	public function parents(array $record, DOMDocument $doc): array {
		return [(string)($record['if'] ?? '')];
	}

	public function label(string $name, array $record): string {
		$descr = (string)($record['descr'] ?? '');
		return 'Wireless ' . (WirelessSettings::MODES[$record['mode'] ?? ''] ?? '?') . ' on ' . ($record['if'] ?? '?') . ($descr === '' ? '' : " ($descr)");
	}

	public function record(array $values, ?array $previous, array $others, DOMDocument $doc, array $observed): array {
		$parent = DeviceFields::text($values, 'if');
		if (!isset($this->adapters($observed)[$parent])) {
			throw new InvalidField('if', 'Interface supplied as parent is invalid.');
		}
		$mode = DeviceFields::choice($values, 'mode', array_keys(WirelessSettings::MODES), 'The selected mode is invalid.');
		$name = $previous !== null && ($previous['if'] ?? '') === $parent ? (string)($previous['cloneif'] ?? '') : '';
		if ($previous !== null && ($previous['cloneif'] ?? '') !== '') {
			$assigned = array_filter(DeviceCatalog::usage($doc, (string)$previous['cloneif'], [(string)$previous['cloneif']]),
				static fn(string $use): bool => str_starts_with($use, 'interface '));
			if ($assigned !== [] && ($previous['if'] ?? '') !== $parent) {
				throw new InvalidField('if', 'This wireless clone cannot be modified because it is still assigned as an interface.');
			}
			if ($assigned !== [] && ($previous['mode'] ?? '') !== $mode) {
				throw new InvalidField('mode', 'Use the configuration page for the assigned interface to change the mode.');
			}
		}
		if ($name === '') {
			$name = DeviceFields::nextName($parent . '_wlan', [...array_map(static fn(array $other): string => (string)($other['cloneif'] ?? ''), $others), ...array_keys($observed)]);
		}
		if (strlen($name) > DeviceFields::NAME_MAX) {
			throw new InvalidField('if', "The interface name $name is longer than " . DeviceFields::NAME_MAX . ' characters.');
		}
		return ['if' => $parent, 'mode' => $mode, 'descr' => DeviceFields::text($values, 'descr'), 'cloneif' => $name];
	}

	public function titles(): array {
		return ['Wireless Interfaces', 'Wireless Interface'];
	}

	public function schemaFields(?DOMDocument $doc = null): array {
		return ['if' => DeviceFields::line('Parent Interface', 32), 'mode' => DeviceFields::options('Mode', WirelessSettings::MODES), 'descr' => DeviceFields::description()];
	}

	public function choices(?array $previous, DOMDocument $doc, array $observed): array {
		$adapters = $this->adapters($observed);
		return ['if' => $adapters === [] ? [['', 'None available']] : DeviceFields::pairs($adapters), 'mode' => DeviceFields::pairs(WirelessSettings::MODES)];
	}

	public function values(?array $record): array {
		return ['if' => $record['if'] ?? '', 'mode' => ($record['mode'] ?? '') ?: 'bss', 'descr' => $record['descr'] ?? ''];
	}

	public function columns(): array {
		return ['Interface', 'Mode', 'Description'];
	}

	public function cells(array $record, DOMDocument $doc): array {
		return [$record['cloneif'] ?? '', WirelessSettings::MODES[$record['mode'] ?? ''] ?? '', $record['descr'] ?? ''];
	}

	public function units(array $record, DOMDocument $doc, array $observed): array {
		$name = (string)($record['cloneif'] ?? '');
		$parent = (string)($record['if'] ?? '');
		if (!isset($this->adapters($observed)[$parent])) {
			return [new DeviceUnit($name, [], null, pending: "The wireless adapter $parent is not present.")];
		}
		$create = ['wlan', 'create', 'wlandev', $parent];
		if (in_array($record['mode'] ?? '', ['hostap', 'adhoc'], true)) {
			array_push($create, 'wlanmode', $record['mode']);
		}
		return [new DeviceUnit($name, [], [DeviceUnit::ifconfig(...[...$create, 'bssid', 'name', $name])])];
	}
}
