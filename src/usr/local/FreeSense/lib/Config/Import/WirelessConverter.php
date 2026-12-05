<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use DOMXPath;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Devices\WirelessKind;
use FreeSense\Network\Wireless\WirelessSettings;
use FreeSense\Validation\InvalidField;

/**
 * The wireless part of the interfaces: the network settings below `interfaces/<role>/wireless` are checked by the owner of
 * their rules (WirelessSettings) and kept in the 1.2 shape; the common settings a radio persisted (`wireless/interfaces/<radio>`)
 * are carried over; an interface on a wireless adapter itself (1.2 cloned `<adapter>_wlan0` for it at start) gets that clone.
 * The clones themselves are DeviceConverter's (`wireless/clone`).
 */
final class WirelessConverter implements SectionConverter {
	public function sections(): array {
		return [];
	}

	public function convert(ImportContext $context): void {
		$this->persisted($context);
		$kind = new WirelessKind();
		$path = new DOMXPath($context->target);
		foreach ($path->query('/freesense/interfaces/*[wireless]') as $interface) {
			if (!$interface instanceof DOMElement) {
				continue;
			}
			$name = $context->interfaceName($interface->tagName);
			$device = WirelessSettings::deviceOf($interface);
			if ($device !== '' && !str_contains($device, '_wlan') && !$context->providesDevice($device)) {
				$device = $this->cloneOf($context, $kind, $interface, $device, $name);
			}
			try {
				$values = WirelessSettings::effective($context->target, $interface);
				foreach (array_keys(WirelessSettings::SECRETS) as $secret) {
					$values[$secret] = (string)$values[$secret];
				}
				WirelessSettings::validate($context->target, $values, $values);
			} catch (InvalidField $error) {
				$context->unsupported("$name: the wireless settings are not applied: " . $error->getMessage());
				$wireless = WirelessSettings::child($interface, 'wireless');
				$wireless?->parentNode->removeChild($wireless);
			}
		}
	}

	/** 1.2 kept the common settings of a radio under `wireless/interfaces/<radio>`; the entry is a plain record of shared values. */
	private function persisted(ImportContext $context): void {
		$radios = $context->section('wireless/interfaces');
		if ($radios === null) {
			return;
		}
		foreach (ImportContext::children($radios) as $radio) {
			if (preg_match('/\A[a-z][a-z0-9_]{0,31}\z/', $radio->tagName) !== 1) {
				continue;
			}
			$section = $context->targetSection('wireless');
			$container = ImportContext::children($section, 'interfaces')[0] ?? $context->element($section, 'interfaces');
			$stored = $context->element($container, $radio->tagName);
			foreach (WirelessSettings::SHARED as $field) {
				$value = ImportContext::text($radio, $field);
				if ($value !== '') {
					$context->element($stored, $field, $value);
				}
			}
		}
	}

	/** The clone 1.2 built for an interface assigned to the adapter itself: `<adapter>_wlan0` in the mode of the interface. */
	private function cloneOf(ImportContext $context, WirelessKind $kind, DOMElement $interface, string $device, string $name): string {
		$mode = WirelessSettings::text(WirelessSettings::child($interface, 'wireless'), 'mode');
		$record = ['if' => $device, 'cloneif' => "{$device}_wlan0", 'mode' => in_array($mode, array_keys(WirelessSettings::MODES), true) ? $mode : 'bss',
			'descr' => ''];
		$existing = array_filter(DeviceCatalog::records($context->target, $kind), static fn(array $clone): bool => ($clone['cloneif'] ?? '') === $record['cloneif']);
		if ($existing === []) {
			DeviceCatalog::put($context->target, $kind, null, $record);
			$context->note("$name used the wireless adapter $device directly; it now uses the clone {$record['cloneif']}, as 1.2 built it at start.");
		}
		$context->provideDevice($record['cloneif']);
		foreach ($interface->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === 'if') {
				$child->textContent = $record['cloneif'];
			}
		}
		return $record['cloneif'];
	}
}
