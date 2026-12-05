<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Devices\DeviceKind;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\InvalidField;

/**
 * Virtual interface devices (VLAN, QinQ, ...). 2.0 stores the 1.2 element shape, so each entry is checked by the owner of its
 * kind and written back; an entry the kernel could not build as saved is reported. The hardware is not known while
 * importing: ports named by the configuration are taken to exist, and interfaces on a missing one wait for it.
 */
final class DeviceConverter implements SectionConverter {
	public function sections(): array {
		return array_values(array_unique(array_map(static fn(DeviceKind $kind): string => $kind->path()[0], array_values(DeviceCatalog::kinds()))));
	}

	public function convert(ImportContext $context): void {
		$observed = $this->ports($context);
		foreach (DeviceCatalog::kinds() as $kind) {
			[$section, $entry] = $kind->path();
			$accepted = [];
			foreach ($context->entries("$section/$entry") as $element) {
				if (ImportContext::children($element) !== []) {
					$this->entry($context, $kind, $element, $accepted, $observed);
				}
			}
		}
	}

	/** @param list<array<string,string>> $accepted records of this kind written so far */
	private function entry(ImportContext $context, DeviceKind $kind, DOMElement $element, array &$accepted, array $observed): void {
		$source = DeviceCatalog::fields($element);
		$title = $kind->titles()[1];
		$shown = $kind->names($source)[0] ?? '?';
		if ($kind->key() === 'gif' && ($source['ipaddr'] ?? '') !== '') {
			$context->unsupported("$title $shown is not created: it is sent from the additional address {$source['ipaddr']} given with its parent.");
			return;
		}
		try {
			$record = $kind->record($kind->values($source), null, $accepted, $context->target, $observed);
			// An existing device name (older naming schemes, or the unit number) stays, so assignments keep matching.
			foreach (['vlanif', 'laggif', 'bridgeif', 'gifif', 'greif', 'vxlanif', 'cloneif', 'mac'] as $name) {
				if (($source[$name] ?? '') !== '' && isset($record[$name])) {
					$record[$name] = $source[$name];
				}
			}
			foreach ($kind->names($record) as $device) {
				if (!InterfaceBinding::validDevice($device) || strlen($device) > 15) {
					throw new InvalidField('if', "The device name $device cannot be used.");
				}
			}
		} catch (InvalidField $error) {
			$context->unsupported("$title $shown is not created: " . $error->getMessage());
			return;
		}
		$dropped = array_filter(array_diff_key($source, $record), static fn(string $value): bool => $value !== '');
		if ($dropped !== []) {
			$context->note("$title settings without effect are not carried over: " . implode(', ', array_keys($dropped)) . '.');
		}
		DeviceCatalog::put($context->target, $kind, null, $record);
		$accepted[] = $record;
		foreach ($kind->names($record) as $device) {
			$context->provideDevice($device);
		}
	}

	/** Every port the device entries name that no entry creates, as an observed Ethernet port. */
	private function ports(ImportContext $context): array {
		$ports = [];
		foreach (['vlans/vlan' => 'if', 'qinqs/qinqentry' => 'if', 'laggs/lagg' => 'members', 'wireless/clone' => 'if'] as $path => $field) {
			foreach ($context->entries($path) as $element) {
				foreach (explode(',', ImportContext::text($element, $field)) as $name) {
					if (preg_match('/\A[a-z][a-z0-9_]*[0-9]\z/', $name = trim($name)) === 1) {
						// The parent of a wireless clone is a wireless adapter, which the kind only accepts as one.
						$ports[$name] = ['mac' => '00:00:00:00:00:00', 'flags' => ['UP']] + ($path === 'wireless/clone' ? ['media' => 'IEEE 802.11 Wireless Ethernet'] : []);
					}
				}
			}
		}
		return $ports;
	}
}
