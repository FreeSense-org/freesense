<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Network\Nic;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceAssignment;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use DOMDocument;
use DOMElement;
use SplFileObject;

/* Assemble read-only status from a validated 1.2 configuration document and FreeBSD observations. */
final class NicStatusFactory {
	public static function fromDocument(DOMDocument $doc, ?SnapshotCollector $collector = null): NicStatus {
		$xpath = new \DOMXPath($doc);
		$gateways = [];
		foreach ($xpath->query('/freesense/gateways/gateway_item') as $node) {
			$fields = self::fields($node);
			if (isset($fields['name'], $fields['gateway'])) {
				$gateways[$fields['name']] = $fields['gateway'];
			}
		}
		$assignments = [];
		$routes = [];
		foreach ($xpath->query('/freesense/interfaces/*') as $node) {
			$fields = self::fields($node);
			if (!isset($fields['enable'])) {
				continue;
			}
			$name = $node->tagName;
			$fields['descr'] = strtoupper($fields['descr'] ?? $name);
			$device = $fields['device'] ?? $fields['if'] ?? '';
			$assignments[$name] = InterfaceAssignment::fromConfig($name, $fields, $device);
			foreach (['ipv4' => 'gateway', 'ipv6' => 'gatewayv6'] as $family => $key) {
				$address = $gateways[$fields[$key] ?? ''] ?? '';
				$valid = filter_var($address, FILTER_VALIDATE_IP, $family === 'ipv4' ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6);
				$routes[$name][$family] = $valid === false ? '' : $valid;
			}
		}
		$probes = new FreeBsdNicQueries();
		$metadata = static function (array $selected, InterfaceSnapshot $snapshot) use ($routes, $probes): array {
			$stats = $probes->interfaceTraffic();
			$prefixes = [];
			$hardware = [];
			foreach ($selected as $assignment) {
				foreach ([$assignment->device, $assignment->port] as $device) {
					if (!isset($snapshot->devices[$device])) {
						continue;
					}
					$adapter = $probes->adapter($device);
					if ($adapter !== null) {
						$hardware[$device] = $adapter->hardware;
					}
					$mac = $snapshot->devices[$device]['mac'] ?? null;
					if ($mac !== null) {
						$prefixes[strtoupper(substr(str_replace(':', '', $mac), 0, 6))] = true;
					}
				}
			}
			$vendors = [];
			$file = '/usr/local/share/nmap/nmap-mac-prefixes';
			if ($prefixes !== [] && is_readable($file)) {
				foreach (new SplFileObject($file) as $line) {
					if (strlen($line) > 7 && $line[6] === ' ') {
						$oui = strtoupper(substr($line, 0, 6));
						if (isset($prefixes[$oui])) {
							$vendors[$oui] = trim(substr($line, 7));
							unset($prefixes[$oui]);
							if ($prefixes === []) {
								break;
							}
						}
					}
				}
			}
			return ['stats' => $stats, 'gateway' => $routes, 'hardware' => $hardware, 'vendors' => $vendors];
		};
		return new NicStatus($assignments, $collector ?? new SnapshotCollector(), $metadata,
			$probes->details(...));
	}

	private static function fields(DOMElement $node): array {
		$fields = [];
		foreach ($node->childNodes as $child) {
			if ($child instanceof DOMElement) {
				$fields[$child->tagName] = trim($child->textContent);
			}
		}
		return $fields;
	}
}
