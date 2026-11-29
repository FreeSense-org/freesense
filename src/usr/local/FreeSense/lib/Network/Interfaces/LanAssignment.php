<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use DOMElement;
use DOMXPath;
use FreeSense\Config\ConfigurationDocument;
use RuntimeException;

/* An assignment to a physical interface observed on this host. */
final readonly class LanAssignment {
	private function __construct(private string $device) {}

	public static function present(string $device, SnapshotCollector $collector): ?self {
		if (!SnapshotCollector::validDevice($device) || !isset($collector->collect()->devices[$device])) {
			return null;
		}
		return new self($device);
	}

	public function apply(string $xml): string {
		$device = $this->device;
		$doc = ConfigurationDocument::parse($xml);
		$path = new DOMXPath($doc);
		if (in_array($device, InterfaceBinding::otherDevices($path, 'lan'), true)) {
			throw new RuntimeException('That device already has another assignment.');
		}
		$child = static function (DOMElement $parent, string $name) use ($doc): DOMElement {
			$matches = [];
			foreach ($parent->childNodes as $node) {
				if ($node instanceof DOMElement && $node->nodeName === $name) {
					$matches[] = $node;
				}
			}
			if (count($matches) > 1) {
				throw new RuntimeException('Ambiguous interface configuration.');
			}
			return $matches[0] ?? $parent->appendChild($doc->createElement($name));
		};
		// With a LAN the appliance is a router again: an earlier single-interface choice does not survive it.
		foreach ($path->query('/freesense/interfaces/wan/' . ApplianceTopology::MARKER) as $marker) {
			$marker->parentNode->removeChild($marker);
		}
		$lan = $child($child($doc->documentElement, 'interfaces'), 'lan');
		// Selecting the physical NIC replaces a prior logical device override.
		foreach ($path->query('./device', $lan) as $override) {
			$lan->removeChild($override);
		}
		$child($lan, 'if')->textContent = $device;
		$child($lan, 'enable');
		return $doc->saveXML();
	}
}
