<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use DOMDocument;
use DOMXPath;

/**
 * Which kind of appliance the saved interfaces describe, and which interface management belongs to. A single-interface
 * appliance (an application server or proxy on the local network) is the 1.2 shape, one configured interface, the WAN, that
 * the operator chose: the WAN record carries `<single/>`. Only an explicit choice writes it (console confirmation, installer,
 * Setup Guide, import of a one-interface 1.2 file), so a router that loses its LAN never opens management on its WAN.
 * Otherwise management belongs to the LAN, and without a LAN to nothing.
 */
final readonly class ApplianceTopology {
	/** The child of `interfaces/wan` that records the operator's choice. */
	public const string MARKER = 'single';

	private function __construct(public bool $single, public ?string $managementRole) {}

	public static function of(DOMDocument $doc): self {
		$path = new DOMXPath($doc);
		$roles = [];
		foreach ($path->query('/freesense/interfaces/*') as $element) {
			$roles[] = $element->nodeName;
		}
		$single = $roles === ['wan'] && $path->query('/freesense/interfaces/wan/' . self::MARKER)->length === 1;
		return new self($single, in_array('lan', $roles, true) ? 'lan' : ($single ? 'wan' : null));
	}

	/** The enabled management interface. Without one the LAN is asked for, which names what is missing. */
	public function management(DOMDocument $doc): InterfaceBinding {
		return InterfaceBinding::forRole($doc, $this->managementRole ?? 'lan');
	}

	/** The LAN binding of a router, or null on a single-interface appliance, which has none and needs none. */
	public function lan(DOMDocument $doc): ?InterfaceBinding {
		return $this->single ? null : InterfaceBinding::forRole($doc, 'lan');
	}
}
