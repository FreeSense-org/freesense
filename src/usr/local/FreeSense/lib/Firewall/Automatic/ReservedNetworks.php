<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * "Block private networks and loopback addresses" of the pinned interface page (`blockpriv`): inbound packets whose source
 * is in RFC 1918, 127/8 or fc00::/7 are dropped on that interface before every user rule, as the pinned filter did. The
 * rules are quick and logged unless the pinned log setting `syslog/nologprivatenets` is set. Pure: the document in, text out.
 *
 * "Block bogon networks" (`blockbogons`) is compiled by HostDefaults from the externally owned `<bogons>`/`<bogonsv6>` tables
 * that BogonTables fills from the shipped and downloaded lists (planning/default-rules.md).
 */
final readonly class ReservedNetworks {
	/** In the order of the pinned rules: 10/8, 127/8, 172.16/12, 192.168/16, then the unique local addresses. */
	public const array PRIVATE = ['10.0.0.0/8', '127.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'];

	/** @param array{private: list<string>, log: bool} $input */
	private function __construct(public array $input) {}

	/** Null when no enabled interface has the option, so a policy without it keeps its digest. */
	public static function fromDocument(DOMDocument $doc): ?self {
		$devices = [];
		$path = new DOMXPath($doc);
		foreach ($path->query('/freesense/interfaces/*[blockpriv][enable][not(disabled)]') as $element) {
			if ($element instanceof DOMElement && InterfaceBinding::validRole($element->tagName)) {
				$devices[] = InterfaceBinding::forRole($doc, $element->tagName)->device;
			}
		}
		if ($devices === []) {
			return null;
		}
		$syslog = XmlFields::child($doc->documentElement, 'syslog');
		$devices = array_values(array_unique($devices));
		sort($devices, SORT_STRING);
		return new self(['private' => $devices, 'log' => $syslog === null || XmlFields::optionalText($syslog, 'nologprivatenets') === null]);
	}

	public static function fromInput(mixed $input): self {
		if (!is_array($input) || array_keys($input) !== ['private', 'log'] || !is_bool($input['log'])
			|| !is_array($input['private']) || !array_is_list($input['private']) || $input['private'] === [] || count($input['private']) > 64) {
			throw new InvalidArgumentException('Invalid confirmed reserved network options.');
		}
		$previous = null;
		foreach ($input['private'] as $device) {
			if (!is_string($device) || !InterfaceBinding::validDevice($device) || ($previous !== null && strcmp($previous, $device) >= 0)) {
				throw new InvalidArgumentException('Invalid confirmed reserved network device.');
			}
			$previous = $device;
		}
		return new self(['private' => $input['private'], 'log' => $input['log']]);
	}

	/** Every confirmed device must still belong to an enabled interface; whether the option is still set is a later review. */
	public function requireAssignments(DOMDocument $doc): void {
		$assigned = [];
		foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*[enable][not(disabled)]') as $element) {
			if ($element instanceof DOMElement && InterfaceBinding::validRole($element->tagName)) {
				$assigned[] = InterfaceBinding::forRole($doc, $element->tagName)->device;
			}
		}
		if (array_diff($this->input['private'], $assigned) !== []) {
			throw new DomainException('A confirmed interface with blocked private networks is no longer assigned.');
		}
	}

	public function render(): string {
		$log = $this->input['log'] ? ' log' : '';
		$lines = [];
		foreach ($this->input['private'] as $device) {
			foreach (self::PRIVATE as $network) {
				$lines[] = "block drop in$log quick on $device from $network to any label \"fs20_blockpriv_$device\"";
			}
		}
		return implode("\n", $lines) . "\n";
	}
}
