<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Igmpproxy;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * The stored IGMP proxy settings in the pinned 1.2 elements: `igmpproxy/enable`, one `igmpproxy/igmpentry` per interface
 * (ifname, type, threshold, address as space separated IPv4 networks, descr) and `syslog/igmpxverbose`.
 */
final readonly class IgmpProxySettings {
	public const int MAX_ENTRIES = 64;
	public const int MAX_NETWORKS = 64;
	public const array TYPES = ['upstream' => 'Upstream Interface', 'downstream' => 'Downstream Interface'];

	/** @param list<array{ifname:string,type:string,threshold:string,networks:list<string>,descr:string}> $entries */
	private function __construct(public bool $enabled, public bool $verbose, public array $entries) {}

	public static function fromDocument(DOMDocument $document): self {
		$path = new DOMXPath($document);
		$entries = [];
		foreach ($path->query('/*/igmpproxy/igmpentry') ?: [] as $node) {
			$read = static fn(string $name): string => trim((string)$path->evaluate("string($name)", $node));
			if ($read('ifname') === '' && $read('type') === '') continue;
			$entries[] = ['ifname' => $read('ifname'), 'type' => $read('type'), 'threshold' => $read('threshold'),
				'networks' => preg_split('/\s+/', $read('address'), -1, PREG_SPLIT_NO_EMPTY) ?: [], 'descr' => $read('descr')];
			if (count($entries) >= self::MAX_ENTRIES) break;
		}
		$flag = static function (string $element) use ($path): bool {
			$node = $path->query($element)?->item(0);
			return $node !== null && !in_array(strtolower(trim($node->textContent)), ['false', 'no', 'off', 'disabled', '0'], true);
		};
		return new self($flag('/*/igmpproxy/enable'), $flag('/*/syslog/igmpxverbose'), $entries);
	}

	/** The proxy needs one upstream and at least one downstream entry. */
	public function complete(): bool {
		$types = array_column($this->entries, 'type');
		return in_array('upstream', $types, true) && in_array('downstream', $types, true);
	}

	/**
	 * The usable entries: an enabled interface with a configured address, once each, and a valid type.
	 * @return list<array{ifname:string,type:string,threshold:string,networks:list<string>,descr:string,device:string}>
	 */
	public function resolved(DOMDocument $document): array {
		try {
			$bindings = InterfaceBinding::selectableBindings($document);
		} catch (InvalidArgumentException) {
			return [];
		}
		$result = [];
		$seen = [];
		$upstream = false;
		foreach ($this->entries as $entry) {
			$binding = $bindings[$entry['ifname']] ?? null;
			if ($binding === null || trim($binding->field('ipaddr') ?? '') === '' || isset($seen[$binding->device])
				|| !isset(self::TYPES[$entry['type']]) || ($entry['type'] === 'upstream' && $upstream)) continue;
			$seen[$binding->device] = true;
			$upstream = $upstream || $entry['type'] === 'upstream';
			$result[] = $entry + ['device' => $binding->device];
		}
		return $result;
	}

	/** @return list<string> the devices the proxy serves, empty unless it is enabled with an upstream and a downstream */
	public function activeDevices(DOMDocument $document): array {
		if (!$this->enabled) return [];
		$resolved = $this->resolved($document);
		$types = array_column($resolved, 'type');
		return in_array('upstream', $types, true) && in_array('downstream', $types, true) ? array_column($resolved, 'device') : [];
	}

	/** An IPv4 network such as 10.0.0.0/8. */
	public static function validNetwork(string $network): bool {
		$parts = explode('/', $network);
		return count($parts) === 2 && filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false
			&& preg_match('/\A(?:[0-9]|[12][0-9]|3[0-2])\z/', $parts[1]) === 1;
	}

	public static function validThreshold(string $threshold): bool {
		return $threshold === '' || (preg_match('/\A(?:-1|[0-9]{1,3})\z/', $threshold) === 1 && (int)$threshold <= 256);
	}
}
