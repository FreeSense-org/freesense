<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Upnp;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * The stored UPnP IGD & PCP settings in the pinned 1.2 place (`installedpackages/miniupnpd/config`, the package form of
 * pkg_edit.php?xml=miniupnpd.xml): checkboxes hold `on`, interfaces are comma separated roles and every access list entry
 * is one `row/permuser`. The service is off until the operator saves the page with Enable.
 */
final readonly class UpnpSettings {
	public const int MAX_ACL = 256;
	public const array FLAGS = ['enable', 'enable_upnp', 'enable_natpmp', 'enable_stun', 'logpackets', 'sysuptime', 'permdefault'];
	public const array TEXTS = ['stun_host', 'stun_port', 'overridewanip', 'download', 'upload', 'upnpqueue', 'presentationurl', 'modelnumber'];

	/**
	 * @param array<string,bool> $flags
	 * @param array<string,string> $texts
	 * @param list<string> $interfaces internal interface roles as stored
	 * @param list<string> $acl
	 */
	private function __construct(public array $flags, public array $texts, public string $externalInterface, public array $interfaces,
		public array $acl, public bool $enabled) {}

	public static function element(DOMDocument $document): ?DOMElement {
		$found = (new DOMXPath($document))->query('/*/installedpackages/miniupnpd/config')?->item(0);
		return $found instanceof DOMElement ? $found : null;
	}

	public static function fromDocument(DOMDocument $document): self {
		$config = self::element($document);
		$path = new DOMXPath($document);
		$read = static fn(string $name): string => $config === null ? '' : trim((string)$path->evaluate("string($name)", $config));
		$flags = $texts = [];
		foreach (self::FLAGS as $name) $flags[$name] = !in_array($read($name), ['', 'off', 'false', '0'], true);
		foreach (self::TEXTS as $name) $texts[$name] = $read($name);
		$interfaces = array_values(array_unique(array_filter(array_map('trim', explode(',', $read('iface_array'))), strlen(...))));
		$acl = [];
		foreach ($config === null ? [] : ($path->query('row/permuser', $config) ?: []) as $row) {
			if (trim($row->textContent) !== '') $acl[] = trim($row->textContent);
		}
		// The 1.2 form preselects WAN and LAN before anything is saved.
		if ($config === null || trim($config->textContent) === '') $interfaces = ['lan'];
		$external = $read('ext_iface') !== '' ? $read('ext_iface') : 'wan';
		return new self($flags, $texts, $external, $interfaces, $acl, $flags['enable'] && ($flags['enable_upnp'] || $flags['enable_natpmp']));
	}

	/**
	 * The interfaces the daemon may listen on: enabled internal interfaces (never WAN, another uplink or the external
	 * interface), whatever is stored.
	 * @return array<string,InterfaceBinding> role => binding
	 */
	public function internalBindings(DOMDocument $document): array {
		try {
			$offered = InterfaceBinding::selectableInternalBindings($document);
		} catch (InvalidArgumentException) {
			return [];
		}
		$external = $this->externalDevice($document);
		$result = [];
		foreach ($this->interfaces as $role) {
			if ($role !== $this->externalInterface && isset($offered[$role]) && $offered[$role]->device !== $external) {
				$result[$role] = $offered[$role];
			}
		}
		return $result;
	}

	public function externalDevice(DOMDocument $document): ?string {
		try {
			return (InterfaceBinding::selectableBindings($document)[$this->externalInterface] ?? null)?->device;
		} catch (InvalidArgumentException) {
			return null;
		}
	}

	/** One access list entry in the daemon's form with single spaces, or null when it is not valid (IPv4 clients only). */
	public static function aclEntry(string $line): ?string {
		$parts = preg_split('/[ \t]+/', trim($line)) ?: [];
		if (count($parts) !== 4 || !in_array($parts[0], ['allow', 'deny'], true) || !self::ports($parts[1]) || !self::ports($parts[3])) return null;
		$network = explode('/', $parts[2]);
		if (count($network) > 2 || filter_var($network[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false
			|| (isset($network[1]) && preg_match('/\A(?:[0-9]|[12][0-9]|3[0-2])\z/', $network[1]) !== 1)) return null;
		return implode(' ', $parts);
	}

	private static function ports(string $range): bool {
		if (preg_match('/\A([0-9]{1,5})(?:-([0-9]{1,5}))?\z/', $range, $match) !== 1) return false;
		$first = (int)$match[1];
		$last = (int)($match[2] ?? $match[1]);
		return $first <= $last && $last <= 65535;
	}
}
