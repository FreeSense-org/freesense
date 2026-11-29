<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Management\WebUiBackend;
use FreeSense\Management\WebUiSettings;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Notifications\ConfigSection;
use FreeSense\System\Admin\AdminAccessConfig;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use Throwable;

/**
 * The REST API listeners of the configuration: reading, validating and writing `restapi/apilistener` with the 1.2 rules
 * (restapi_listener.inc), and where a listener binds. Serving them is RestApiListenerService; the firewall rule is
 * Firewall\Automatic\ApiListenerPermits.
 */
final class RestApiListeners {
	public const int MAX = 16;
	/** The ID of the plain HTTP port that "Allow HTTP" opens; never the ID of a configured listener. */
	public const string HTTP_ID = '00000000';
	/** The login protection and plain redirect ports; the WebUI and SSH ports are added from the configuration. */
	private const array FIXED_RESERVED = [80, WebUiBackend::PORT, 8765];

	/** @return list<RestApiListener> in configuration order; entries without a valid ID are not listeners */
	public static function all(DOMDocument $document): array {
		$listeners = [];
		$xpath = new DOMXPath($document);
		foreach ($xpath->query('/freesense/restapi/apilistener') as $node) {
			$text = static fn(string $name): string => (string)$xpath->evaluate('string(' . $name . ')', $node);
			// A flag is set while present: config.xml keeps it as an empty element.
			$flag = static fn(string $name): bool => $xpath->evaluate('boolean(' . $name . ')', $node);
			$id = $text('id');
			if (preg_match('/\A[0-9a-f]{8}\z/', $id) !== 1 || $id === self::HTTP_ID) {
				continue;
			}
			$number = static fn(string $value, int $default): int => ctype_digit($value) && strlen($value) <= 6 ? (int)$value : $default;
			$listeners[] = new RestApiListener($id, $flag('enable'), $text('descr'), $text('address'), $number($text('port'), RestApiListener::DEFAULT_PORT),
				$text('certref'), $flag('readonly'), $text('allowednetworks'), $number($text('ratelimit'), RestApiListener::DEFAULT_RATE), $flag('firewall'));
		}
		return $listeners;
	}

	/**
	 * The plain HTTP port while "Allow HTTP" applies: the 2.0 counterpart of the API on a 1.2 HTTP WebGUI port. Only with the API
	 * enabled and served on the WebGUI port, on the LAN, for API keys, from the general allowed networks.
	 */
	public static function plain(DOMDocument $document): ?RestApiListener {
		$settings = RestApiSettings::read($document);
		return $settings->enabled && $settings->allowHttp && $settings->guiApi
			? new RestApiListener(self::HTTP_ID, true, 'Plain HTTP', 'lan', RestApiSettings::HTTP_PORT, '', false, '', RestApiListener::DEFAULT_RATE, true, tls: false)
			: null;
	}

	/** @return list<RestApiListener> everything that is served: the configured listeners and the plain HTTP port */
	public static function served(DOMDocument $document): array {
		$plain = self::plain($document);
		return $plain === null ? self::all($document) : [...self::all($document), $plain];
	}

	public static function find(DOMDocument $document, string $id): ?RestApiListener {
		return array_find(self::served($document), static fn(RestApiListener $listener): bool => $listener->id === $id);
	}

	/** @return array<string,string> what a listener can bind to, in the 1.2 order: interfaces, virtual IPs, Localhost, tunnels */
	public static function addresses(DOMDocument $document, array $devices = []): array {
		$choices = [];
		$xpath = new DOMXPath($document);
		try {
			foreach (InterfaceBinding::selectableBindings($document) as $role => $binding) {
				$name = trim((string)$xpath->evaluate('string(/freesense/interfaces/' . $role . '/descr)'));
				$choices[$role] = $name !== '' ? $name : strtoupper($role);
			}
		} catch (InvalidArgumentException) {
			// An unreadable assignment offers no interface.
		}
		try {
			foreach (VirtualIps::choices($document) as $id => $row) {
				$choices['_vip' . $id] = $row['address'] . (($row['description'] ?? '') !== '' ? ' (' . $row['description'] . ')' : '');
			}
		} catch (InvalidArgumentException|DomainException) {
			// An unreadable virtual IP list offers none.
		}
		$choices['lo0'] = 'Localhost';
		if (self::overlay($document) !== '') {
			$choices['fleet'] = 'FreeSense Fleet tunnel';
		}
		if (self::tailnet($devices) !== null) {
			$choices['tailscale'] = 'Tailscale (tailnet address)';
		}
		return $choices;
	}

	/** @return array<string,string> certificates with a private key, refid => name */
	public static function certificates(DOMDocument $document): array {
		$choices = [];
		foreach ((new PkiSection($document, 'cert'))->all() as $record) {
			if (($record['refid'] ?? '') !== '' && PkiSection::pem($record, 'prv') !== '' && PkiSection::pem($record, 'crt') !== '') {
				$choices[(string)$record['refid']] = (string)(($record['descr'] ?? '') !== '' ? $record['descr'] : $record['refid']);
			}
		}
		return $choices;
	}

	/** @return list<int> ports a listener may not use: the WebUI, its redirect, SSH and the local services behind the WebUI */
	public static function reservedPorts(DOMDocument $document): array {
		$ports = self::FIXED_RESERVED;
		try {
			$ports[] = WebUiSettings::resolve($document)->port;
		} catch (InvalidArgumentException) {
			$ports[] = WebUiSettings::DEFAULT_PORT;
		}
		try {
			$ports[] = (int)AdminAccessConfig::stored($document)['sshport'] ?: 22;
		} catch (Throwable) {
			$ports[] = 22;
		}
		$ports = array_values(array_unique($ports));
		sort($ports);
		return $ports;
	}

	private static function overlay(DOMDocument $document): string {
		$address = trim((string)(new DOMXPath($document))->evaluate('string(/freesense/fleet/overlay_address)'));
		return filter_var($address, FILTER_VALIDATE_IP) === false ? '' : $address;
	}

	private static function tailnet(array $devices): ?string {
		foreach ($devices['tailscale0']['inet'] ?? [] as $entry) {
			return $entry['address'];
		}
		return null;
	}

	/**
	 * Where a listener binds now: the addresses, the device its firewall rule belongs to ('' for none, as for Localhost) and the
	 * rule's destination per family. An interface binds its current IPv4 and global IPv6 address; a virtual IP its own address.
	 * @param array<string,array<string,mixed>> $devices the live interface snapshot
	 * @return array{addresses:list<string>,device:string,to:array<string,string>}
	 */
	public static function resolve(DOMDocument $document, string $key, array $devices): array {
		$none = ['addresses' => [], 'device' => '', 'to' => []];
		$at = static function (array $addresses, string $device, ?string $to = null) use ($none): array {
			$destinations = [];
			foreach ($addresses as $address) {
				$destinations[str_contains($address, ':') ? 'inet6' : 'inet'] = $to ?? $address;
			}
			return ['addresses' => $addresses, 'device' => $device, 'to' => $device === '' ? [] : $destinations] + $none;
		};
		if ($key === 'lo0') {
			return $at(['127.0.0.1', '::1'], '');
		}
		if ($key === 'tailscale') {
			$address = self::tailnet($devices);
			return $address === null ? $none : $at([$address], 'tailscale0');
		}
		if ($key === 'fleet') {
			$address = self::overlay($document);
			// wgfleet0 is the management tunnel; it is not an assigned interface.
			return $address === '' ? $none : $at([$address], 'wgfleet0');
		}
		try {
			if (str_starts_with($key, '_vip')) {
				$row = VirtualIps::choices($document)[substr($key, 4)] ?? null;
				return $row === null ? $none : $at([$row['address']], InterfaceBinding::forRole($document, $row['role'])->device);
			}
			$binding = InterfaceBinding::selectableBindings($document)[$key] ?? null;
			if ($binding === null) {
				return $none;
			}
			$virtual = array_column(VirtualIps::choices($document), 'address');
		} catch (InvalidArgumentException|DomainException) {
			return $none;
		}
		$addresses = [];
		foreach (['inet', 'inet6'] as $family) {
			foreach ($devices[$binding->device][$family] ?? [] as $entry) {
				$address = (string)($entry['address'] ?? '');
				if ($address !== '' && !in_array($address, $virtual, true) && !str_starts_with(strtolower($address), 'fe80:')) {
					$addresses[] = $address;
					break;
				}
			}
		}
		$result = $at($addresses, $binding->device);
		// The rule follows the interface's address, as the 1.2 rule `to (realif)` did.
		$result['to'] = array_map(static fn(): string => '(' . $binding->device . ')', $result['to']);
		return $result;
	}

	/**
	 * Validate the fields of a listener, with the 1.2 messages.
	 * @param array<string,mixed> $fields
	 * @param callable(int,list<string>):list<string> $portUsers what already listens on the port on one of the addresses
	 */
	public static function validate(DOMDocument $document, array $fields, ?string $id, array $devices, callable $portUsers): RestApiListener {
		$address = (string)($fields['address'] ?? '');
		if (!isset(self::addresses($document, $devices)[$address])) {
			throw new InvalidField('address', 'Choose the interface or virtual IP to listen on.');
		}
		$port = $fields['port'] ?? 0;
		if (!is_int($port) || $port < 1 || $port > 65535) {
			throw new InvalidField('port', 'The port must be a number from 1 to 65535.');
		}
		if (in_array($port, self::reservedPorts($document), true)) {
			throw new InvalidField('port', 'Port ' . $port . ' is used by the WebUI or SSH. Choose another port, e.g. ' . RestApiListener::DEFAULT_PORT . '.');
		}
		$current = $id === null ? null : self::find($document, $id);
		foreach (self::all($document) as $other) {
			if ($other->id !== $id && $other->enable && $other->address === $address && $other->port === $port) {
				throw new InvalidField('port', 'Another listener already uses this address and port ' . $port . '.');
			}
		}
		// A listener that keeps its own address and port is not checked against the sockets it already holds.
		if (!($current !== null && $current->enable && $current->port === $port && $current->address === $address)) {
			$users = $portUsers($port, self::resolve($document, $address, $devices)['addresses']);
			if ($users !== []) {
				throw new InvalidField('port', 'Port ' . $port . ' is already in use (' . implode(', ', array_slice($users, 0, 4)) . '). Choose another port.');
			}
		}
		$certref = (string)($fields['certref'] ?? '');
		if (!isset(self::certificates($document)[$certref])) {
			throw new InvalidField('certref', 'Choose a certificate with a private key (System > Certificates).');
		}
		$networks = RestApiNetworks::split((string)($fields['allowednetworks'] ?? ''));
		foreach ($networks as $network) {
			if (!RestApiNetworks::valid($network)) {
				throw new InvalidField('allowednetworks', '"' . substr(preg_replace('/[^\x21-\x7e]/', '?', $network) ?? '', 0, 64) . '" is not a valid address or network.');
			}
		}
		if (count($networks) > RestApiNetworks::MAX_ENTRIES) {
			throw new InvalidField('allowednetworks', 'List at most ' . RestApiNetworks::MAX_ENTRIES . ' addresses or networks.');
		}
		$rate = $fields['ratelimit'] ?? RestApiListener::DEFAULT_RATE;
		if (!is_int($rate) || $rate < 0 || $rate > 1000) {
			throw new InvalidField('ratelimit', 'The rate limit must be from 0 (off) to 1000 requests per second.');
		}
		$descr = trim((string)($fields['descr'] ?? ''));
		if (strlen($descr) > 80) {
			throw new InvalidField('descr', 'The description may have at most 80 characters.');
		}
		if ($id === null && count(self::all($document)) >= self::MAX) {
			throw new InvalidField('address', 'At most ' . self::MAX . ' listeners can be configured.');
		}
		return new RestApiListener($id ?? bin2hex(random_bytes(4)), (bool)($fields['enable'] ?? false), $descr, $address, $port, $certref,
			(bool)($fields['readonly'] ?? false), implode(' ', $networks), $rate, (bool)($fields['firewall'] ?? false));
	}

	/** Add or replace one listener entry; every other element of the configuration stays as it was. */
	public static function save(DOMDocument $document, RestApiListener $listener): void {
		ConfigSection::create($document, 'restapi');
		$parent = (new DOMXPath($document))->query('/freesense/restapi')->item(0);
		$entry = $document->createElement('apilistener');
		foreach (['id', 'descr', 'address', 'port', 'certref', 'allowednetworks', 'ratelimit'] as $name) {
			$entry->appendChild($document->createElement($name))->appendChild($document->createTextNode((string)$listener->$name));
		}
		foreach (['enable', 'readonly', 'firewall'] as $name) {
			if ($listener->$name) {
				$entry->appendChild($document->createElement($name));
			}
		}
		$old = self::node($document, $listener->id);
		if ($old === null) {
			$parent->appendChild($entry);
		} else {
			$old->parentNode->replaceChild($entry, $old);
		}
	}

	public static function delete(DOMDocument $document, string $id): bool {
		$node = self::node($document, $id);
		$node?->parentNode->removeChild($node);
		return $node !== null;
	}

	public static function setEnabled(DOMDocument $document, string $id, bool $enable): bool {
		$node = self::node($document, $id);
		if ($node === null) {
			return false;
		}
		foreach (iterator_to_array((new DOMXPath($document))->query('enable', $node)) as $flag) {
			$node->removeChild($flag);
		}
		if ($enable) {
			$node->appendChild($document->createElement('enable'));
		}
		return true;
	}

	private static function node(DOMDocument $document, string $id): ?DOMElement {
		if (preg_match('/\A[0-9a-f]{8}\z/', $id) !== 1) {
			return null;
		}
		$node = (new DOMXPath($document))->query('/freesense/restapi/apilistener[id="' . $id . '"]')->item(0);
		return $node instanceof DOMElement ? $node : null;
	}
}
