<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\PppServer;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Network\Interfaces\InterfaceAssignments;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Ppp\PppLinks;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * VPN > L2TP: the single `l2tp` section of the pinned vpn_l2tp.inc. Settings and the `l2tp/user` list (name, plain
 * password, optional fixed IP, kept sorted by name as pinned) keep their 1.2 element names. Secrets never leave the server.
 */
final readonly class L2tpSettings {
	public const array AUTH = ['chap' => 'CHAP', 'chap-msv2' => 'MS-CHAPv2', 'pap' => 'PAP'];
	public const int MAX_USERS = 256;

	public static function revision(DOMDocument $doc): string {
		$node = self::section($doc, false);
		return hash('sha256', 'l2tp' . ($node?->C14N() ?? ''));
	}

	public static function draft(DOMDocument $doc): array {
		$s = self::stored($doc);
		$r = $s['radius'];
		return ['revision' => self::revision($doc), 'enable' => ($s['mode'] ?? '') === 'server', 'interface' => $s['interface'] ?? '',
			'localip' => $s['localip'] ?? '', 'remoteip' => $s['remoteip'] ?? '', 'subnet' => (int)($s['l2tp_subnet'] ?? 32),
			'units' => (int)($s['n_l2tp_units'] ?? 1), 'paporchap' => array_key_exists($s['paporchap'] ?? '', self::AUTH) ? $s['paporchap'] : 'chap',
			'hasSecret' => ($s['secret'] ?? '') !== '', 'dns1' => $s['dns1'] ?? '', 'dns2' => $s['dns2'] ?? '', 'mtu' => $s['mtu'] ?? '',
			'radiusEnable' => isset($r['enable']), 'radiusAccounting' => isset($r['accounting']), 'radiusServer' => (string)($r['server'] ?? ''),
			'hasRadiusSecret' => ($r['secret'] ?? '') !== '', 'radiusIssueIps' => isset($r['radiusissueips']),
			'users' => array_values(array_map(static fn(array $user, int $i): array => ['id' => (string)$i, 'username' => $user['name'], 'ip' => $user['ip']],
				$s['users'], array_keys($s['users']))),
			'interfaces' => PppoeServers::interfaces($doc)];
	}

	/** The section for the configuration writer, secrets included. */
	public static function stored(DOMDocument $doc): array {
		$node = self::section($doc, false);
		$out = ['radius' => [], 'users' => []];
		foreach ($node?->childNodes ?? [] as $child) {
			if (!$child instanceof DOMElement) {
				continue;
			}
			if ($child->tagName === 'radius') {
				foreach ($child->childNodes as $item) {
					if ($item instanceof DOMElement) {
						$out['radius'][$item->tagName] = $item->textContent === '' ? true : $item->textContent;
					}
				}
			} elseif ($child->tagName === 'user') {
				$out['users'][] = ['name' => PppLinks::text($child, 'name') ?? '', 'password' => PppLinks::text($child, 'password') ?? '',
					'ip' => PppLinks::text($child, 'ip') ?? ''];
			} else {
				$out[$child->tagName] = $child->textContent;
			}
		}
		return $out;
	}

	public static function save(DOMDocument $doc, string $revision, array $values): array {
		self::requireRevision($doc, $revision);
		$old = self::stored($doc);
		$enabled = ($values['enable'] ?? false) === true;
		$interface = (string)($values['interface'] ?? '');
		$local = (string)($values['localip'] ?? '');
		$remote = (string)($values['remoteip'] ?? '');
		$subnet = (int)($values['subnet'] ?? 32);
		$units = (int)($values['units'] ?? 0);
		$auth = (string)($values['paporchap'] ?? '');
		$radiusEnable = ($values['radiusEnable'] ?? false) === true;
		$issue = $radiusEnable && ($values['radiusIssueIps'] ?? false) === true;
		$radiusServer = (string)($values['radiusServer'] ?? '');
		$radiusSecret = (string)($values['radiusSecret'] ?? '');
		$secret = (string)($values['secret'] ?? '');
		foreach (['secret' => $secret, 'radiusSecret' => $radiusSecret] as $name => $value) {
			if (preg_match('/[\x00-\x1f\x7f]/', $value) === 1 || strlen($value) > 128) {
				throw new InvalidField($name, 'The secret cannot contain control characters.');
			}
		}
		$radiusSecret = $radiusSecret !== '' ? $radiusSecret : (string)($old['radius']['secret'] ?? '');
		if ($subnet < 0 || $subnet > 32) {
			throw new InvalidField('subnet', 'Choose a subnet mask from 0 through 32.');
		}
		if ($enabled) {
			if (!array_key_exists($interface, PppoeServers::interfaces($doc))) {
				throw new InvalidField('interface', 'A valid interface must be selected.');
			}
			if (!TextFormat::Ipv4Unicast->accepts($local)) {
				throw new InvalidField('localip', 'A valid server address must be specified.');
			}
			foreach ((new DOMXPath($doc))->query('/freesense/interfaces/*/ipaddr') as $configured) {
				if (trim($configured->textContent) === $local) {
					throw new InvalidField('localip', "'Server address' parameter should NOT be set to any IP address currently in use on this firewall.");
				}
			}
			if (!$issue && !TextFormat::Ipv4Unicast->accepts($remote)) {
				throw new InvalidField('remoteip', 'A valid remote start address must be specified.');
			}
			if ($radiusEnable && (!TextFormat::Ipv4->accepts($radiusServer) || $radiusSecret === '')) {
				throw new InvalidField($radiusServer === '' || !TextFormat::Ipv4->accepts($radiusServer) ? 'radiusServer' : 'radiusSecret',
					'Enter the RADIUS server address and shared secret.');
			}
			if ($units < 1 || $units > 255) {
				throw new InvalidField('units', 'Number of L2TP users must be between 1 and 255');
			}
			if (!array_key_exists($auth, self::AUTH)) {
				throw new InvalidField('paporchap', 'A valid authentication type must be selected.');
			}
			if ($remote !== '' && TextFormat::Ipv4Unicast->accepts($remote)) {
				$remote = long2ip(ip2long($remote) & ($subnet === 0 ? 0 : (-1 << (32 - $subnet))));
				if (ip2long($local) >= ip2long($remote) && ip2long($local) <= ip2long($remote) + $units - 1) {
					throw new InvalidField('localip', 'The specified server address lies in the remote subnet.');
				}
			}
		}
		foreach (['dns1', 'dns2'] as $name) {
			if (!TextFormat::Ipv4OrEmpty->accepts(trim((string)($values[$name] ?? '')))) {
				throw new InvalidField($name, "The field must contain a valid IPv4 address.");
			}
		}
		if (($values['dns2'] ?? '') !== '' && ($values['dns1'] ?? '') === '') {
			throw new InvalidField('dns2', 'The Secondary L2TP DNS Server cannot be set when the Primary L2TP DNS Server is empty.');
		}
		$mtu = (string)($values['mtu'] ?? '');
		if ($mtu !== '' && (!ctype_digit($mtu) || (int)$mtu < 576 || (int)$mtu > 9000)) {
			throw new InvalidField('mtu', 'The MTU must be between 576 and 9000 bytes.');
		}
		$node = self::section($doc, true);
		$put = static fn(string $name, ?string $value) => InterfaceAssignments::put($node, $name, $value);
		$put('remoteip', $remote);
		$put('localip', $local);
		$put('l2tp_subnet', (string)$subnet);
		$put('mode', $enabled ? 'server' : 'off');
		$put('interface', $interface);
		$put('n_l2tp_units', (string)max(1, min(255, $units)));
		$radius = (new DOMXPath($doc))->query('./radius', $node)->item(0) ?? $node->appendChild($doc->createElement('radius'));
		InterfaceAssignments::put($radius, 'server', $radiusServer);
		InterfaceAssignments::put($radius, 'secret', $radiusSecret);
		foreach (['enable' => $radiusEnable, 'accounting' => ($values['radiusAccounting'] ?? false) === true, 'radiusissueips' => $issue] as $name => $on) {
			InterfaceAssignments::put($radius, $name, $on ? '' : null);
		}
		if ($secret !== '' || ($values['clearSecret'] ?? false) === true) {
			$put('secret', $secret);
		}
		$put('paporchap', array_key_exists($auth, self::AUTH) ? $auth : 'chap');
		foreach (['dns1', 'dns2'] as $name) {
			$value = trim((string)($values[$name] ?? ''));
			$put($name, $value === '' ? null : $value);
		}
		$put('mtu', $mtu === '' ? null : $mtu);
		return ['revision' => self::revision($doc)];
	}

	/** Create (id null) or edit one user. An empty password keeps the stored one (required for a new user). */
	public static function saveUser(DOMDocument $doc, string $revision, ?string $id, array $values): array {
		self::requireRevision($doc, $revision);
		$users = self::users($doc);
		$current = $id === null ? null : ($users[(int)$id] ?? null);
		if ($id !== null && ($current === null || !ctype_digit($id))) {
			throw new InvalidField('id', 'The selected user is unavailable.');
		}
		if ($current === null && count($users) >= self::MAX_USERS) {
			throw new InvalidField('username', 'At most ' . self::MAX_USERS . ' users can be configured.');
		}
		$name = (string)($values['username'] ?? '');
		if (preg_match('/\A[a-zA-Z0-9.@_-]{1,64}\z/', $name) !== 1) {
			throw new InvalidField('username', 'The username contains invalid characters.');
		}
		$password = (string)($values['password'] ?? '');
		if ($password === '' && $current === null) {
			throw new InvalidField('password', 'Enter the Password.');
		}
		if (str_starts_with(trim($password), '!')) {
			throw new InvalidField('password', "The password cannot start with '!'.");
		}
		if (preg_match('/[\x00-\x1f\x7f]/', $password) === 1 || strlen($password) > 128) {
			throw new InvalidField('password', 'The password cannot contain control characters.');
		}
		$ip = (string)($values['ip'] ?? '');
		if (!TextFormat::IpOrEmpty->accepts($ip)) {
			throw new InvalidField('ip', 'The IP address entered is not valid.');
		}
		foreach ($users as $index => $user) {
			if ($user !== $current && PppLinks::text($user, 'name') === $name) {
				throw new InvalidField('username', 'Another entry with the same username already exists.');
			}
		}
		$node = self::section($doc, true);
		$user = $current ?? $node->appendChild($doc->createElement('user'));
		InterfaceAssignments::put($user, 'name', $name);
		InterfaceAssignments::put($user, 'ip', $ip);
		if ($password !== '') {
			InterfaceAssignments::put($user, 'password', $password);
		}
		self::sort($doc);
		return ['revision' => self::revision($doc)];
	}

	public static function removeUser(DOMDocument $doc, string $revision, string $id): array {
		self::requireRevision($doc, $revision);
		$user = ctype_digit($id) ? (self::users($doc)[(int)$id] ?? null) : null;
		if ($user === null) {
			throw new InvalidField('id', 'The selected user is unavailable.');
		}
		$user->parentNode->removeChild($user);
		return ['revision' => self::revision($doc)];
	}

	/** @return list<DOMElement> */
	private static function users(DOMDocument $doc): array {
		$out = [];
		foreach ((new DOMXPath($doc))->query('/freesense/l2tp/user') as $user) {
			if ($user instanceof DOMElement) {
				$out[] = $user;
			}
		}
		return $out;
	}

	/** Pinned l2tp_users_sort(): case-insensitive by name; the users stay together where the first one was. */
	private static function sort(DOMDocument $doc): void {
		$users = self::users($doc);
		usort($users, static fn(DOMElement $a, DOMElement $b): int => strcasecmp(PppLinks::text($a, 'name') ?? '', PppLinks::text($b, 'name') ?? ''));
		$node = self::section($doc, true);
		foreach ($users as $user) {
			$node->appendChild($user);
		}
	}

	private static function requireRevision(DOMDocument $doc, string $revision): void {
		if (!hash_equals(self::revision($doc), $revision)) {
			throw new DomainException('The L2TP settings changed. Refresh before saving.');
		}
	}

	private static function section(DOMDocument $doc, bool $create): ?DOMElement {
		$node = (new DOMXPath($doc))->query('/freesense/l2tp')->item(0);
		if ($node === null && $create) {
			$node = $doc->documentElement->appendChild($doc->createElement('l2tp'));
		}
		return $node instanceof DOMElement ? $node : null;
	}

	/** The listen address: the interface's static IPv4 address (pinned get_interface_ip()). */
	public static function listenAddress(DOMDocument $doc, string $interface): ?string {
		try {
			$value = InterfaceBinding::forRole($doc, $interface)->field('ipaddr');
		} catch (\InvalidArgumentException) {
			return null;
		}
		return $value !== null && filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false ? $value : null;
	}
}
