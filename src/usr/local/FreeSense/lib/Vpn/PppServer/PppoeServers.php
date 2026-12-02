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
 * Services > PPPoE Server: the `pppoes/pppoe` instances of the pinned services_pppoe_edit.php, stored as 1.2 stores them:
 * `mode` server|off, the address pool as start (`remoteip`, the network of `pppoe_subnet`) plus `n_pppoe_units`, the local
 * users as one space-separated `username` value of `name:base64(password)[:ip]`, RADIUS under `radius/server` and
 * `radius/server2` (whose secret element is `secret2`). Passwords never leave the server: an empty password keeps it.
 */
final readonly class PppoeServers {
	public const int MAX = 16;
	public const int MAX_USERS = 128;
	public const string USERNAME = '/\A[A-Za-z0-9._@-]{1,64}\z/';

	public static function revision(DOMDocument $doc): string {
		$parts = [];
		foreach (self::elements($doc) as $element) {
			$parts[] = $element->C14N();
		}
		return hash('sha256', 'pppoes' . json_encode($parts, JSON_THROW_ON_ERROR));
	}

	public static function draft(DOMDocument $doc): array {
		return ['revision' => self::revision($doc), 'rows' => array_map(static fn(DOMElement $e): array => self::record($doc, $e), self::elements($doc)),
			'interfaces' => self::interfaces($doc)];
	}

	public static function find(DOMDocument $doc, string $id): ?array {
		$element = self::element($doc, $id);
		return $element === null ? null : self::record($doc, $element);
	}

	/** Interfaces a server can listen on: assigned, enabled, not a PPP or tunnel device (pinned is_pseudo_interface()). */
	public static function interfaces(DOMDocument $doc): array {
		$out = [];
		foreach (InterfaceBinding::selectableBindings($doc) as $role => $binding) {
			if (preg_match('/\A(?:pppoe|pptp|l2tp|ppp|ovpn|ipsec|gif|gre|tun|tap|wg|enc|lo)/', $binding->device) === 1) {
				continue;
			}
			$label = $binding->field('descr');
			$out[$role] = ($label === null || $label === '') ? strtoupper($role) : $label;
		}
		return $out;
	}

	/** @return array{revision:string,id:string} */
	public static function save(DOMDocument $doc, string $revision, ?string $id, array $values): array {
		if (!hash_equals(self::revision($doc), $revision)) {
			throw new DomainException('The PPPoE server settings changed. Refresh before saving.');
		}
		$current = $id === null ? null : self::element($doc, $id);
		if ($id !== null && $current === null) {
			throw new InvalidField('id', 'The selected PPPoE server is unavailable.');
		}
		if ($current === null && count(self::elements($doc)) >= self::MAX) {
			throw new InvalidField('interface', 'At most ' . self::MAX . ' PPPoE servers can be configured.');
		}
		$enabled = ($values['enable'] ?? false) === true;
		$interface = (string)($values['interface'] ?? '');
		$units = (int)($values['units'] ?? 0);
		$maxLogin = (int)($values['maxLogin'] ?? 0);
		$subnet = (int)($values['subnet'] ?? -1);
		$local = (string)($values['localip'] ?? '');
		$remote = (string)($values['remoteip'] ?? '');
		if (!array_key_exists($interface, self::interfaces($doc))) {
			throw new InvalidField('interface', 'Choose an assigned interface.');
		}
		if ($units < 1 || $units > 255) {
			throw new InvalidField('units', 'Number of PPPoE users must be between 1 and 255');
		}
		if ($maxLogin < 1 || $maxLogin > 255) {
			throw new InvalidField('maxLogin', 'User Max Logins must be between 1 and 255');
		}
		if ($subnet < 0 || $subnet > 32) {
			throw new InvalidField('subnet', 'Subnet mask must be an integer between 0 and 32');
		}
		if ($enabled || $local !== '' || $remote !== '') {
			if (!TextFormat::Ipv4Unicast->accepts($local)) {
				throw new InvalidField('localip', 'A valid server address must be specified.');
			}
			if (!TextFormat::Ipv4Unicast->accepts($remote)) {
				throw new InvalidField('remoteip', 'A valid remote address range must be specified.');
			}
			// The pinned page stores the network of the range start.
			$remote = long2ip(ip2long($remote) & ($subnet === 0 ? 0 : (-1 << (32 - $subnet))));
			$first = ip2long($remote);
			$last = $first + $units - 1;
			if (ip2long($local) >= $first && ip2long($local) <= $last) {
				throw new InvalidField('localip', 'The specified server address lies in the remote subnet.');
			}
			$binding = InterfaceBinding::forRole($doc, $interface);
			if ($binding->field('ipaddr') === $local) {
				throw new InvalidField('localip', 'The specified server address is equal to an interface ip address.');
			}
		}
		foreach (['dns1', 'dns2', 'radiusNasIp'] as $name) {
			if (!TextFormat::IpOrEmpty->accepts((string)($values[$name] ?? ''))) {
				throw new InvalidField($name, 'Enter an IP address.');
			}
		}
		$descr = (string)($values['descr'] ?? '');
		if (strlen($descr) > 128 || !TextFormat::PrintableLine->accepts($descr)) {
			throw new InvalidField('descr', 'Enter at most 128 printable characters.');
		}
		$stored = $current === null ? [] : self::users($current);
		$users = self::checkedUsers($values['users'] ?? [], $stored);
		$radius = self::checkedRadius($values, $current);

		$element = $current ?? self::container($doc)->appendChild($doc->createElement('pppoe'));
		$put = static fn(string $name, ?string $value) => InterfaceAssignments::put($element, $name, $value);
		$pppoeid = $current === null ? self::nextId($doc) : (PppLinks::text($current, 'pppoeid') ?? self::nextId($doc));
		$put('remoteip', $remote !== '' ? $remote : null);
		$put('localip', $local !== '' ? $local : null);
		$put('mode', $enabled ? 'server' : 'off');
		$put('interface', $interface);
		$put('n_pppoe_units', (string)$units);
		$put('n_pppoe_maxlogin', (string)$maxLogin);
		$put('pppoe_subnet', (string)$subnet);
		$put('paporchap', ($values['paporchap'] ?? 'pap') === 'chap' ? 'chap' : 'pap');
		$put('descr', $descr);
		foreach (['dns1', 'dns2'] as $name) {
			$put($name, ($values[$name] ?? '') !== '' ? $values[$name] : null);
		}
		$put('pppoeid', $pppoeid);
		$put('username', $users === [] ? null : implode(' ', array_map(static fn(array $user): string =>
			$user['name'] . ':' . base64_encode($user['password']) . ($user['ip'] !== '' ? ':' . $user['ip'] : ''), $users)));
		$old = (new DOMXPath($doc))->query('./radius', $element)->item(0);
		$old?->parentNode->removeChild($old);
		if ($radius !== null) {
			$node = $element->appendChild($doc->createElement('radius'));
			self::writeTree($node, $radius);
		}
		return ['revision' => self::revision($doc), 'id' => $pppoeid];
	}

	public static function remove(DOMDocument $doc, string $revision, string $id): array {
		if (!hash_equals(self::revision($doc), $revision)) {
			throw new DomainException('The PPPoE server settings changed. Refresh before deleting.');
		}
		$element = self::element($doc, $id) ?? throw new InvalidField('id', 'The selected PPPoE server is unavailable.');
		$element->parentNode->removeChild($element);
		return ['revision' => self::revision($doc)];
	}

	/** The stored instance for the configuration writer, secrets included. */
	public static function stored(DOMElement $element): array {
		$out = [];
		foreach ($element->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName !== 'radius') {
				$out[$child->tagName] = $child->textContent;
			}
		}
		$out['users'] = self::users($element);
		$out['radius'] = self::radiusTree($element);
		return $out;
	}

	/** @return list<DOMElement> */
	public static function elements(DOMDocument $doc): array {
		$out = [];
		foreach ((new DOMXPath($doc))->query('/freesense/pppoes/pppoe') as $element) {
			if ($element instanceof DOMElement) {
				$out[] = $element;
			}
		}
		return $out;
	}

	private static function record(DOMDocument $doc, DOMElement $element): array {
		$s = self::stored($element);
		$r = $s['radius'];
		$server = is_array($r['server'] ?? null) ? $r['server'] : [];
		$server2 = is_array($r['server2'] ?? null) ? $r['server2'] : [];
		return ['id' => $s['pppoeid'] ?? '', 'enable' => ($s['mode'] ?? '') === 'server', 'interface' => $s['interface'] ?? '',
			'units' => (int)($s['n_pppoe_units'] ?? 1), 'maxLogin' => (int)($s['n_pppoe_maxlogin'] ?? 1), 'localip' => $s['localip'] ?? '',
			'remoteip' => $s['remoteip'] ?? '', 'subnet' => (int)($s['pppoe_subnet'] ?? 24), 'paporchap' => ($s['paporchap'] ?? '') === 'chap' ? 'chap' : 'pap',
			'descr' => $s['descr'] ?? '', 'dns1' => $s['dns1'] ?? '', 'dns2' => $s['dns2'] ?? '',
			'users' => array_map(static fn(array $user): array => ['username' => $user['name'], 'password' => '', 'ip' => $user['ip']], $s['users']),
			'radiusEnable' => isset($server['enable']), 'radiusAccounting' => isset($r['accounting']), 'radiusBackup' => isset($server2['enable']),
			'radiusNasIp' => (string)($r['nasip'] ?? $server['nasip'] ?? ''), 'radiusAcctUpdate' => (string)($r['acct_update'] ?? $server['acct_update'] ?? ''),
			'radiusIssueIps' => isset($r['radiusissueips']), 'radiusServer' => (string)($server['ip'] ?? ''),
			'radiusPort' => (string)($server['port'] ?? ''), 'radiusAcctPort' => (string)($server['acctport'] ?? ''),
			'hasRadiusSecret' => ($server['secret'] ?? '') !== '', 'radiusServer2' => (string)($server2['ip'] ?? ''),
			'radiusPort2' => (string)($server2['port'] ?? ''), 'radiusAcctPort2' => (string)($server2['acctport'] ?? ''),
			'hasRadiusSecret2' => ($server2['secret2'] ?? $server2['secret'] ?? '') !== ''];
	}

	/** @return list<array{name:string,password:string,ip:string}> */
	private static function users(DOMElement $element): array {
		$users = [];
		foreach (preg_split('/ +/', trim(PppLinks::text($element, 'username') ?? ''), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $entry) {
			$parts = explode(':', $entry);
			$password = base64_decode($parts[1] ?? '', true);
			$users[] = ['name' => $parts[0], 'password' => $password === false ? '' : $password, 'ip' => $parts[2] ?? ''];
		}
		return $users;
	}

	private static function checkedUsers(mixed $input, array $stored): array {
		if (!is_array($input) || count($input) > self::MAX_USERS) {
			throw new InvalidField('users', 'Enter at most ' . self::MAX_USERS . ' users.');
		}
		$known = array_column($stored, 'password', 'name');
		$users = $seen = [];
		foreach ($input as $user) {
			$name = (string)($user['username'] ?? '');
			if ($name === '') {
				continue;
			}
			if (preg_match(self::USERNAME, $name) !== 1) {
				throw new InvalidField('users', "The user name $name contains characters that are not allowed.");
			}
			if (isset($seen[$name])) {
				throw new InvalidField('users', "The user name $name is listed twice.");
			}
			$seen[$name] = true;
			$password = (string)($user['password'] ?? '');
			if ($password !== '' && (str_starts_with(trim($password), '!') || preg_match('/[\x00-\x1f\x7f]/', $password) === 1 || strlen($password) > 128)) {
				throw new InvalidField('users', "User passwords cannot start with '!' or contain control characters.");
			}
			// A kept password stays as stored (the writer strips a leading "!" of an imported one).
			$password = $password !== '' ? $password : ($known[$name] ?? '');
			if ($password === '') {
				throw new InvalidField('users', "No password specified for username $name");
			}
			$ip = (string)($user['ip'] ?? '');
			if (!TextFormat::Ipv4OrEmpty->accepts($ip)) {
				throw new InvalidField('users', "Incorrect ip address specified for username $name");
			}
			$users[] = ['name' => $name, 'password' => $password, 'ip' => $ip];
		}
		return $users;
	}

	/** @return array<string,mixed>|null the radius tree to store (pinned layout), or null when no server is entered */
	private static function checkedRadius(array $values, ?DOMElement $current): ?array {
		$old = $current === null ? [] : self::radiusTree($current);
		$enable = ($values['radiusEnable'] ?? false) === true;
		$backup = $enable && ($values['radiusBackup'] ?? false) === true;
		$server = (string)($values['radiusServer'] ?? '');
		$server2 = (string)($values['radiusServer2'] ?? '');
		foreach (['radiusServer' => $server, 'radiusServer2' => $server2] as $name => $value) {
			if (!TextFormat::Ipv4OrEmpty->accepts($value)) {
				throw new InvalidField($name, 'A valid RADIUS server address must be specified.');
			}
		}
		foreach (['radiusPort', 'radiusAcctPort', 'radiusPort2', 'radiusAcctPort2'] as $name) {
			$port = (string)($values[$name] ?? '');
			if ($port !== '' && (!ctype_digit($port) || (int)$port < 1 || (int)$port > 65535)) {
				throw new InvalidField($name, 'The RADIUS ports must be valid port numbers.');
			}
		}
		$update = (string)($values['radiusAcctUpdate'] ?? '');
		if (!TextFormat::DigitsOrEmpty->accepts($update)) {
			throw new InvalidField('radiusAcctUpdate', 'The RADIUS accounting update must be a whole number.');
		}
		$secret = (string)($values['radiusSecret'] ?? '');
		$secret2 = (string)($values['radiusSecret2'] ?? '');
		foreach (['radiusSecret' => $secret, 'radiusSecret2' => $secret2] as $name => $value) {
			if (preg_match('/[\x00-\x1f\x7f]/', $value) === 1 || strlen($value) > 128) {
				throw new InvalidField($name, 'The RADIUS shared secret contains characters that are not allowed.');
			}
		}
		$secret = $secret !== '' ? $secret : (string)($old['server']['secret'] ?? '');
		$secret2 = $secret2 !== '' ? $secret2 : (string)($old['server2']['secret2'] ?? $old['server2']['secret'] ?? '');
		if ($enable && ($server === '' || $secret === '')) {
			throw new InvalidField($server === '' ? 'radiusServer' : 'radiusSecret', 'Enter the RADIUS server address and shared secret.');
		}
		if ($backup && ($server2 === '' || $secret2 === '')) {
			throw new InvalidField($server2 === '' ? 'radiusServer2' : 'radiusSecret2', 'Enter the secondary RADIUS server address and shared secret.');
		}
		if ($server === '' && $server2 === '') {
			return null;
		}
		$tree = ['nasip' => (string)($values['radiusNasIp'] ?? ''), 'acct_update' => $update];
		if ($server !== '') {
			$tree['server'] = ['ip' => $server, 'secret' => $secret, 'port' => (string)($values['radiusPort'] ?? ''),
				'acctport' => (string)($values['radiusAcctPort'] ?? '')] + ($enable ? ['enable' => true] : []);
		}
		if ($server2 !== '') {
			$tree['server2'] = ['ip' => $server2, 'secret2' => $secret2, 'port' => (string)($values['radiusPort2'] ?? ''),
				'acctport' => (string)($values['radiusAcctPort2'] ?? '')] + ($backup ? ['enable' => true] : []);
		}
		if (($values['radiusAccounting'] ?? false) === true) {
			$tree['accounting'] = true;
		}
		if (($values['radiusIssueIps'] ?? false) === true) {
			$tree['radiusissueips'] = true;
		}
		return $tree;
	}

	/** @return array<string,mixed> */
	public static function radiusTree(DOMElement $element): array {
		$node = (new DOMXPath($element->ownerDocument))->query('./radius', $element)->item(0);
		return $node instanceof DOMElement ? self::readTree($node) : [];
	}

	private static function readTree(DOMElement $node): array {
		$out = [];
		foreach ($node->childNodes as $child) {
			if ($child instanceof DOMElement) {
				$out[$child->tagName] = $child->childElementCount > 0 ? self::readTree($child) : self::radiusValue($child);
			}
		}
		return $out;
	}

	/** A radius flag is set by its empty element; any other empty element is an empty value. */
	public static function radiusValue(DOMElement $element): string|bool {
		return $element->textContent === '' && in_array($element->tagName, ['enable', 'accounting', 'radiusissueips'], true) ? true : $element->textContent;
	}

	private static function writeTree(DOMElement $node, array $tree): void {
		foreach ($tree as $name => $value) {
			$child = $node->appendChild($node->ownerDocument->createElement($name));
			if (is_array($value)) {
				self::writeTree($child, $value);
			} elseif ($value !== true) {
				$child->textContent = (string)$value;
			}
		}
	}

	private static function nextId(DOMDocument $doc): string {
		// Pinned vpn_pppoe_get_id(): the first free number from 1.
		$used = array_map(static fn(DOMElement $e): string => PppLinks::text($e, 'pppoeid') ?? '', self::elements($doc));
		$id = 1;
		while (in_array((string)$id, $used, true)) {
			$id++;
		}
		return (string)$id;
	}

	private static function element(DOMDocument $doc, string $id): ?DOMElement {
		if (preg_match('/\A[1-9][0-9]{0,3}\z/', $id) !== 1) {
			return null;
		}
		foreach (self::elements($doc) as $element) {
			if (PppLinks::text($element, 'pppoeid') === $id) {
				return $element;
			}
		}
		return null;
	}

	private static function container(DOMDocument $doc): DOMElement {
		return (new DOMXPath($doc))->query('/freesense/pppoes')->item(0) ?? $doc->documentElement->appendChild($doc->createElement('pppoes'));
	}
}
