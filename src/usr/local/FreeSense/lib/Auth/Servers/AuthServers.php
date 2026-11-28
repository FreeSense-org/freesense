<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The `system/authserver` elements of the configuration (System > User Manager > Authentication Servers), as pinned:
 * `refid`, `type`, `name`, `host` and the `ldap_*` or `radius_*` children, written in the pinned order with every unknown child
 * kept. Changes are validated before the document is touched. A stored secret is kept when the page sends none.
 */
final readonly class AuthServers {
	public const string LOCAL = 'Local Database';
	public const array TYPES = ['ldap', 'radius'];
	/** Transport name => its default port, as pinned. */
	public const array URL_TYPES = ['Standard TCP' => 389, 'STARTTLS Encrypted' => 389, 'SSL/TLS Encrypted' => 636];
	public const array SCOPES = ['one', 'subtree'];
	public const array PROTOCOL_VERSIONS = ['2', '3'];
	public const array RADIUS_PROTOCOLS = ['PAP', 'CHAP_MD5', 'MSCHAPv1', 'MSCHAPv2'];
	public const array RADIUS_SERVICES = ['both', 'auth', 'acct'];
	/** Initial attribute sets of the pinned templates. */
	public const array TEMPLATES = [
		'open' => ['desc' => 'OpenLDAP', 'user' => 'cn', 'group' => 'cn', 'member' => 'member', 'unauthenticated' => true],
		'msad' => ['desc' => 'Microsoft AD', 'user' => 'samAccountName', 'group' => 'cn', 'member' => 'memberOf', 'unauthenticated' => false],
		'edir' => ['desc' => 'Novell eDirectory', 'user' => 'cn', 'group' => 'cn', 'member' => 'uniqueMember', 'unauthenticated' => false],
	];
	public const int MAX_SERVERS = 64;
	public const int MAX_CONTAINERS = 16;
	private const array LDAP_FLAGS = ['ldap_utf8', 'ldap_nostrip_at', 'ldap_allow_unauthenticated', 'ldap_rfc2307', 'ldap_rfc2307_userdn', 'ldap_rfc2307_basedn_groups'];
	private const array LDAP_ORDER = ['ldap_caref', 'host', 'ldap_port', 'ldap_urltype', 'ldap_protver', 'ldap_scope', 'ldap_basedn', 'ldap_authcn',
		'ldap_extended_enabled', 'ldap_extended_query', 'ldap_attr_user', 'ldap_attr_group', 'ldap_attr_member', 'ldap_attr_groupobj',
		'ldap_pam_groupdn', 'ldap_utf8', 'ldap_nostrip_at', 'ldap_allow_unauthenticated', 'ldap_rfc2307', 'ldap_rfc2307_userdn',
		'ldap_rfc2307_basedn_groups', 'ldap_binddn', 'ldap_bindpw', 'ldap_timeout'];
	private const array RADIUS_ORDER = ['radius_protocol', 'host', 'radius_nasip_attribute', 'radius_secret', 'disable_radius_msg_auth',
		'radius_timeout', 'radius_auth_port', 'radius_acct_port'];

	public function __construct(private CaRefids $authorities) {}

	/** @return list<AuthServer> */
	public function all(DOMDocument $document): array {
		$servers = [];
		foreach ((new DOMXPath($document))->query('/freesense/system/authserver') as $element) {
			try {
				$values = [];
				foreach (XmlFields::elements($element) as $child) {
					$values[$child->tagName] = XmlFields::text($child, allowCdata: true);
				}
				$servers[] = new AuthServer($values);
			} catch (InvalidArgumentException) {
				// A malformed or foreign entry is neither listed nor usable.
			}
		}
		return $servers;
	}

	public function find(DOMDocument $document, string $name): ?AuthServer {
		foreach ($this->all($document) as $server) {
			if ($server->name() === $name) return $server;
		}
		return null;
	}

	public function findByRefid(DOMDocument $document, string $refid): ?AuthServer {
		foreach ($this->all($document) as $server) {
			if ($server->refid() === $refid) return $server;
		}
		return null;
	}

	/** Names a user can choose for the web sign-in: each configured server, then the Local Database. @return list<string> */
	public function names(DOMDocument $document): array {
		return [...array_map(static fn(AuthServer $server): string => $server->name(), $this->all($document)), self::LOCAL];
	}

	public function revision(DOMDocument $document): string {
		$rows = [];
		foreach ($this->all($document) as $server) {
			$values = $server->values;
			foreach (AuthServer::SECRETS as $secret) {
				if (isset($values[$secret])) $values[$secret] = hash('sha256', $values[$secret]);
			}
			$rows[] = $values;
		}
		return hash('sha256', json_encode($rows, JSON_THROW_ON_ERROR));
	}

	/** @return list<string> the places that use this server, so it cannot be removed while one remains */
	public function usedBy(DOMDocument $document, string $name): array {
		$path = new DOMXPath($document);
		$list = static fn(string $text): array => array_values(array_filter(array_map('trim', explode(',', $text)), static fn(string $item): bool => $item !== ''));
		$used = [];
		if ($path->evaluate('string(/freesense/system/webgui/authmode)') === $name) $used[] = 'web sign-in (User Manager settings)';
		foreach ($path->query('/freesense/openvpn/openvpn-server') as $server) {
			if (in_array($name, $list($path->evaluate('string(authmode)', $server)), true)) $used[] = 'an OpenVPN server';
		}
		if (in_array($name, $list($path->evaluate('string(/freesense/ipsec/client/user_source)')), true)) $used[] = 'IPsec mobile clients';
		foreach ($path->query('/freesense/captiveportal/*') as $zone) {
			foreach (['auth_server', 'auth_server2', 'radacct_server'] as $field) {
				foreach ($list($path->evaluate("string($field)", $zone)) as $entry) {
					$bare = str_contains($entry, ' - ') ? substr($entry, strpos($entry, ' - ') + 3) : $entry;
					if ($bare === $name) {
						$used[] = 'a captive portal zone';
						break 3;
					}
				}
			}
		}
		return array_values(array_unique($used));
	}

	/** @return array<string,string> choices for the peer certificate authority */
	public function caChoices(DOMDocument $document): array {
		return ['global' => 'Global Root CA List'] + $this->authorities->choices($document);
	}

	/**
	 * Create or change an LDAP server. `$id` is empty for a new one.
	 * @param array<string,mixed> $fields the fields of the page; a blank bind password keeps the stored one
	 * @throws InvalidField|DomainException
	 */
	public function saveLdap(DOMDocument $document, string $revision, string $id, array $fields): string {
		$this->requireRevision($document, $revision);
		$existing = $this->existing($document, $id, 'ldap');
		$this->requireName($document, (string)$fields['name'], $existing);
		$values = $this->ldapValues($document, $fields, $existing);
		$flags = [];
		foreach (self::LDAP_FLAGS as $flag) {
			$flags[$flag] = $fields[$flag] === true;
		}
		return $this->write($document, $existing, 'ldap', (string)$fields['name'], $values, $flags, self::LDAP_ORDER);
	}

	/**
	 * Validate the LDAP fields and give the text children they store. Also used to test a server before it is saved.
	 * @param array<string,mixed> $fields
	 * @return array<string,string>
	 * @throws InvalidField
	 */
	public function ldapValues(DOMDocument $document, array $fields, ?AuthServer $existing): array {
		$containers = array_values(array_filter(array_map('trim', explode(';', (string)$fields['ldapauthcontainers'])), static fn(string $part): bool => $part !== ''));
		if ($containers === [] || count($containers) > self::MAX_CONTAINERS) {
			throw new InvalidField('ldapauthcontainers', 'Enter 1 to ' . self::MAX_CONTAINERS . ' containers, separated by semicolons.');
		}
		foreach ($containers as $container) {
			if (preg_match('/\A[^\x00-\x1f\x7f]{1,256}\z/u', $container) !== 1) {
				throw new InvalidField('ldapauthcontainers', 'A container contains characters that are not allowed.');
			}
		}
		$caref = (string)$fields['ldap_caref'];
		if ($caref !== '' && $caref !== 'global' && !$this->authorities->has($document, $caref)) {
			throw new InvalidField('ldap_caref', 'Choose one of the configured certificate authorities.');
		}
		$extended = $fields['ldap_extended_enabled'] === true;
		if ($extended && trim((string)$fields['ldap_extended_query']) === '') {
			throw new InvalidField('ldap_extended_query', 'Enter the extended query or turn it off.');
		}
		$anonymous = $fields['ldap_anon'] === true;
		$stored = $existing?->text('ldap_bindpw') ?? '';
		if (!$anonymous) {
			if (trim((string)$fields['ldap_binddn']) === '') throw new InvalidField('ldap_binddn', 'Enter the bind user DN or use anonymous binds.');
			if ((string)$fields['ldap_bindpw'] === '' && $stored === '') throw new InvalidField('ldap_bindpw', 'Enter the bind password or use anonymous binds.');
		}
		$path = new DOMXPath($document);
		if ($path->evaluate('boolean(/freesense/system/webgui/shellauth)') && $path->evaluate('string(/freesense/system/webgui/authmode)') === (string)$fields['name']
			&& trim((string)$fields['ldap_pam_groupdn']) === '') {
			throw new InvalidField('ldap_pam_groupdn', 'Shell authentication is on for this server, so the group DN is required.');
		}
		return ['ldap_caref' => $caref, 'host' => (string)$fields['ldap_host'], 'ldap_port' => (string)$fields['ldap_port'],
			'ldap_urltype' => (string)$fields['ldap_urltype'], 'ldap_protver' => (string)$fields['ldap_protver'], 'ldap_scope' => (string)$fields['ldap_scope'],
			'ldap_basedn' => (string)$fields['ldap_basedn'], 'ldap_authcn' => implode(';', $containers),
			'ldap_extended_enabled' => $extended ? 'yes' : '', 'ldap_extended_query' => $extended ? trim((string)$fields['ldap_extended_query']) : '',
			'ldap_attr_user' => (string)$fields['ldap_attr_user'], 'ldap_attr_group' => (string)$fields['ldap_attr_group'],
			'ldap_attr_member' => (string)$fields['ldap_attr_member'],
			'ldap_attr_groupobj' => (string)$fields['ldap_attr_groupobj'] === '' ? 'posixGroup' : (string)$fields['ldap_attr_groupobj'],
			'ldap_pam_groupdn' => (string)$fields['ldap_pam_groupdn'],
			'ldap_binddn' => $anonymous ? '' : (string)$fields['ldap_binddn'],
			'ldap_bindpw' => $anonymous ? '' : ((string)$fields['ldap_bindpw'] === '' ? $stored : (string)$fields['ldap_bindpw']),
			'ldap_timeout' => (string)$fields['ldap_timeout']];
	}

	/**
	 * @param array<string,mixed> $fields
	 * @throws InvalidField|DomainException
	 */
	public function saveRadius(DOMDocument $document, string $revision, string $id, array $fields): string {
		$this->requireRevision($document, $revision);
		$existing = $this->existing($document, $id, 'radius');
		$this->requireName($document, (string)$fields['name'], $existing);
		$values = $this->radiusValues($fields, $existing);
		return $this->write($document, $existing, 'radius', (string)$fields['name'], $values,
			['disable_radius_msg_auth' => $fields['disable_radius_msg_auth'] === true], self::RADIUS_ORDER);
	}

	/**
	 * @param array<string,mixed> $fields
	 * @return array<string,string>
	 * @throws InvalidField
	 */
	public function radiusValues(array $fields, ?AuthServer $existing): array {
		$stored = $existing?->text('radius_secret') ?? '';
		if ((string)$fields['radius_secret'] === '' && $stored === '') throw new InvalidField('radius_secret', 'Enter the shared secret.');
		$nas = (string)$fields['radius_nasip_attribute'];
		if ($nas !== '' && filter_var($nas, FILTER_VALIDATE_IP) === false && preg_match('/\A[a-z0-9_]{1,32}\z/', $nas) !== 1) {
			throw new InvalidField('radius_nasip_attribute', 'Choose an interface or enter an IP address.');
		}
		$services = (string)$fields['radius_srvcs'];
		return ['radius_protocol' => (string)$fields['radius_protocol'], 'host' => (string)$fields['radius_host'], 'radius_nasip_attribute' => $nas,
			'radius_secret' => (string)$fields['radius_secret'] === '' ? $stored : (string)$fields['radius_secret'],
			'radius_timeout' => (string)$fields['radius_timeout'],
			'radius_auth_port' => $services === 'acct' ? '' : (string)$fields['radius_auth_port'],
			'radius_acct_port' => $services === 'auth' ? '' : (string)$fields['radius_acct_port']];
	}

	/** @throws DomainException when the server is unknown or in use */
	public function delete(DOMDocument $document, string $revision, string $id): void {
		$this->requireRevision($document, $revision);
		$server = $this->findByRefid($document, $id) ?? throw new DomainException('That authentication server no longer exists.');
		$used = $this->usedBy($document, $server->name());
		if ($used !== []) {
			throw new DomainException('Authentication server ' . $server->name() . ' is in use by ' . implode(', ', $used) . ' and cannot be deleted.');
		}
		foreach (iterator_to_array((new DOMXPath($document))->query('/freesense/system/authserver[refid=' . DOMXPath::quote($id) . ']')) as $element) {
			$element->parentNode->removeChild($element);
		}
	}

	private function requireRevision(DOMDocument $document, string $revision): void {
		if (!hash_equals($this->revision($document), $revision)) throw new DomainException('The authentication servers changed. Refresh before saving.');
	}

	private function existing(DOMDocument $document, string $id, string $type): ?AuthServer {
		if ($id === '') {
			if (count($this->all($document)) >= self::MAX_SERVERS) throw new DomainException('The limit of ' . self::MAX_SERVERS . ' authentication servers is reached.');
			return null;
		}
		$server = $this->findByRefid($document, $id) ?? throw new DomainException('That authentication server no longer exists.');
		if ($server->type() !== $type) throw new DomainException('The type of an authentication server cannot be changed.');
		return $server;
	}

	private function requireName(DOMDocument $document, string $name, ?AuthServer $existing): void {
		if ($existing !== null) {
			if ($existing->name() !== $name) throw new InvalidField('name', 'The name of an authentication server cannot be changed.');
			return;
		}
		if (preg_match('/\A[^\x00-\x1f\x7f,]{1,64}\z/u', $name) !== 1 || trim($name) !== $name) {
			throw new InvalidField('name', 'Use 1 to 64 characters without commas or control characters.');
		}
		if (strcasecmp($name, self::LOCAL) === 0 || $this->find($document, $name) !== null) {
			throw new InvalidField('name', 'An authentication server with this name already exists.');
		}
	}

	/**
	 * @param array<string,string> $values text children, written in `$order`; an empty value removes the child
	 * @param array<string,bool> $flags empty-element flags
	 * @param list<string> $order
	 */
	private function write(DOMDocument $document, ?AuthServer $existing, string $type, string $name, array $values, array $flags, array $order): string {
		$path = new DOMXPath($document);
		if ($existing !== null) {
			$element = $path->query('/freesense/system/authserver[refid=' . DOMXPath::quote($existing->refid()) . ']')->item(0);
			$refid = $existing->refid();
		} else {
			$system = $path->query('/freesense/system')->item(0);
			if (!$system instanceof DOMElement) throw new DomainException('The system configuration section is missing.');
			$element = $system->appendChild($document->createElement('authserver'));
			$refid = bin2hex(random_bytes(7));
			foreach (['refid' => $refid, 'type' => $type, 'name' => $name] as $key => $text) {
				$element->appendChild($document->createElement($key))->textContent = $text;
			}
		}
		foreach ($order as $key) {
			$child = null;
			foreach ($element->childNodes as $node) {
				if ($node instanceof DOMElement && $node->tagName === $key) $child = $node;
			}
			if (isset($flags[$key])) {
				if (!$flags[$key] && $child !== null) $element->removeChild($child);
				if ($flags[$key] && $child === null) $element->appendChild($document->createElement($key));
				continue;
			}
			$text = $values[$key] ?? '';
			if ($text === '') {
				if ($child !== null) $element->removeChild($child);
				continue;
			}
			if ($child === null) $child = $element->appendChild($document->createElement($key));
			$child->textContent = $text;
		}
		return $refid;
	}
}
