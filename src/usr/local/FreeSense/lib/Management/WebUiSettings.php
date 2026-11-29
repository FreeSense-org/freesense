<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Auth\LanManagement;
use FreeSense\Config\XmlFields;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use InvalidArgumentException;
use RuntimeException;

/**
 * The additive `lan_webui` section: `mode` (enabled|disabled, absent = default), an optional `port` (default 443) and, for a
 * single-interface appliance, optional `sources` (ManagementSources). The default is on once an enabled administrator has a
 * password and the management interface (the LAN, or the only interface) has a static or DHCP IPv4 address.
 */
final class WebUiSettings {
	public const string SECTION = 'lan_webui';
	public const int DEFAULT_PORT = 443;

	private static function section(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="' . self::SECTION . '"]');
		if ($nodes->length > 1) {
			throw new InvalidArgumentException('Ambiguous WebUI settings.');
		}
		return $nodes->item(0);
	}

	/** @return array{0: ?string, 1: int} */
	private static function read(DOMDocument $doc): array {
		$node = self::section($doc);
		$mode = null;
		$port = self::DEFAULT_PORT;
		$seen = [];
		foreach ($node === null ? [] : XmlFields::elements($node) as $field) {
			if (isset($seen[$field->tagName]) || !in_array($field->tagName, ['mode', 'port', 'sources'], true)) {
				throw new InvalidArgumentException('Invalid WebUI setting.');
			}
			$seen[$field->tagName] = true;
			$text = XmlFields::text($field);
			if ($field->tagName === 'sources') {
				ManagementSources::parse(preg_split('/\s+/', trim($text)) ?: []);
			} elseif ($field->tagName === 'mode' && in_array($text, ['enabled', 'disabled'], true)) {
				$mode = $text;
			} elseif ($field->tagName === 'port' && ctype_digit($text) && (string)(int)$text === $text && PortRange::validPort((int)$text)) {
				$port = (int)$text;
			} else {
				throw new InvalidArgumentException('Invalid WebUI setting.');
			}
		}
		return [$mode, $port];
	}

	/** @param ?Closure(string): ?string $addresses the address a DHCP interface holds now (ManagementAddress) */
	public static function resolve(DOMDocument $doc, ?Closure $addresses = null): WebUiResolution {
		[$mode, $port] = self::read($doc);
		if ($mode === 'disabled') {
			return new WebUiResolution(WebUiState::Disabled, $mode, $port);
		}
		$state = self::prerequisites($doc, $port, $addresses);
		if (!$state instanceof WebUiResolution) {
			return new WebUiResolution($state, $mode, $port);
		}
		return new WebUiResolution($mode === 'enabled' ? WebUiState::Active : WebUiState::Pending, $mode, $port,
			$state->device, $state->address, $state->prefix, $state->client,
			!(new DOMXPath($doc))->evaluate('boolean(/freesense/system/webgui/disablehsts)'), self::lockout($doc, $port),
			$state->dynamic, $state->sources);
	}

	/** The 1.2 anti-lockout ports: the WebUI, and Secure Shell when it is configured, unless the rule is disabled. */
	private static function lockout(DOMDocument $doc, int $port): array {
		if ((new DOMXPath($doc))->evaluate('boolean(/freesense/system/webgui/noantilockout)')) {
			return [];
		}
		$ssh = self::sshPort($doc);
		return array_values(array_unique($ssh === null ? [$port] : [$port, $ssh]));
	}

	private static function sshPort(DOMDocument $doc): ?int {
		$xpath = new DOMXPath($doc);
		if (trim($xpath->evaluate('string(/freesense/system/ssh/enable)')) === '') {
			return null;
		}
		$port = trim($xpath->evaluate('string(/freesense/system/ssh/port)'));
		return ctype_digit($port) && PortRange::validPort((int)$port) ? (int)$port : 22;
	}

	/**
	 * Secure Shell of a single-interface appliance while the WebUI permit is not part of the policy: 1.2 kept the anti-lockout
	 * rule for it whatever the web server did, and no LAN rule passes it here.
	 * @return ?array<string,mixed> the permit tuple (ManagementPermit)
	 */
	public static function shellBinding(DOMDocument $doc): ?array {
		if (!ApplianceTopology::of($doc)->single || (new DOMXPath($doc))->evaluate('boolean(/freesense/system/webgui/noantilockout)')) {
			return null;
		}
		$ssh = self::sshPort($doc);
		if ($ssh === null) {
			return null;
		}
		try {
			[, $port] = self::read($doc);
			$where = self::interface($doc, static fn(): ?string => null);
		} catch (InvalidArgumentException|DomainException|RuntimeException) {
			return null;
		}
		return (new WebUiResolution(WebUiState::Active, null, $port, $where->device, $where->address, $where->prefix, $where->client,
			lockout: [$ssh], dynamic: $where->dynamic, sources: $where->sources))->binding();
	}

	/**
	 * The administrator and interface conditions, ignoring the saved mode. A resolution (Pending) means they hold.
	 * @param ?Closure(string): ?string $addresses
	 */
	public static function prerequisites(DOMDocument $doc, int $port, ?Closure $addresses = null): WebUiState|WebUiResolution {
		if (!self::administratorPassword($doc)) {
			return WebUiState::NoPassword;
		}
		try {
			$where = self::interface($doc, $addresses ?? ManagementAddress::observe(...));
			if (!PortRange::validPort($port)) {
				return WebUiState::LanUnassigned;
			}
			if (!$where->dynamic) {
				LanManagement::validateNetwork((string)$where->device, (string)$where->address, (int)$where->prefix, (string)$where->client, $port);
			}
		} catch (InvalidArgumentException|DomainException|RuntimeException) {
			return WebUiState::LanUnassigned;
		}
		return new WebUiResolution(WebUiState::Pending, null, $port, $where->device, $where->address, $where->prefix, $where->client,
			dynamic: $where->dynamic, sources: $where->sources);
	}

	/** The management interface and its address, as a Pending resolution without a port. */
	private static function interface(DOMDocument $doc, Closure $addresses): WebUiResolution {
		$topology = ApplianceTopology::of($doc);
		$binding = $topology->management($doc);
		$sources = $topology->single ? ManagementSources::of($doc) : null;
		if (trim($binding->field('ipaddr') ?? '') === 'dhcp') {
			if (!InterfaceBinding::validDevice($binding->device)) {
				throw new InvalidArgumentException('Invalid management device.');
			}
			return new WebUiResolution(WebUiState::Pending, null, self::DEFAULT_PORT, $binding->device, $addresses($binding->device),
				dynamic: true, sources: $sources);
		}
		[$address, $prefix] = $binding->configuredStaticIpv4();
		if ($prefix === null) {
			throw new InvalidArgumentException('A static IPv4 prefix is required.');
		}
		return new WebUiResolution(WebUiState::Pending, null, self::DEFAULT_PORT, $binding->device, $address, (int)$prefix,
			LanAddress::network("$address/$prefix"), sources: $sources);
	}

	/** An enabled member of `admins` (or the default `admin`, UID 0) with a stored bcrypt or sha512-crypt hash. */
	public static function administratorPassword(DOMDocument $doc): bool {
		$path = new DOMXPath($doc);
		$admins = [];
		foreach ($path->query('/freesense/system/group[name="admins"]/member') as $member) {
			$admins[trim($member->textContent)] = true;
		}
		foreach ($path->query('/freesense/system/user') as $user) {
			$hash = trim((string)$path->evaluate('string(bcrypt-hash)', $user));
			$uid = trim((string)$path->evaluate('string(uid)', $user));
			$name = trim((string)$path->evaluate('string(name)', $user));
			if (preg_match('/\A\$(?:2[abxy]|6)\$[^\s]{16,}\z/', $hash) && !$path->evaluate('boolean(disabled)', $user)
				&& (isset($admins[$uid]) || ($name === 'admin' && $uid === '0'))) {
				return true;
			}
		}
		return false;
	}

	/** Save the choice. A null port keeps the saved one. Call inside the configuration write lock. */
	public static function setMode(DOMDocument $doc, string $mode, ?int $port = null): void {
		if (!in_array($mode, ['enabled', 'disabled'], true) || ($port !== null && !PortRange::validPort($port))) {
			throw new InvalidArgumentException('Invalid WebUI setting.');
		}
		[, $saved] = self::read($doc);
		$port ??= $saved;
		$node = self::section($doc) ?? $doc->documentElement->appendChild($doc->createElement(self::SECTION));
		$kept = null;
		foreach (iterator_to_array($node->childNodes) as $child) {
			if ($child instanceof DOMElement && $child->tagName === 'sources') {
				$kept = $child;
			}
			$node->removeChild($child);
		}
		$node->appendChild($doc->createElement('mode', $mode));
		if ($port !== self::DEFAULT_PORT) {
			$node->appendChild($doc->createElement('port', (string)$port));
		}
		if ($kept !== null) {
			$node->appendChild($kept);
		}
	}

	/**
	 * Replace the management networks of a single-interface appliance; an empty list returns the default (private ranges).
	 * Call inside the configuration write lock.
	 * @param list<string> $networks
	 */
	public static function setSources(DOMDocument $doc, array $networks): void {
		$networks = $networks === [] ? [] : ManagementSources::parse($networks);
		self::read($doc);
		$node = self::section($doc) ?? $doc->documentElement->appendChild($doc->createElement(self::SECTION));
		foreach (XmlFields::elements($node) as $field) {
			if ($field->tagName === 'sources') {
				$node->removeChild($field);
			}
		}
		if ($networks !== []) {
			$node->appendChild($doc->createElement('sources', implode(' ', $networks)));
		}
	}
}
