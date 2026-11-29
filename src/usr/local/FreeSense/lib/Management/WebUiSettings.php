<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Auth\LanManagement;
use FreeSense\Config\XmlFields;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Network\Interfaces\LanAddress;
use InvalidArgumentException;
use RuntimeException;

/**
 * The additive `lan_webui` section: `mode` (enabled|disabled, absent = default) and an optional `port` (default 443).
 * The default is on once an enabled administrator has a password and the LAN has a static IPv4 address.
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
			if (isset($seen[$field->tagName]) || !in_array($field->tagName, ['mode', 'port'], true)) {
				throw new InvalidArgumentException('Invalid WebUI setting.');
			}
			$seen[$field->tagName] = true;
			$text = XmlFields::text($field);
			if ($field->tagName === 'mode' && in_array($text, ['enabled', 'disabled'], true)) {
				$mode = $text;
			} elseif ($field->tagName === 'port' && ctype_digit($text) && (string)(int)$text === $text && PortRange::validPort((int)$text)) {
				$port = (int)$text;
			} else {
				throw new InvalidArgumentException('Invalid WebUI setting.');
			}
		}
		return [$mode, $port];
	}

	public static function resolve(DOMDocument $doc): WebUiResolution {
		[$mode, $port] = self::read($doc);
		if ($mode === 'disabled') {
			return new WebUiResolution(WebUiState::Disabled, $mode, $port);
		}
		$state = self::prerequisites($doc, $port);
		if (!$state instanceof WebUiResolution) {
			return new WebUiResolution($state, $mode, $port);
		}
		return new WebUiResolution($mode === 'enabled' ? WebUiState::Active : WebUiState::Pending, $mode, $port,
			$state->device, $state->address, $state->prefix, $state->client,
			!(new DOMXPath($doc))->evaluate('boolean(/freesense/system/webgui/disablehsts)'), self::lockout($doc, $port));
	}

	/** The 1.2 anti-lockout ports: the WebUI, and Secure Shell when it is configured, unless the rule is disabled. */
	private static function lockout(DOMDocument $doc, int $port): array {
		$xpath = new DOMXPath($doc);
		if ($xpath->evaluate('boolean(/freesense/system/webgui/noantilockout)')) {
			return [];
		}
		$ports = [$port];
		if (trim($xpath->evaluate('string(/freesense/system/ssh/enable)')) !== '') {
			$ssh = trim($xpath->evaluate('string(/freesense/system/ssh/port)'));
			$ports[] = ctype_digit($ssh) && PortRange::validPort((int)$ssh) ? (int)$ssh : 22;
		}
		return array_values(array_unique($ports));
	}

	/** The administrator and LAN conditions, ignoring the saved mode. A resolution (Pending) means they hold. */
	public static function prerequisites(DOMDocument $doc, int $port): WebUiState|WebUiResolution {
		if (!self::administratorPassword($doc)) {
			return WebUiState::NoPassword;
		}
		try {
			[$device, $address, $prefix] = LanManagement::binding($doc);
			$client = LanAddress::network("$address/$prefix");
			LanManagement::validateNetwork($device, $address, $prefix, $client, $port);
		} catch (InvalidArgumentException|DomainException|RuntimeException) {
			return WebUiState::LanUnassigned;
		}
		return new WebUiResolution(WebUiState::Pending, null, $port, $device, $address, $prefix, $client);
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
		while ($node->firstChild !== null) {
			$node->removeChild($node->firstChild);
		}
		$node->appendChild($doc->createElement('mode', $mode));
		if ($port !== self::DEFAULT_PORT) {
			$node->appendChild($doc->createElement('port', (string)$port));
		}
	}
}
