<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Networking;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The System > Advanced > Networking settings as stored in 1.2: Boolean switches are empty elements of `system` (present
 * means on), and the DHCPv6 identifier is `system/global-v6duid`. Saving touches only these elements. The 1.2 elements for
 * IPv6 over IPv4 tunnelling (`diag/ipv6nat`) and the if_pppoe driver (`system/use_if_pppoe`) are not edited here and stay in
 * the file exactly as imported.
 *
 * Allow IPv6 is on by default in 2.0 (fresh installations and documents written before the switch had an effect keep IPv6).
 * Turning it off removes the pinned `ipv6allow` element and records the additive `noipv6allow` marker; the 1.2 importer adds
 * the marker to a pinned file without `ipv6allow`, which pinned 1.2 ran with IPv6 blocked. `ipv6allow` wins over the marker.
 */
final readonly class NetworkingSettings {
	public const array FLAGS = ['radvddebug', 'dhcp6debug', 'dhcp6norelease', 'ipv6allow', 'prefer_ipv4', 'ipv6dontcreatelocaldns',
		'sharednet', 'ip_change_kill_states'];
	private const string DUID = 'global-v6duid';
	/** The additive 2.0 marker of an explicit "Allow IPv6" off (see the class comment). */
	public const string IPV6_OFF = 'noipv6allow';
	/**
	 * Settings that are saved now and used by a service that is not part of 2.0 yet, by form field. None are left: the DHCPv6
	 * client (dhcpcd, Network\Dhcp6\Dhcp6Service) uses DHCP6 Debug, "Do not allow PD/Address release" and the DUID.
	 */
	public const array DEFERRED = [];

	/** @param array<string,bool> $flags every name in FLAGS */
	public function __construct(public array $flags, public ?Dhcp6Duid $duid) {
		if (array_keys($flags) !== self::FLAGS || array_any($flags, static fn(mixed $on): bool => !is_bool($on))) {
			throw new InvalidArgumentException('Provide every networking switch as a Boolean.');
		}
	}

	public function flag(string $name): bool {
		return $this->flags[$name];
	}

	public static function fromDocument(DOMDocument $doc): self {
		$system = self::system($doc, false);
		$flags = [];
		foreach (self::FLAGS as $name) {
			$flags[$name] = XmlFields::child($system, $name) !== null;
		}
		$flags['ipv6allow'] = self::ipv6Allowed($doc);
		$stored = $system === null ? null : XmlFields::child($system, self::DUID);
		$duid = null;
		if ($stored !== null) {
			try {
				$duid = Dhcp6Duid::parse(XmlFields::text($stored));
			} catch (InvalidField|InvalidArgumentException) {
				$duid = null;
			}
		}
		return new self($flags, $duid);
	}

	/** Whether IPv6 is allowed: the pinned element is present, or no explicit off marker was recorded. */
	public static function ipv6Allowed(DOMDocument $doc): bool {
		$system = self::system($doc, false);
		return $system === null || XmlFields::child($system, 'ipv6allow') !== null || XmlFields::child($system, self::IPV6_OFF) === null;
	}

	/** Validate a submission (the form values) against the current settings. */
	public static function fromSubmission(array $values): self {
		$flags = [];
		foreach (self::FLAGS as $name) {
			$flags[$name] = ($values[$name] ?? false) === true;
		}
		return new self($flags, Dhcp6Duid::fromParts((int)($values['ipv6duidtype'] ?? 0), $values));
	}

	/**
	 * Imported 1.2 options this page no longer edits (IPv6 over IPv4 tunnelling, the if_pppoe driver). They stay in the file.
	 * @return array<string,bool>
	 */
	public static function keptWithoutEditor(DOMDocument $doc): array {
		$x = new DOMXPath($doc);
		return ['ipv6nat' => $x->query('/freesense/diag/ipv6nat')->length > 0, 'use_if_pppoe' => $x->query('/freesense/system/use_if_pppoe')->length > 0];
	}

	public function revision(): string {
		return hash('sha256', "freesense-advanced-network-v1\n" . json_encode([$this->flags, $this->duid?->value], JSON_THROW_ON_ERROR));
	}

	/** Write the changes only; an unchanged setting leaves its element, and everything else in the file, untouched. */
	public function applyTo(DOMDocument $doc): void {
		$current = self::fromDocument($doc);
		foreach (self::FLAGS as $name) {
			if ($current->flags[$name] === $this->flags[$name]) {
				continue;
			}
			if ($this->flags[$name]) {
				self::system($doc, true)->appendChild($doc->createElement($name));
			} else {
				$node = XmlFields::child(self::system($doc, false), $name);
				$node?->parentNode?->removeChild($node);
			}
			if ($name === 'ipv6allow') {
				$marker = XmlFields::child(self::system($doc, false), self::IPV6_OFF);
				if ($this->flags[$name]) {
					$marker?->parentNode?->removeChild($marker);
				} elseif ($marker === null) {
					self::system($doc, true)->appendChild($doc->createElement(self::IPV6_OFF));
				}
			}
		}
		if ($current->duid?->value === $this->duid?->value) {
			return;
		}
		$node = XmlFields::child(self::system($doc, false), self::DUID);
		if ($this->duid === null) {
			$node?->parentNode?->removeChild($node);
			return;
		}
		$node ??= self::system($doc, true)->appendChild($doc->createElement(self::DUID));
		$node->textContent = $this->duid->value;
	}

	private static function system(DOMDocument $doc, bool $create): ?DOMElement {
		$found = (new DOMXPath($doc))->query('/freesense/system');
		if ($found->length > 1) {
			throw new InvalidArgumentException('Ambiguous system configuration.');
		}
		$node = $found->item(0);
		if ($node === null && $create) {
			$node = $doc->documentElement->appendChild($doc->createElement('system'));
		}
		return $node;
	}
}
