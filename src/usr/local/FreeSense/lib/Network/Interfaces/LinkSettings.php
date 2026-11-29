<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;

/** MAC address, MTU, MSS and speed/duplex of one interface (`spoofmac`, `mtu`, `mss`, `media`, `mediaopt`), as in 1.2. */
final readonly class LinkSettings {
	public const array FIELDS = ['spoofmac', 'mtu', 'mss', 'mediaopt'];
	private const string PSEUDO = '/\A(?:ovpn[cs]|tun|tap|wg|tun_wg|gif|gre|ipsec|enc|ppp|pppoe|pptp|l2tp)[0-9]/';
	private Closure $command;

	/** @param ?Closure(list<string>): CommandOutput $command */
	public function __construct(?Closure $command = null) {
		$this->command = $command ?? CommandOutput::read(...);
	}

	/** @return array{spoofmac:string,mtu:string,mss:string,mediaopt:string} as saved; `mediaopt` is "media mediaopt" */
	public static function saved(DOMElement $element): array {
		$path = new DOMXPath($element->ownerDocument);
		$text = static fn(string $name): string => trim((string)$path->evaluate("string(./$name)", $element));
		return ['spoofmac' => $text('spoofmac'), 'mtu' => $text('mtu'), 'mss' => $text('mss'),
			'mediaopt' => rtrim($text('media') . ' ' . $text('mediaopt'))];
	}

	/** The saved values with what this device allows. */
	public function view(DOMDocument $doc, DOMElement $element, string $role, string $device, bool $present): array {
		$vlan = self::vlanParent($doc, $device) !== null;
		return self::saved($element) + [
			'macEditable' => preg_match(self::PSEUDO, $device) !== 1 && !$vlan,
			'vlan' => $vlan,
			'bridgeMember' => self::bridged($doc, $role),
			'mediaChoices' => $present ? $this->media($device) : [],
		];
	}

	/** @return list<string> the "media [mediaopt]" combinations the adapter reports */
	public function media(string $device): array {
		if (!InterfaceBinding::validDevice($device)) {
			return [];
		}
		try {
			$output = ($this->command)(['/sbin/ifconfig', '-m', $device]);
		} catch (\RuntimeException) {
			return [];
		}
		$choices = [];
		foreach (explode("\n", $output->stdout) as $line) {
			if (preg_match('/^\s+media (\S+)(?: mediaopt (\S+))?\s*$/', $line, $match) === 1) {
				$choices[] = rtrim($match[1] . ' ' . ($match[2] ?? ''));
			}
		}
		return array_values(array_unique($choices));
	}

	/**
	 * Check and write the fields present in `$values`.
	 * @param array<string,mixed> $values
	 * @param array<string,array<string,mixed>> $devices observed ports
	 */
	public function save(DOMDocument $doc, DOMElement $element, string $role, string $device, array $values, array $devices, string $type6): void {
		$current = self::saved($element);
		$next = $current;
		foreach (self::FIELDS as $name) {
			if (array_key_exists($name, $values)) {
				$next[$name] = trim((string)$values[$name]);
			}
		}
		if ($next['spoofmac'] !== $current['spoofmac']) {
			$next['spoofmac'] = strtolower(str_replace('-', ':', $next['spoofmac']));
		}
		$parent = self::vlanParent($doc, $device);
		if ($next['spoofmac'] !== '' && $next['spoofmac'] !== $current['spoofmac']) {
			if ($parent !== null) {
				throw new InvalidField('spoofmac', 'The MAC address of a VLAN interface must be set on its parent interface.');
			}
			if (preg_match(self::PSEUDO, $device) === 1) {
				throw new InvalidField('spoofmac', 'This interface type has no MAC address to change.');
			}
			if (preg_match('/\A[0-9a-f]{2}(?::[0-9a-f]{2}){5}\z/D', $next['spoofmac']) !== 1 || (hexdec(substr($next['spoofmac'], 0, 2)) & 1) === 1
				|| $next['spoofmac'] === '00:00:00:00:00:00') {
				throw new InvalidField('spoofmac', 'A valid unicast MAC address must be specified.');
			}
		}
		if ($next['mtu'] !== '' && $next['mtu'] !== $current['mtu']) {
			$this->checkMtu($doc, $role, $device, $next['mtu'], $devices, $type6, $parent);
		}
		if ($next['mss'] !== '' && $next['mss'] !== $current['mss'] && (!ctype_digit($next['mss']) || (int)$next['mss'] < 576 || (int)$next['mss'] > 65535)) {
			throw new InvalidField('mss', 'The MSS must be an integer between 576 and 65535 bytes.');
		}
		if ($next['mediaopt'] !== '' && $next['mediaopt'] !== $current['mediaopt'] && !in_array($next['mediaopt'], $this->media($device), true)) {
			throw new InvalidField('mediaopt', 'Choose a speed and duplex mode this adapter supports.');
		}
		foreach (['spoofmac', 'mtu', 'mss'] as $name) {
			if ($next[$name] !== $current[$name]) {
				InterfaceAssignments::put($element, $name, $next[$name] === '' ? null : $next[$name]);
			}
		}
		if ($next['mediaopt'] !== $current['mediaopt']) {
			[$media, $option] = explode(' ', $next['mediaopt'], 2) + [1 => ''];
			InterfaceAssignments::put($element, 'media', $media === '' ? null : $media);
			InterfaceAssignments::put($element, 'mediaopt', $option === '' ? null : $option);
		}
	}

	private function checkMtu(DOMDocument $doc, string $role, string $device, string $mtu, array $devices, string $type6, ?string $parent): void {
		if (self::bridged($doc, $role)) {
			throw new InvalidField('mtu', 'This interface is a bridge member, its MTU is controlled by its parent bridge interface.');
		}
		[$min, $max] = str_starts_with($device, 'gif') ? [1280, 8192] : ($type6 === '6rd' || $type6 === '6to4' ? [1300, 9000] : [576, 9000]);
		if (!ctype_digit($mtu) || (int)$mtu < $min || (int)$mtu > $max) {
			throw new InvalidField('mtu', "The MTU must be between $min and $max bytes.");
		}
		$path = new DOMXPath($doc);
		if ($parent !== null) {
			$limit = 0;
			foreach ($path->query('/freesense/interfaces/*[mtu]') as $other) {
				if (trim((string)$path->evaluate('string(if)', $other)) === $parent) {
					$limit = (int)$path->evaluate('string(mtu)', $other);
				}
			}
			$limit = $limit ?: (int)($devices[$parent]['mtu'] ?? 0);
			if ($limit > 0 && (int)$mtu > $limit) {
				throw new InvalidField('mtu', 'The MTU of a VLAN cannot be greater than that of its parent interface.');
			}
			return;
		}
		foreach ($path->query('/freesense/interfaces/*[mtu]') as $other) {
			$child = trim((string)$path->evaluate('string(if)', $other));
			if ($other->nodeName !== $role && self::vlanParent($doc, $child) === $device && (int)$path->evaluate('string(mtu)', $other) > (int)$mtu) {
				throw new InvalidField('mtu', 'Interface ' . strtoupper($other->nodeName) . ' (VLAN) has its MTU set to a larger value.');
			}
		}
	}

	/** The port under a VLAN device, or null for any other device. */
	public static function vlanParent(DOMDocument $doc, string $device): ?string {
		$path = new DOMXPath($doc);
		foreach ($path->query('/freesense/vlans/vlan') as $vlan) {
			if (trim((string)$path->evaluate('string(vlanif)', $vlan)) === $device) {
				return trim((string)$path->evaluate('string(if)', $vlan)) ?: null;
			}
		}
		return preg_match('/\A([a-z]+[0-9]+)\.[0-9]+\z/D', $device, $match) === 1 ? $match[1] : null;
	}

	private static function bridged(DOMDocument $doc, string $role): bool {
		foreach ((new DOMXPath($doc))->query('/freesense/bridges/bridged/members') as $members) {
			if (in_array($role, array_map('trim', explode(',', $members->textContent)), true)) {
				return true;
			}
		}
		return false;
	}
}
