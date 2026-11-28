<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Dhcp6;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Ppp\PppLink;
use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * The stored DHCPv6 or SLAAC client settings of one enabled interface, in the pinned 1.2 element names and meanings
 * (`ipaddrv6=dhcp6|slaac`, `dhcp6*`, `adv_dhcp6_*`, `slaacusev4iface`), plus the interfaces that track it (`ipaddrv6=track6`,
 * `track6-interface`, `track6-prefix-id`). Reading never changes the document. `iaid` is the 1.2 dhcp6c identity counter: the
 * position of this interface among the enabled DHCPv6 and SLAAC interfaces, in document order.
 */
final readonly class Dhcp6ClientSettings {
	public const array MODES = ['dhcp6', 'slaac'];
	/** Switches of the DHCP6 Client Configuration panel: an element that is present means on. */
	public const array FLAGS = ['adv_dhcp6_config_advanced', 'adv_dhcp6_config_file_override', 'dhcp6usev4iface', 'dhcp6prefixonly',
		'dhcp6-ia-pd-send-hint', 'dhcp6withoutra', 'dhcp6vlanenable'];
	/** The 1.2 delegation size choices: the stored value is the sla-len (64 minus the delegated prefix length), or `none`. */
	public const int MAX_PD_LENGTH = 16;
	/** 802.1p priorities of the pinned VLAN priority list, by stored word. */
	public const array VLAN_PRIORITIES = ['bk' => 0, 'be' => 1, 'ee' => 2, 'ca' => 3, 'vi' => 4, 'vo' => 5, 'ic' => 6, 'nc' => 7];
	/** The Advanced DHCP6 Client Configuration fields, in pinned page order. */
	public const array ADVANCED = [
		'adv_dhcp6_interface_statement_information_only_enable', 'adv_dhcp6_interface_statement_send_options',
		'adv_dhcp6_interface_statement_request_options', 'adv_dhcp6_interface_statement_script',
		'adv_dhcp6_id_assoc_statement_address_enable', 'adv_dhcp6_id_assoc_statement_address_id', 'adv_dhcp6_id_assoc_statement_address',
		'adv_dhcp6_id_assoc_statement_address_pltime', 'adv_dhcp6_id_assoc_statement_address_vltime',
		'adv_dhcp6_id_assoc_statement_prefix_enable', 'adv_dhcp6_id_assoc_statement_prefix_id', 'adv_dhcp6_id_assoc_statement_prefix',
		'adv_dhcp6_id_assoc_statement_prefix_pltime', 'adv_dhcp6_id_assoc_statement_prefix_vltime',
		'adv_dhcp6_prefix_interface_statement_sla_id', 'adv_dhcp6_prefix_interface_statement_sla_len', 'adv_dhcp6_prefix_selected_interface',
		'adv_dhcp6_authentication_statement_authname', 'adv_dhcp6_authentication_statement_protocol',
		'adv_dhcp6_authentication_statement_algorithm', 'adv_dhcp6_authentication_statement_rdm',
		'adv_dhcp6_key_info_statement_keyname', 'adv_dhcp6_key_info_statement_realm', 'adv_dhcp6_key_info_statement_keyid',
		'adv_dhcp6_key_info_statement_secret', 'adv_dhcp6_key_info_statement_expire',
	];
	/** Advanced fields that are switches in 1.2 (stored with a text value such as `Selected` when on). */
	public const array ADVANCED_SWITCHES = ['adv_dhcp6_interface_statement_information_only_enable',
		'adv_dhcp6_id_assoc_statement_address_enable', 'adv_dhcp6_id_assoc_statement_prefix_enable'];

	/**
	 * @param array<string,bool> $flags every name in FLAGS
	 * @param array<string,string> $advanced every name in ADVANCED, '' when absent
	 * @param list<array{role:string,device:string,prefixId:int}> $trackers enabled interfaces tracking this one
	 */
	public function __construct(public string $role, public string $device, public string $mode, public int $iaid,
		public ?int $pdLength, public array $flags, public ?string $vlanPriority, public string $overridePath,
		public array $advanced, public bool $slaacUseV4, public array $trackers) {}

	public function flag(string $name): bool {
		return $this->flags[$name] ?? false;
	}

	/** The 802.1p priority number of the VLAN priority switch, or null when tagging is off or the word is unknown. */
	public function vlanPriorityNumber(): ?int {
		return $this->flag('dhcp6vlanenable') && $this->vlanPriority !== null ? (self::VLAN_PRIORITIES[$this->vlanPriority] ?? null) : null;
	}

	/** The delegated prefix length the client asks for (48 to 64), or null without prefix delegation. */
	public function delegatedLength(): ?int {
		return $this->pdLength === null ? null : 64 - $this->pdLength;
	}

	/** @return list<self> the enabled DHCPv6 and SLAAC interfaces in document order */
	public static function fromDocument(DOMDocument $doc): array {
		$path = new DOMXPath($doc);
		$clients = [];
		$iaid = 0;
		foreach ($path->query('/freesense/interfaces/*') as $element) {
			if (!$element instanceof DOMElement || !InterfaceBinding::validRole($element->tagName) || !self::enabled($path, $element)) {
				continue;
			}
			$mode = self::text($path, $element, 'ipaddrv6');
			if (!in_array($mode, self::MODES, true)) {
				continue;
			}
			$device = self::device($path, $element);
			// A PPP interface (pinned interface_dhcpv6_configure with PPP): the client runs on the PPP device with "Use IPv4
			// connectivity as parent interface", otherwise on the link's parent port. dhcpcd waits for a PPP device that is down.
			try {
				$device = PppLink::ipv6Device($doc, $element->tagName) ?? $device;
			} catch (\InvalidArgumentException | \DomainException) {
				// Not a usable PPP interface: keep the assigned device.
			}
			if ($device === null || !InterfaceBinding::validDevice($device)) {
				$iaid++;
				continue;
			}
			$flags = [];
			foreach (self::FLAGS as $name) {
				$flags[$name] = self::present($path, $element, $name);
			}
			$advanced = [];
			foreach (self::ADVANCED as $name) {
				$advanced[$name] = self::text($path, $element, $name);
			}
			$length = self::text($path, $element, 'dhcp6-ia-pd-len');
			$pd = preg_match('/\A(?:[0-9]|1[0-6])\z/D', $length) === 1 ? (int)$length : null;
			$priority = self::text($path, $element, 'dhcp6cvpt');
			$clients[] = new self($element->tagName, $device, $mode, $iaid++, $mode === 'dhcp6' ? $pd : null, $flags,
				$priority === '' ? null : $priority, self::text($path, $element, 'adv_dhcp6_config_file_override_path'), $advanced,
				self::present($path, $element, 'slaacusev4iface'), self::trackers($path, $element->tagName));
		}
		return $clients;
	}

	/** @return list<array{role:string,device:string,prefixId:int}> the enabled interfaces that track the role (also 6rd/6to4) */
	public static function trackersOf(DOMDocument $doc, string $role): array {
		return self::trackers(new DOMXPath($doc), $role);
	}

	/** @return list<array{role:string,device:string,prefixId:int}> */
	private static function trackers(DOMXPath $path, string $role): array {
		$found = [];
		foreach ($path->query('/freesense/interfaces/*[ipaddrv6="track6"]') as $element) {
			if (!$element instanceof DOMElement || $element->tagName === $role || !self::enabled($path, $element)
				|| self::text($path, $element, 'track6-interface') !== $role) {
				continue;
			}
			$device = self::device($path, $element);
			$id = self::text($path, $element, 'track6-prefix-id');
			if ($device === null || ($id !== '' && preg_match('/\A[0-9]{1,10}\z/D', $id) !== 1)) {
				continue;
			}
			$found[] = ['role' => $element->tagName, 'device' => $device, 'prefixId' => $id === '' ? 0 : (int)$id];
		}
		return $found;
	}

	private static function device(DOMXPath $path, DOMElement $element): ?string {
		// The 2.0 record names the port in `device`; an imported 1.2 record may still carry only `if`.
		$device = self::text($path, $element, 'device');
		$device = $device !== '' ? $device : self::text($path, $element, 'if');
		return InterfaceBinding::validDevice($device) ? $device : null;
	}

	private static function enabled(DOMXPath $path, DOMElement $element): bool {
		return self::present($path, $element, 'enable') && !self::present($path, $element, 'disabled');
	}

	private static function present(DOMXPath $path, DOMElement $element, string $name): bool {
		return $path->query('./*[local-name()="' . $name . '"]', $element)->length > 0;
	}

	private static function text(DOMXPath $path, DOMElement $element, string $name): string {
		return trim($path->evaluate('string(./*[local-name()="' . $name . '"])', $element));
	}
}
