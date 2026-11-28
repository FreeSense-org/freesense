<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\VirtualIp;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Network\IpLiteral;
use DOMDocument;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * One virtual IP on an explicitly selected LAN or WAN, with the pinned 1.2 types (firewall_virtual_ip_edit.php):
 * - IP Alias (`ipalias`, the default): a host on the static subnet, added to the interface (VirtualIpService);
 * - Proxy ARP (`proxyarp`): IPv4 single address or network the firewall answers ARP for through choparp (ProxyArp),
 *   not added to the interface;
 * - Other (`other`): a single address or network routed to the firewall, not configured on any interface.
 * Proxy ARP and Other keep the 1.2 `type` (single/network), `subnet_bits` and `noexpand` values. CARP has its own
 * capability (Status > CARP, High Availability) and is not part of this type list yet.
 */
final readonly class VirtualIp {
	public const array MODES = ['ipalias' => 'IP Alias', 'proxyarp' => 'Proxy ARP', 'other' => 'Other'];
	public const array TYPES = ['single' => 'Single address', 'network' => 'Network'];

	private function __construct(public string $id, public string $role, public string $address, public string $description,
		public string $mode = 'ipalias', public string $type = 'single', public int $bits = 32, public bool $noexpand = false) {}

	public static function fromFields(array $fields): self {
		if (array_diff(array_keys($fields), ['id','role','address','description','mode','type','subnet_bits','noexpand'])) {
			throw new InvalidField('addresses', 'An IP Alias contains an unknown field.');
		}
		$id = $fields['id'] ?? null;
		if (!is_string($id) || !TextFormat::Identifier128->accepts($id)) throw new InvalidField('id', 'Select a valid virtual IP identifier.');
		$role = $fields['role'] ?? null;
		if (!in_array($role, ['lan','wan'], true)) throw new InvalidField('role', 'Choose LAN or WAN.');
		$mode = $fields['mode'] ?? 'ipalias';
		if (!is_string($mode) || !array_key_exists($mode, self::MODES)) throw new InvalidField('mode', 'Choose IP Alias, Proxy ARP or Other.');
		$description = $fields['description'] ?? '';
		if (!is_string($description) || strlen($description) > 64 || !TextFormat::PrintableLine->accepts($description)) {
			throw new InvalidField('description', 'Enter one line of up to 64 bytes.');
		}
		$address = $fields['address'] ?? null;
		if ($mode === 'ipalias') {
			if (($fields['type'] ?? 'single') !== 'single') throw new InvalidField('type', 'An IP Alias is a single address.');
			if (($fields['noexpand'] ?? false) === true) throw new InvalidField('noexpand', 'Expansion applies to Proxy ARP and Other only.');
			if (!is_string($address) || !TextFormat::RoutedHost->accepts($address)) {
				throw new InvalidField('address', 'Enter a unicast IPv4 host or a routed IPv6 host.');
			}
			return new self($id, $role, inet_ntop(inet_pton($address)), $description);
		}
		$type = $fields['type'] ?? 'single';
		if (!is_string($type) || !array_key_exists($type, self::TYPES)) throw new InvalidField('type', 'Choose Single address or Network.');
		$binary = is_string($address) ? @inet_pton($address) : false;
		if ($binary === false || !TextFormat::Ip->accepts((string)$address)) throw new InvalidField('address', 'A valid IP address must be specified.');
		$v6 = strlen($binary) === 16;
		if ($mode === 'proxyarp' && $v6) throw new InvalidField('address', 'Only IPv4 addresses are valid for Proxy ARP VIPs.');
		$width = $v6 ? 128 : 32;
		$bits = $width;
		if ($type === 'network') {
			$raw = $fields['subnet_bits'] ?? null;
			$bits = is_int($raw) ? $raw : (is_string($raw) && ctype_digit($raw) ? (int)$raw : -1);
			if ($bits < 1 || $bits > $width) throw new InvalidField('subnet_bits', "Enter a prefix length from 1 to $width.");
			if (self::network($binary, $bits) !== $binary) throw new InvalidField('address', 'Enter the network address of the block (the first address).');
		}
		// The form sends a Boolean; the stored element holds "yes" (1.2 kept the element when checked).
		$noexpand = $fields['noexpand'] ?? false;
		if ($noexpand === 'yes') $noexpand = true;
		if (!is_bool($noexpand)) throw new InvalidField('noexpand', 'Expansion must be on or off.');
		return new self($id, $role, (string)inet_ntop($binary), $description, $mode, $type, $bits, $noexpand);
	}

	private static function network(string $binary, int $bits): string {
		$out = '';
		for ($i = 0; $i < strlen($binary); $i++) {
			$take = max(0, min(8, $bits - $i * 8));
			$out .= chr(ord($binary[$i]) & ((0xff << (8 - $take)) & 0xff));
		}
		return $out;
	}

	/** The stored record: IP Alias rows keep the original 2.0 fields; the other types add their 1.2 fields. */
	public function fields(): array {
		$fields = ['id'=>$this->id, 'role'=>$this->role, 'address'=>$this->address];
		if ($this->mode !== 'ipalias') {
			$fields += ['mode'=>$this->mode, 'type'=>$this->type];
			if ($this->type === 'network') $fields['subnet_bits'] = (string)$this->bits;
			if ($this->noexpand) $fields['noexpand'] = 'yes';
		}
		return $fields + ($this->description === '' ? [] : ['description'=>$this->description]);
	}

	/** `address/bits` as choparp and NAT lists take it. */
	public function cidr(): string {
		return $this->address . '/' . $this->bits;
	}

	public function bind(DOMDocument $doc): array {
		$binding = InterfaceBinding::forRole($doc, $this->role);
		if (str_contains($this->address, ':')) {
			$static = StaticIpv6::fromDocument($doc) ?? throw new InvalidField('role', 'Configure static IPv6 on LAN and WAN first.');
			$primary = $this->role === 'wan' ? $static->wan : $static->lan;
			if ($this->address === $primary || $this->address === $static->gateway
				|| !IpLiteral::parse($this->address . '/64')?->isRoutedHost64()
				|| StaticIpv6::network($this->address) !== StaticIpv6::network($primary)) {
				throw new InvalidField('address', 'Select a free host on the chosen static IPv6 subnet, distinct from the gateway and interface address.');
			}
			$prefix = 64;
		} else {
			[$primary, $prefix] = $binding->configuredStaticIpv4();
			if ($prefix === null || $this->address === $primary || $this->address === $binding->field('upstream4')
				|| !LanAddress::isHostOnNetwork($this->address, LanAddress::network("$primary/$prefix"))) {
				throw new InvalidField('address', 'Select a free host on the chosen static IPv4 subnet, distinct from the gateway and interface address.');
			}
		}
		return ['role'=>$this->role, 'device'=>$binding->device, 'address'=>$this->address, 'primary'=>$primary, 'prefix'=>(int)$prefix];
	}
}
