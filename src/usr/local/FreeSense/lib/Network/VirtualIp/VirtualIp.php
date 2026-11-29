<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\VirtualIp;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use DOMDocument;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/**
 * One virtual IP with the 1.2 types (firewall_virtual_ip_edit.php):
 * - IP Alias (`ipalias`): added to the interface with its mask; its parent may be a CARP virtual IP (`_vip<uniqid>`), so the
 *   address moves with that VHID, or localhost;
 * - CARP (`carp`): a shared address with VHID group, advertising frequency (base and skew) and password;
 * - Proxy ARP (`proxyarp`): IPv4 single address or network answered through choparp (ProxyArp), not added to the interface;
 * - Other (`other`): an address or network routed to the firewall, configured nowhere.
 * The identifier is the 1.2 `uniqid`, so `_vip<uniqid>` references of other settings stay valid.
 */
final readonly class VirtualIp {
	public const array MODES = ['ipalias' => 'IP Alias', 'carp' => 'CARP', 'proxyarp' => 'Proxy ARP', 'other' => 'Other'];
	public const array TYPES = ['single' => 'Single address', 'network' => 'Network'];
	public const string PARENT = '_vip';
	/** The advertising skew of CARP maintenance mode: this node yields the master role. */
	public const int MAINTENANCE_SKEW = 254;
	private const array FIELDS = ['id', 'role', 'address', 'description', 'mode', 'type', 'subnet_bits', 'noexpand', 'vhid', 'advbase', 'advskew', 'password'];

	private function __construct(public string $id, public string $role, public string $address, public string $description,
		public string $mode = 'ipalias', public string $type = 'single', public int $bits = 32, public bool $noexpand = false,
		public int $vhid = 0, public int $advbase = 1, public int $advskew = 0, public string $password = '') {}

	/** A 1.2 uniqid (13 hex digits) or a 32 digit identifier. */
	public static function validId(mixed $id): bool {
		return is_string($id) && preg_match('/\A[a-f0-9]{13,32}\z/', $id) === 1;
	}

	/** The identifier of the CARP virtual IP a `_vip<id>` interface selection names, or null. */
	public static function parentId(string $role): ?string {
		return str_starts_with($role, self::PARENT) && self::validId(substr($role, 4)) ? substr($role, 4) : null;
	}

	public function hostBits(): int {
		return str_contains($this->address, ':') ? 128 : 32;
	}

	public static function fromFields(array $fields): self {
		if (array_diff(array_keys($fields), self::FIELDS)) {
			throw new InvalidField('addresses', 'A virtual IP contains an unknown field.');
		}
		$id = $fields['id'] ?? null;
		if (!self::validId($id)) throw new InvalidField('id', 'Select a valid virtual IP identifier.');
		$mode = $fields['mode'] ?? 'ipalias';
		if (!is_string($mode) || !array_key_exists($mode, self::MODES)) throw new InvalidField('mode', 'Choose IP Alias, CARP, Proxy ARP or Other.');
		$role = $fields['role'] ?? null;
		if (!is_string($role) || !(InterfaceBinding::validRole($role) || $role === 'lo0' || self::parentId($role) !== null)) {
			throw new InvalidField('role', 'Choose an assigned interface.');
		}
		if ($role === 'lo0' && $mode !== 'ipalias') throw new InvalidField('role', 'For this type of VIP localhost is not allowed.');
		if (self::parentId($role) !== null && $mode !== 'ipalias') {
			throw new InvalidField('role', 'A CARP parent interface can only be used with IP Alias type Virtual IPs.');
		}
		$description = $fields['description'] ?? '';
		if (!is_string($description) || strlen($description) > 200 || !TextFormat::PrintableLine->accepts($description)) {
			throw new InvalidField('description', 'Enter one line of up to 200 bytes.');
		}
		$address = $fields['address'] ?? null;
		$binary = is_string($address) && TextFormat::Ip->accepts($address) ? @inet_pton($address) : false;
		if ($binary === false) throw new InvalidField('address', 'A valid IP address must be specified.');
		$v6 = strlen($binary) === 16;
		$width = $v6 ? 128 : 32;
		if ($mode === 'ipalias' || $mode === 'carp') {
			if (($fields['type'] ?? 'single') !== 'single') throw new InvalidField('type', 'An IP Alias or CARP address is a single address.');
			if (($fields['noexpand'] ?? false) === true) throw new InvalidField('noexpand', 'Expansion applies to Proxy ARP and Other only.');
			if (!TextFormat::RoutedHost->accepts($address)) throw new InvalidField('address', 'Enter a unicast IPv4 host or a routed IPv6 host.');
			$bits = self::number($fields['subnet_bits'] ?? '', $width, 1, $width, 'subnet_bits', "Enter a mask from 1 to $width.");
			if (!$v6 && $bits < 31) {
				$network = self::network($binary, $bits);
				if ($binary === $network) throw new InvalidField('address', 'The network address cannot be used for this VIP.');
				if ($binary === ($network | ~self::network("\xff\xff\xff\xff", $bits))) {
					throw new InvalidField('address', 'The broadcast address cannot be used for this VIP.');
				}
			}
			$canonical = (string)inet_ntop($binary);
			if ($mode === 'ipalias') return new self($id, $role, $canonical, $description, bits: $bits);
			$vhid = self::number($fields['vhid'] ?? '', null, 1, 255, 'vhid', 'The VHID must be a number between 1 and 255.');
			$advbase = self::number($fields['advbase'] ?? '', 1, 1, 254, 'advbase', 'The base advertising frequency must be a number between 1 and 254.');
			$advskew = self::number($fields['advskew'] ?? '', 0, 0, 254, 'advskew', 'The advertising skew must be a number between 0 and 254.');
			// The kernel takes the password as one argument; the pinned code removed spaces before using it.
			$password = $fields['password'] ?? '';
			if (!is_string($password) || str_replace(' ', '', $password) === '') {
				throw new InvalidField('password', 'A CARP password that is shared between the two VHID members must be specified.');
			}
			if (strlen($password) > 128 || !TextFormat::PrintableLine->accepts($password)) {
				throw new InvalidField('password', 'Enter a password of up to 128 printable characters.');
			}
			return new self($id, $role, $canonical, $description, 'carp', bits: $bits, vhid: $vhid, advbase: $advbase, advskew: $advskew, password: $password);
		}
		$type = $fields['type'] ?? 'single';
		if (!is_string($type) || !array_key_exists($type, self::TYPES)) throw new InvalidField('type', 'Choose Single address or Network.');
		if ($mode === 'proxyarp' && $v6) throw new InvalidField('address', 'Only IPv4 addresses are valid for Proxy ARP VIPs.');
		$bits = $width;
		if ($type === 'network') {
			$bits = self::number($fields['subnet_bits'] ?? '', null, 1, $width, 'subnet_bits', "Enter a prefix length from 1 to $width.");
			if (self::network($binary, $bits) !== $binary) throw new InvalidField('address', 'Enter the network address of the block (the first address).');
		}
		// The form sends a Boolean; the stored element holds "yes" (1.2 kept the element when checked).
		$noexpand = $fields['noexpand'] ?? false;
		if ($noexpand === 'yes') $noexpand = true;
		if (!is_bool($noexpand)) throw new InvalidField('noexpand', 'Expansion must be on or off.');
		return new self($id, $role, (string)inet_ntop($binary), $description, $mode, $type, $bits, $noexpand);
	}

	private static function number(mixed $raw, ?int $default, int $min, int $max, string $field, string $message): int {
		if (($raw === '' || $raw === null) && $default !== null) return $default;
		$value = is_int($raw) ? $raw : (is_string($raw) && preg_match('/\A[0-9]{1,3}\z/', $raw) === 1 ? (int)$raw : -1);
		if ($value < $min || $value > $max) throw new InvalidField($field, $message);
		return $value;
	}

	private static function network(string $binary, int $bits): string {
		$out = '';
		for ($i = 0; $i < strlen($binary); $i++) {
			$take = max(0, min(8, $bits - $i * 8));
			$out .= chr(ord($binary[$i]) & ((0xff << (8 - $take)) & 0xff));
		}
		return $out;
	}

	/** The row: only values that differ from the defaults, numbers as the strings the configuration holds. */
	public function fields(): array {
		$fields = ['id' => $this->id, 'role' => $this->role, 'address' => $this->address];
		if ($this->mode === 'proxyarp' || $this->mode === 'other') {
			$fields += ['mode' => $this->mode, 'type' => $this->type];
			if ($this->type === 'network') $fields['subnet_bits'] = (string)$this->bits;
			if ($this->noexpand) $fields['noexpand'] = 'yes';
		} else {
			if ($this->mode === 'carp') {
				$fields += ['mode' => 'carp', 'vhid' => (string)$this->vhid, 'advbase' => (string)$this->advbase, 'advskew' => (string)$this->advskew,
					'password' => $this->password];
			}
			if ($this->bits !== $this->hostBits()) $fields['subnet_bits'] = (string)$this->bits;
		}
		return $fields + ($this->description === '' ? [] : ['description' => $this->description]);
	}

	/** `address/bits` as choparp and NAT lists take it. */
	public function cidr(): string {
		return $this->address . '/' . $this->bits;
	}

	/**
	 * Where the address goes: role, device and the interface's saved primary address of the family (empty for a dynamic one),
	 * plus the mask, VHID and CARP parameters when it has them.
	 * @param array<string,self> $parents the CARP virtual IPs by identifier
	 */
	public function bind(DOMDocument $doc, array $parents = []): array {
		$role = $this->role;
		$parent = null;
		if (($id = self::parentId($role)) !== null) {
			$parent = $parents[$id] ?? null;
			if ($parent === null || $parent->mode !== 'carp') throw new InvalidField('role', 'The selected CARP parent no longer exists.');
			if ($parent->hostBits() !== $this->hostBits()) {
				throw new InvalidField('address', 'The IP Alias and its CARP parent must use the same address family.');
			}
			$role = $parent->role;
		}
		$link = ['role' => $role, 'device' => 'lo0', 'address' => $this->address, 'primary' => '', 'prefix' => 0];
		if ($role !== 'lo0') {
			try {
				$binding = InterfaceBinding::forRole($doc, $role);
			} catch (InvalidArgumentException $error) {
				throw new InvalidField('role', $error->getMessage());
			}
			[$link['device'], $link['primary'], $link['prefix']] = [$binding->device, ...self::primary($binding, $this->hostBits() === 128)];
			if ($this->address === $link['primary']) throw new InvalidField('address', 'This IP address is being used by the interface.');
			if ($this->address === $binding->field($this->hostBits() === 128 ? 'upstream6' : 'upstream4')) {
				throw new InvalidField('address', 'This IP address is the gateway of the interface.');
			}
		}
		if ($this->bits !== $this->hostBits()) $link['bits'] = $this->bits;
		if ($parent !== null) $link['vhid'] = $parent->vhid;
		if ($this->mode === 'carp') {
			$maintenance = $doc->getElementsByTagName('virtualip_carp_maintenancemode')->length > 0;
			$link += ['vhid' => $this->vhid, 'advbase' => $this->advbase, 'advskew' => $maintenance ? self::MAINTENANCE_SKEW : $this->advskew,
				'key' => hash('sha256', $this->password)];
		}
		return $link;
	}

	/** @return array{string,int} the saved static address and prefix of the family; ['', 0] for a dynamically addressed interface */
	private static function primary(InterfaceBinding $binding, bool $v6): array {
		$value = trim($binding->field($v6 ? 'ipaddrv6' : 'ipaddr') ?? '');
		if (IpLiteral::parse($value)?->version() === ($v6 ? 6 : 4)) {
			$prefix = (int)($binding->field($v6 ? 'subnetv6' : 'subnet') ?? 0);
			if ($prefix >= 1 && $prefix <= ($v6 ? 128 : 32)) return [(string)inet_ntop(inet_pton($value)), $prefix];
		}
		if ($value === '' || $value === 'none') {
			throw new InvalidField('role', 'The interface chosen for the VIP has no ' . ($v6 ? 'IPv6' : 'IPv4')
				. ' address configured so it cannot be used as a parent for the VIP.');
		}
		return ['', 0];
	}
}
