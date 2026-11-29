<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use Closure;
use DOMDocument;
use FreeSense\Network\VirtualIp\CarpStatus;
use FreeSense\Validation\InvalidField;

/**
 * Interfaces > VXLANs (vxlan(4)): `vxlans/vxlan` entries with if, ipproto, mode, vni, remote-addr or mcastgroup, localport,
 * remoteport, ttl, nolearn, allowrule, descr, vxlanif and the MAC address fixed at creation.
 */
final readonly class VxlanKind implements DeviceKind {
	public const int DEFAULT_PORT = 4789;
	public const int DEFAULT_TTL = 64;
	private const array FAMILIES = ['inet' => 'IPv4', 'inet6' => 'IPv6'];
	private const array MODES = ['unicast' => 'Unicast (one remote VTEP)', 'multicast' => 'Multicast group'];

	/** @param ?Closure(DOMDocument,string): bool $standby whether the parent CARP address is held by the peer */
	public function __construct(private ?Closure $standby = null) {}

	public function key(): string {
		return 'vxlan';
	}

	public function path(): array {
		return ['vxlans', 'vxlan'];
	}

	public function names(array $record): array {
		return [(string)($record['vxlanif'] ?? '')];
	}

	public function parents(array $record, DOMDocument $doc): array {
		$device = TunnelEndpoint::device($doc, (string)($record['if'] ?? ''));
		return $device === null ? [] : [$device];
	}

	public function label(string $name, array $record): string {
		$descr = (string)($record['descr'] ?? '');
		return 'VXLAN ' . ($record['vni'] ?? '?') . ' to ' . self::peer($record) . ($descr === '' ? '' : " ($descr)");
	}

	private static function peer(array $record): string {
		return (string)((($record['mode'] ?? '') === 'multicast' ? $record['mcastgroup'] ?? '' : $record['remote-addr'] ?? ''));
	}

	public static function localPort(array $record): int {
		return (int)(($record['localport'] ?? '') ?: self::DEFAULT_PORT);
	}

	/** In multicast mode every member listens on its local port, so the remote port follows it unless set. */
	public static function remotePort(array $record): int {
		return (int)(($record['remoteport'] ?? '') ?: (($record['mode'] ?? '') === 'multicast' ? self::localPort($record) : self::DEFAULT_PORT));
	}

	/** A group that crosses routers: IPv4 224.0.1.0 and above, IPv6 site scope or wider. */
	private static function validGroup(string $group, bool $v6): bool {
		$binary = @inet_pton($group);
		if ($binary === false || (strlen($binary) === 16) !== $v6) {
			return false;
		}
		return $v6 ? ord($binary[0]) === 0xff && (ord($binary[1]) & 0x0f) >= 5 : strcmp($binary, inet_pton('224.0.1.0')) >= 0 && ord($binary[0]) <= 239;
	}

	public function record(array $values, ?array $previous, array $others, DOMDocument $doc, array $observed): array {
		$parent = TunnelEndpoint::parent($values, $doc);
		if (str_starts_with((string)TunnelEndpoint::device($doc, $parent), 'vxlan')) {
			throw new InvalidField('if', 'A VXLAN cannot run over another VXLAN.');
		}
		$family = DeviceFields::choice($values, 'ipproto', array_keys(self::FAMILIES), 'The address family must be IPv4 or IPv6.');
		$v6 = $family === 'inet6';
		$mode = DeviceFields::choice($values, 'mode', array_keys(self::MODES), 'The mode must be unicast or multicast.');
		$vni = DeviceFields::integer($values, 'vni', 0, 16777215, 'The VNI must be a number between 0 and 16777215.');
		$record = ['if' => $parent, 'ipproto' => $family, 'mode' => $mode, 'vni' => $vni];
		$local = TunnelEndpoint::address($doc, $observed, $parent, $v6);
		if (!TunnelEndpoint::hasFamily($doc, $observed, $parent, $v6)) {
			throw new InvalidField('if', 'The parent interface has no ' . self::FAMILIES[$family] . ' address.');
		}
		if ($mode === 'multicast') {
			$group = DeviceFields::text($values, 'mcastgroup');
			if (!self::validGroup($group, $v6)) {
				throw new InvalidField('mcastgroup', $v6 ? 'The multicast group must be an IPv6 multicast address with site scope or wider (ff05::/16, ff08::/16 or ff0e::/16).'
					: 'The multicast group must be between 224.0.1.0 and 239.255.255.255.');
			}
			$record['mcastgroup'] = (string)inet_ntop(inet_pton($group));
		} else {
			$remote = TunnelEndpoint::host($values, 'remote-addr', 'The remote address must be an IP address of the selected address family.', $v6);
			$binary = inet_pton($remote);
			if ($v6 ? ord($binary[0]) === 0xff : ord($binary[0]) >= 224 && ord($binary[0]) <= 239) {
				throw new InvalidField('remote-addr', 'The remote address must not be a multicast address. Use multicast mode instead.');
			}
			$unusable = $v6 ? $binary === inet_pton('::') || $binary === inet_pton('::1') || (ord($binary[0]) === 0xfe && (ord($binary[1]) & 0xc0) === 0x80)
				: ord($binary[0]) === 127 || $remote === '0.0.0.0' || $remote === '255.255.255.255';
			if ($unusable || $remote === $local) {
				throw new InvalidField('remote-addr', 'The remote address must be the address of another VTEP, not an unspecified, loopback, broadcast, link-local or local address.');
			}
			$record['remote-addr'] = $remote;
		}
		foreach (['localport' => ['local port', 65535], 'remoteport' => ['remote port', 65535], 'ttl' => ['TTL', 255]] as $field => [$label, $max]) {
			$value = DeviceFields::integer($values, $field, 1, $max, "The $label must be between 1 and $max.", true);
			if ($value !== '') {
				$record[$field] = $value;
			}
		}
		// The kernel binds one socket per port and reports none of these clashes.
		foreach ($others as $other) {
			if (($other['ipproto'] ?? 'inet') !== $family) {
				continue;
			}
			$name = (string)($other['vxlanif'] ?? '');
			$port = self::localPort($record);
			if ($v6 && self::localPort($other) !== $port) {
				throw new InvalidField('localport', "$name uses local port " . self::localPort($other) . '. All IPv6 VXLAN tunnels must use the same local port.');
			}
			if (self::localPort($other) !== $port) {
				continue;
			}
			if (($other['mode'] ?? 'unicast') !== $mode) {
				throw new InvalidField('localport', "$name is a " . ($other['mode'] ?? 'unicast') . " tunnel on local port $port. Unicast and multicast tunnels of one address family need different local ports.");
			}
			if ((int)($other['vni'] ?? -1) === (int)$vni
				&& ($mode === 'multicast' || TunnelEndpoint::address($doc, $observed, (string)($other['if'] ?? ''), $v6) === $local)) {
				throw new InvalidField('vni', "$name already uses VNI $vni on this address and port.");
			}
		}
		if (($values['learn'] ?? true) !== true) {
			$record['nolearn'] = '';
		}
		if (($values['allowrule'] ?? false) === true) {
			$record['allowrule'] = '';
		}
		$record['descr'] = DeviceFields::text($values, 'descr');
		$name = (string)($previous['vxlanif'] ?? '');
		if ($name === '') {
			$name = DeviceFields::nextName('vxlan', [...array_map(static fn(array $other): string => (string)($other['vxlanif'] ?? ''), $others), ...array_keys($observed)]);
		}
		// The name and MAC address of an existing tunnel are kept; they never come from the form.
		$mac = (string)($previous['mac'] ?? '');
		if (preg_match('/\A([0-9a-f]{2}:){5}[0-9a-f]{2}\z/i', $mac) !== 1) {
			$bytes = random_bytes(6);
			$bytes[0] = chr((ord($bytes[0]) & 0xfc) | 0x02);
			$mac = implode(':', str_split(bin2hex($bytes), 2));
		}
		return $record + ['vxlanif' => $name, 'mac' => $mac];
	}

	public function titles(): array {
		return ['VXLAN Interfaces', 'VXLAN'];
	}

	public function schemaFields(?DOMDocument $doc = null): array {
		return ['if' => DeviceFields::line('Parent Interface', 40), 'ipproto' => DeviceFields::options('Address Family', self::FAMILIES),
			'mode' => DeviceFields::options('Mode', self::MODES), 'vni' => DeviceFields::line('VXLAN Network Identifier', 8),
			'remote-addr' => DeviceFields::line('Remote Address', 45), 'mcastgroup' => DeviceFields::line('Multicast Group', 45),
			'localport' => DeviceFields::line('Local Port', 5), 'remoteport' => DeviceFields::line('Remote Port', 5), 'ttl' => DeviceFields::line('TTL', 3),
			'learn' => DeviceFields::flag('MAC Learning'), 'allowrule' => DeviceFields::flag('Allow the VXLAN traffic in on the parent interface'),
			'descr' => DeviceFields::description()];
	}

	public function choices(?array $previous, DOMDocument $doc, array $observed): array {
		$parents = array_filter(TunnelEndpoint::choices($doc),
			static fn(string $parent): bool => !str_starts_with((string)TunnelEndpoint::device($doc, $parent), 'vxlan'), ARRAY_FILTER_USE_KEY);
		return ['if' => DeviceFields::pairs($parents), 'ipproto' => DeviceFields::pairs(self::FAMILIES), 'mode' => DeviceFields::pairs(self::MODES)];
	}

	public function values(?array $record): array {
		$values = ['if' => $record['if'] ?? '', 'ipproto' => ($record['ipproto'] ?? '') ?: 'inet', 'mode' => ($record['mode'] ?? '') ?: 'unicast',
			'learn' => !isset($record['nolearn']), 'allowrule' => isset($record['allowrule']), 'descr' => $record['descr'] ?? ''];
		foreach (['vni', 'remote-addr', 'mcastgroup', 'localport', 'remoteport', 'ttl'] as $field) {
			$values[$field] = $record[$field] ?? '';
		}
		return $values;
	}

	public function columns(): array {
		return ['Parent', 'VNI', 'Remote / Group', 'Description'];
	}

	public function cells(array $record, DOMDocument $doc): array {
		$parent = (string)($record['if'] ?? '');
		return [TunnelEndpoint::choices($doc)[$parent] ?? $parent, $record['vni'] ?? '', self::peer($record), $record['descr'] ?? ''];
	}

	public function units(array $record, DOMDocument $doc, array $observed): array {
		$name = (string)($record['vxlanif'] ?? '');
		$v6 = ($record['ipproto'] ?? 'inet') === 'inet6';
		$parent = (string)($record['if'] ?? '');
		$needs = $this->parents($record, $doc);
		$local = TunnelEndpoint::address($doc, $observed, $parent, $v6);
		if ($local === null || $needs === []) {
			return [new DeviceUnit($name, $needs, null, pending: 'The parent interface has no usable address yet.')];
		}
		$arguments = [$name];
		if (($record['mac'] ?? '') !== '') {
			// ifconfig accepts the address before the VXLAN options only.
			array_push($arguments, 'ether', strtolower((string)$record['mac']));
		}
		array_push($arguments, 'vxlanid', (string)(int)($record['vni'] ?? 0), 'vxlanlocal', $local);
		if (($record['mode'] ?? '') === 'multicast') {
			array_push($arguments, 'vxlangroup', (string)($record['mcastgroup'] ?? ''), 'vxlandev', $needs[0]);
		} else {
			array_push($arguments, 'vxlanremote', (string)($record['remote-addr'] ?? ''));
		}
		if (self::localPort($record) !== self::DEFAULT_PORT) {
			array_push($arguments, 'vxlanlocalport', (string)self::localPort($record));
		}
		if (self::remotePort($record) !== self::DEFAULT_PORT) {
			array_push($arguments, 'vxlanremoteport', (string)self::remotePort($record));
		}
		if ((int)(($record['ttl'] ?? '') ?: self::DEFAULT_TTL) !== self::DEFAULT_TTL) {
			array_push($arguments, 'vxlanttl', (string)$record['ttl']);
		}
		if (isset($record['nolearn'])) {
			$arguments[] = '-vxlanlearn';
		}
		$commands = [];
		if ($v6) {
			// Zero checksum IPv6 UDP (RFC 6935) is accepted on one port, which every IPv6 tunnel shares.
			$commands[] = ['/sbin/sysctl', 'net.inet6.udp6.rfc6935_port=' . self::localPort($record)];
		}
		array_push($commands, DeviceUnit::ifconfig($name, 'create'), DeviceUnit::ifconfig(...$arguments));
		$mtu = (int)($observed[$needs[0]]['mtu'] ?? 1500) - ($v6 ? 70 : 50);
		$commands[] = DeviceUnit::ifconfig($name, 'mtu', (string)$mtu);
		// A tunnel from a CARP address stays down while the other node holds it.
		$standby = str_starts_with($parent, '_vip') && ($this->standby ?? static fn(DOMDocument $d, string $p): bool => (new CarpStatus())->standby($d, $p))($doc, $parent);
		// CARP changes only turn the tunnel on or off: what is built on it (a bridge, addresses) stays.
		$identity = ['vxlan', $commands];
		if (!$standby) {
			$commands[] = DeviceUnit::ifconfig($name, 'up');
		}
		return [new DeviceUnit($name, $needs, $commands, identity: $identity, up: !$standby)];
	}

	/**
	 * The pass rules the `allowrule` option adds for the encapsulated traffic: destination port only, as FreeBSD sends
	 * from a range of source ports.
	 * @return list<array{device:string,family:string,from:string,to:string,port:int}>
	 */
	public static function permits(DOMDocument $doc): array {
		$permits = [];
		foreach (DeviceCatalog::records($doc, new self()) as $record) {
			$device = TunnelEndpoint::device($doc, (string)($record['if'] ?? ''));
			if (!isset($record['allowrule']) || $device === null) {
				continue;
			}
			$multicast = ($record['mode'] ?? '') === 'multicast';
			$permits[] = ['device' => $device, 'family' => ($record['ipproto'] ?? '') === 'inet6' ? 'inet6' : 'inet',
				'from' => $multicast ? 'any' : (string)($record['remote-addr'] ?? ''), 'to' => $multicast ? (string)($record['mcastgroup'] ?? '') : "($device)",
				'port' => $multicast ? self::remotePort($record) : self::localPort($record)];
		}
		return $permits;
	}
}
