<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics\Capture;

use Closure;
use FreeSense\Validation\InvalidField;

/**
 * The pcap-filter(7) expression of the packet capture page: a preset, or the custom untagged and tagged sections. Every value
 * is checked and rewritten into a fixed form (numbers, canonical addresses, hex), so nothing typed reaches the expression
 * as written. Within a section the types join left to right: "any of", "all of" and "none of" with `and`, the "OR" matches
 * with `or`.
 */
final readonly class CaptureFilter {
	public const array PRESETS = ['custom' => 'Custom Filter', 'any' => 'Everything', 'untagged' => 'Only Untagged', 'tagged' => 'Only Tagged'];
	public const array SECTION_MATCHES = ['none' => 'exclude all', 'any' => 'include any of'];
	/** Matches of the address, MAC and port fields. */
	public const array LIST_MATCHES = ['any' => 'any of', 'all' => 'all of', 'none' => 'none of', 'or_all' => 'OR all of', 'or_any' => 'OR any of'];
	/** Matches of the tag, protocol and ethertype fields. */
	public const array VALUE_MATCHES = ['any' => 'any of', 'none' => 'none of', 'or_any' => 'OR any of'];
	public const array ETHERTYPE_PRESETS = ['ipv4' => '[IPv4]', 'ipv6' => '[IPv6]', 'arp' => '[ARP]'];
	public const array PROTOCOL_PRESETS = ['ping' => '[Ping]', 'ipsec' => '[IPsec]', 'tcp' => '[TCP]', 'udp' => '[UDP]', 'carp' => '[CARP]',
		'pfsync' => '[pfsync]', 'ospf' => '[OSPF]'];
	/** The fields of a section in expression order; the tagged section also has `tag`. */
	public const array TYPES = ['tag', 'ipaddress', 'macaddress', 'ethertype', 'protocol', 'port'];
	public const int MAX_VALUES = 32;
	private const array BUILT_IN = ['tcp' => 6, 'udp' => 17, 'carp' => 112, 'vrrp' => 112, 'pfsync' => 240, 'ospf' => 89, 'icmp' => 1,
		'icmp6' => 58, 'ipv6-icmp' => 58, 'igmp' => 2, 'esp' => 50, 'ah' => 51, 'gre' => 47, 'sctp' => 132, 'pim' => 103];

	/**
	 * @param ?Closure(string): ?int $protocolNumber a protocol name of /etc/protocols
	 * @param ?Closure(string): ?int $servicePort a service name of /etc/services
	 */
	public function __construct(private ?Closure $protocolNumber = null, private ?Closure $servicePort = null) {}

	public static function vlanSupported(string $device): bool {
		return preg_match('/\A(?:lo|gif|gre|ppp|pppoe|pptp|l2tp|enc|ipsec|ovpn[sc]|tun_wg|tailscale)[0-9]/i', $device) !== 1;
	}

	/**
	 * @param array<string,mixed> $f the page values (`filter`, `untagged_*`, `tagged_*`)
	 * @return string the expression, empty to capture everything
	 */
	public function expression(array $f, bool $vlan): string {
		$preset = (string)($f['filter'] ?? 'custom');
		if ($preset === 'any') return '';
		if ($preset === 'untagged') return $vlan ? 'not vlan' : '';
		if ($preset === 'tagged') {
			return $vlan ? 'vlan' : throw new InvalidField('filter', 'No VLAN support on loopback or encapsulated IP.');
		}
		$untaggedOut = ($f['untagged_section_match'] ?? 'any') === 'none';
		$taggedOut = ($f['tagged_section_match'] ?? 'any') === 'none';
		$untagged = $untaggedOut ? '' : $this->section($f, 'untagged', 0);
		if (!$vlan) {
			if ($untaggedOut) throw new InvalidField('untagged_section_match', 'No VLAN support on loopback or encapsulated IP.');
			return $untagged;
		}
		if ($taggedOut) {
			if ($untaggedOut) throw new InvalidField('tagged_section_match', 'The resulting expression would exclude all packets.');
			return $untagged === '' ? 'not vlan' : "($untagged) and (not vlan)";
		}
		$level = trim((string)($f['tagged_taglevel'] ?? ''));
		if ($level !== '' && preg_match('/\A[1-9]\z/', $level) !== 1) throw new InvalidField('tagged_taglevel', 'The tag level is a number from 1 to 9.');
		$level = $level === '' ? 1 : (int)$level;
		$inner = $this->section($f, 'tagged', $level);
		$tagged = implode(' and ', array_fill(0, $level, 'vlan')) . ($inner === '' ? '' : " and ($inner)");
		if ($untaggedOut) return $tagged;
		if ($untagged === '') {
			if ($inner === '' && $level === 1) return '';
			return "(not ether proto 0x8100 and not ether proto 0x88a8) or ($tagged)";
		}
		return "($untagged) or ($tagged)";
	}

	private function section(array $f, string $section, int $level): string {
		$text = '';
		foreach (self::TYPES as $type) {
			if ($type === 'tag' && $section === 'untagged') continue;
			$name = $section . '_' . $type;
			$match = (string)($f[$name . '_match'] ?? 'any');
			$presets = $type === 'ethertype' ? self::ETHERTYPE_PRESETS : ($type === 'protocol' ? self::PROTOCOL_PRESETS : []);
			if (isset($presets[$match])) {
				$values = [$match];
				$match = 'any';
			} else {
				$allowed = in_array($type, ['ipaddress', 'macaddress', 'port'], true) ? self::LIST_MATCHES : self::VALUE_MATCHES;
				if (!isset($allowed[$match])) throw new InvalidField($name . '_match', 'Select one of the offered matches.');
				$values = preg_split('/\s+/', trim((string)($f[$name] ?? '')), -1, PREG_SPLIT_NO_EMPTY) ?: [];
			}
			if ($values === []) continue;
			if (count($values) > self::MAX_VALUES) throw new InvalidField($name, 'Enter at most ' . self::MAX_VALUES . ' values.');
			$items = array_map(fn(string $value): string => match ($type) {
				'tag' => $this->tag($name, $value, $level),
				'ipaddress' => $this->address($name, $value),
				'macaddress' => $this->mac($name, $value),
				'ethertype' => $this->ethertype($name, $value),
				'protocol' => $this->protocol($name, $value),
				'port' => $this->port($name, $value),
			}, $values);
			$joined = match ($match) {
				'none' => implode(' and ', array_map(static fn(string $item): string => "not ($item)", $items)),
				'all', 'or_all' => implode(' and ', array_map(static fn(string $item): string => "($item)", $items)),
				default => implode(' or ', array_map(static fn(string $item): string => "($item)", $items)),
			};
			$text .= ($text === '' ? '' : (str_starts_with($match, 'or_') ? ' or ' : ' and ')) . "($joined)";
		}
		return $text;
	}

	private function tag(string $field, string $value, int $level): string {
		if (preg_match('/\A[0-9]{1,4}\z/', $value) !== 1 || (int)$value > 4095) throw new InvalidField($field, "Invalid VLAN tag: $value");
		return 'ether[' . (10 + 4 * $level) . ':2] & 0x0fff == ' . (int)$value;
	}

	private function address(string $field, string $value): string {
		if (filter_var($value, FILTER_VALIDATE_IP) !== false) return 'host ' . inet_ntop((string)inet_pton($value));
		[$address, $prefix] = array_pad(explode('/', $value, 2), 2, '');
		if (filter_var($address, FILTER_VALIDATE_IP) === false || preg_match('/\A[0-9]{1,3}\z/', $prefix) !== 1) {
			throw new InvalidField($field, "Invalid IP address or subnet: $value");
		}
		$packed = (string)inet_pton($address);
		$bits = (int)$prefix;
		if ($bits > strlen($packed) * 8) throw new InvalidField($field, "Invalid subnet: $value");
		for ($i = 0; $i < strlen($packed); ++$i) {
			$keep = max(0, min(8, $bits - 8 * $i));
			$packed[$i] = chr(ord($packed[$i]) & (0xff << (8 - $keep) & 0xff));
		}
		return 'net ' . inet_ntop($packed) . '/' . $bits;
	}

	private function mac(string $field, string $value): string {
		$parts = explode(':', $value);
		if (!array_all($parts, static fn(string $part): bool => preg_match('/\A[0-9a-fA-F]{1,2}\z/', $part) === 1)
			|| !in_array(count($parts), [1, 2, 4, 6], true)) {
			throw new InvalidField($field, "Enter a MAC address, or 1, 2 or 4 leading segments of one: $value");
		}
		$parts = array_map(static fn(string $part): string => str_pad(strtolower($part), 2, '0', STR_PAD_LEFT), $parts);
		if (count($parts) === 6) return 'ether host ' . implode(':', $parts);
		$bytes = count($parts);
		$hex = '0x' . implode('', $parts);
		return "ether[0:$bytes] == $hex or ether[6:$bytes] == $hex";
	}

	private function ethertype(string $field, string $value): string {
		$value = strtolower($value);
		if (isset(self::ETHERTYPE_PRESETS[$value])) return ['ipv4' => 'ip', 'ipv6' => 'ip6', 'arp' => 'arp'][$value];
		if (preg_match('/\A(?:0x)?([0-9a-f]{1,4})\z/', $value, $match) !== 1 || hexdec($match[1]) < 0x600) {
			throw new InvalidField($field, "Invalid ethertype: $value");
		}
		$type = sprintf('0x%04x', hexdec($match[1]));
		if (in_array($type, ['0x8100', '0x88a8'], true)) {
			throw new InvalidField($field, "Match the ethertype $value with the tagged filter section instead.");
		}
		return "ether proto $type";
	}

	private function protocol(string $field, string $value): string {
		$value = strtolower($value);
		if ($value === 'ping') {
			return 'icmp[icmptype] == icmp-echo or icmp[icmptype] == icmp-echoreply or icmp6[icmp6type] == icmp6-echo or icmp6[icmp6type] == icmp6-echoreply';
		}
		if ($value === 'ipsec') return 'esp or (udp port 4500 and udp[8:4] != 0)';
		if (preg_match('/\A[0-9]{1,3}\z/', $value) === 1 && (int)$value <= 255) return 'proto ' . (int)$value;
		$number = self::BUILT_IN[$value] ?? (preg_match('/\A[a-z][a-z0-9.+-]{0,31}\z/', $value) === 1
			? ($this->protocolNumber ?? static fn(string $name): ?int => ($n = getprotobyname($name)) === false ? null : $n)($value) : null);
		return $number === null ? throw new InvalidField($field, "Unknown protocol: $value") : "proto $number";
	}

	private function port(string $field, string $value): string {
		if (preg_match('/\A[0-9]{1,5}\z/', $value) === 1 && (int)$value >= 1 && (int)$value <= 65535) return 'port ' . (int)$value;
		$lookup = $this->servicePort ?? static fn(string $name): ?int => ($p = getservbyname($name, 'tcp')) !== false ? $p
			: (($p = getservbyname($name, 'udp')) !== false ? $p : null);
		$number = preg_match('/\A[a-z][a-z0-9-]{0,31}\z/i', $value) === 1 ? $lookup(strtolower($value)) : null;
		return $number === null ? throw new InvalidField($field, "Invalid port: $value") : "port $number";
	}
}
