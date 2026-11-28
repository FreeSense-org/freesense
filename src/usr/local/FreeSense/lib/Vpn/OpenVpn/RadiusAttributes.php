<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

/**
 * What a RADIUS Access-Accept gives one OpenVPN client (pinned openvpn.auth-user.php, openvpn.attributes.php and parse_cisco_acl()):
 *  - pushed options: Cisco-AVPair `ip:dns-servers=` as `dhcp-option DNS`, `ip:route=` as routes via the VPN gateway, and
 *    Framed-IP-Address (+ Framed-IP-Netmask) as `ifconfig-push`;
 *  - per-user firewall rules: Cisco-AVPair `ip:inacl#N=` / `ip:outacl#N=` (and `ipv6:`) in Cisco ACL syntax, translated to pf
 *    rules on the client's OpenVPN device, loaded into the anchor `openvpn/<device>_<user>_<port>` while the client is connected.
 * Pure; an entry that does not parse is left out (the pinned code logged and skipped it), reported through notes().
 */
final readonly class RadiusAttributes {
	/** @param array{framed_ip?:string,framed_mask?:string,ciscoavpair?:list<string>} $attributes */
	public function __construct(private array $attributes) {}

	/** The client config lines pushed at client-connect. */
	public function pushed(): string {
		$dns = [];
		$routes = [];
		foreach ($this->attributes['ciscoavpair'] ?? [] as $pair) {
			[$name, $value] = array_pad(explode('=', $pair, 2), 2, '');
			if (str_contains($name, 'dns-servers')) {
				$dns = explode(' ', $value);
			} elseif (str_contains($name, 'route') && !str_contains($name, 'acl')) {
				$routes[] = $value;
			}
		}
		$content = '';
		foreach ($dns as $server) {
			if (filter_var($server, FILTER_VALIDATE_IP) !== false) {
				$content .= "push \"dhcp-option DNS {$server}\"\n";
			}
		}
		foreach ($routes as $route) {
			// "network mask": both parts are addresses; anything else could break out of the quoted push line.
			if (preg_match('/\A[0-9.]+ [0-9.]+\z/', $route) === 1) {
				$content .= "push \"route {$route} vpn_gateway\"\n";
			}
		}
		$ip = $this->attributes['framed_ip'] ?? '';
		if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
			$mask = $this->attributes['framed_mask'] ?? '';
			$content .= filter_var($mask, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false
				? "ifconfig-push {$ip} {$mask}" : "ifconfig-push {$ip} " . long2ip(ip2long($ip) - 1);
		}
		return $content;
	}

	/** The pf rules of the Cisco ACL entries for the device (rules with `{clientip}` / `{clientipv6}` placeholders). */
	public function rules(string $device): string {
		$in = ['inet' => [], 'inet6' => []];
		$out = ['inet' => [], 'inet6' => []];
		foreach ($this->attributes['ciscoavpair'] ?? [] as $pair) {
			[$name, $value] = array_pad(explode('=', $pair, 2), 2, '');
			$direction = str_contains($name, 'inacl') ? 'in' : (str_contains($name, 'outacl') ? 'out' : '');
			if ($direction === '') {
				continue;
			}
			$parts = explode('#', $name);
			if (!isset($parts[1]) || !is_numeric($parts[1])) {
				continue;
			}
			$family = str_contains($name, 'ipv6') ? 'inet6' : 'inet';
			$rule = self::rule($value, $device, $direction, $family, $this->attributes['framed_ip'] ?? '');
			if ($rule !== null) {
				if ($direction === 'in') {
					$in[$family][(int)$parts[1]] = $rule;
				} else {
					$out[$family][(int)$parts[1]] = $rule;
				}
			}
		}
		$rules = '';
		$state = '';
		foreach (['inet', 'inet6'] as $family) {
			if ($out[$family] !== []) {
				$state = 'no state';
			}
			ksort($in[$family], SORT_NUMERIC);
			foreach ($in[$family] as $rule) {
				$rules .= "{$rule} {$state}\n";
			}
			ksort($out[$family], SORT_NUMERIC);
			foreach ($out[$family] as $rule) {
				$rules .= "{$rule} {$state}\n";
			}
		}
		return $rules;
	}

	/** One Cisco ACL entry as a pf rule (parse_cisco_acl_rule), or null when it does not parse. */
	public static function rule(string $text, string $device, string $direction, string $family, string $framedIp = ''): ?string {
		$words = explode(' ', $text);
		$i = 0;
		$start = match ($words[$i] ?? '') {
			'permit' => "pass {$direction} quick on {$device} ",
			'deny' => "block {$direction} quick on {$device} ",
			default => null,
		};
		if ($start === null) {
			return null;
		}
		++$i;
		$body = match ($words[$i] ?? '') {
			'ip' => '',
			'icmp' => 'proto ' . ($family === 'inet' ? 'icmp' : 'ipv6-icmp') . ' ',
			'tcp', 'udp' => 'proto ' . $words[$i] . ' ',
			default => null,
		};
		if ($body === null) {
			return null;
		}
		++$i;
		foreach (['from', 'to'] as $side) {
			$word = trim($words[$i] ?? '');
			if ($word === 'host') {
				$host = trim($words[++$i] ?? '');
				$placeholder = $family === 'inet' ? '{clientip}' : '{clientipv6}';
				if ($host !== $placeholder && filter_var($host, FILTER_VALIDATE_IP, $family === 'inet' ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6) === false) {
					return null;
				}
				// The pinned parser uses the Framed-IP for a source host when RADIUS assigned one.
				$body .= "{$side} " . ($side === 'from' && filter_var($framedIp, FILTER_VALIDATE_IP) !== false ? $framedIp : $host) . ' ';
				++$i;
			} elseif ($family === 'inet6' && TunnelMath::isSubnet($word, 6)) {
				$body .= "{$side} {$word} ";
				++$i;
			} elseif ($word === 'any') {
				$body .= "{$side} any ";
				++$i;
			} else {
				$network = $word;
				$wildcard = trim($words[++$i] ?? '');
				if ($family !== 'inet' || filter_var($network, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false
					|| filter_var($wildcard, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
					return null;
				}
				$body .= "{$side} {$network}/" . self::wildcardPrefix($wildcard) . ' ';
				++$i;
			}
			$operator = trim($words[$i] ?? '');
			if (in_array($operator, ['lt', 'gt', 'eq', 'neq'], true)) {
				$port = trim($words[++$i] ?? '');
				if (!self::port($port)) {
					return null;
				}
				$body .= 'port ' . ['lt' => '<', 'gt' => '>', 'eq' => '=', 'neq' => '!='][$operator] . " {$port} ";
				++$i;
			} elseif ($operator === 'range') {
				$first = trim($words[++$i] ?? '');
				$last = trim($words[++$i] ?? '');
				if (!self::port($first) || !self::port($last)) {
					return null;
				}
				$body .= "port {$first}:{$last} ";
				++$i;
			}
		}
		return $start . $family . ' ' . $body;
	}

	/** The prefix length of a Cisco wildcard mask (cisco_to_cidr): 0.0.0.255 is /24. */
	public static function wildcardPrefix(string $wildcard): int {
		$inverse = ~ip2long($wildcard) & 0xffffffff;
		return substr_count(str_pad(decbin($inverse), 32, '0', STR_PAD_LEFT), '1');
	}

	private static function port(string $value): bool {
		return preg_match('/\A[0-9]{1,5}\z/', $value) === 1 && (int)$value <= 65535;
	}
}
