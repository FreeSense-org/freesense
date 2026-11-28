<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Dhcp6;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\AtomicTextFile;
use RuntimeException;

/**
 * What the dhcpcd hook reported last for one interface: the event, the DHCPv6 address and delegated prefix, the name servers,
 * the router of the last advertisement and, on a delegation target, the prefix it received. The hook writes one JSON file per
 * interface under /var/db/freesense-dhcp6 (addresses only, no secrets, readable for status). Parsing is pure.
 */
final readonly class Dhcp6Lease {
	public const string DIRECTORY = '/var/db/freesense-dhcp6';
	/** dhcpcd reasons that change what the interface holds. */
	public const array REASONS = ['BOUND6', 'RENEW6', 'REBIND6', 'REBOOT6', 'INFORM6', 'EXPIRE6', 'RELEASE6', 'STOP6', 'DELEGATED6',
		'ROUTERADVERT', 'NOCARRIER', 'CARRIER', 'DEPARTED', 'STOPPED', 'PREINIT', 'RECONFIGURE', 'TIMEOUT', 'FAIL'];
	/** Reasons after which the interface no longer holds the DHCPv6 lease. */
	private const array GONE = ['EXPIRE6', 'RELEASE6', 'STOP6', 'DEPARTED', 'STOPPED'];

	public function __construct(public string $directory = self::DIRECTORY) {}

	/**
	 * The record for one hook call, from the hook environment. Unknown reasons and invalid values are dropped.
	 * @param array<string,string> $env
	 * @return ?array{interface:string,reason:string,time:int,addresses:list<string>,prefixes:list<string>,dns:list<string>,domains:list<string>,router:?string,delegated:?string}
	 */
	public static function fromEnvironment(array $env, int $time, ?array $previous = null): ?array {
		$interface = $env['interface'] ?? '';
		$reason = $env['reason'] ?? '';
		if (!InterfaceBinding::validDevice($interface) || !in_array($reason, self::REASONS, true)) {
			return null;
		}
		$record = $previous ?? ['addresses' => [], 'prefixes' => [], 'dns' => [], 'domains' => [], 'router' => null, 'delegated' => null];
		$record = ['interface' => $interface, 'reason' => $reason, 'time' => $time] + $record;
		if (in_array($reason, ['BOUND6', 'RENEW6', 'REBIND6', 'REBOOT6', 'INFORM6'], true)) {
			$addresses = [];
			$prefixes = [];
			foreach ($env as $name => $value) {
				if (preg_match('/\Anew_dhcp6_ia_na[0-9]+_ia_addr[0-9]+\z/D', $name) === 1 && self::ip($value)) {
					$addresses[] = inet_ntop(inet_pton($value));
				}
				if (preg_match('/\Anew_(dhcp6_ia_pd[0-9]+_prefix[0-9]+)\z/D', $name, $m) === 1 && self::ip($value)) {
					$length = $env['new_' . $m[1] . '_length'] ?? '';
					if (preg_match('/\A(?:[1-9]|[1-9][0-9]|1[01][0-9]|12[0-8])\z/D', $length) === 1) {
						$prefixes[] = inet_ntop(inet_pton($value)) . '/' . $length;
					}
				}
			}
			sort($addresses);
			sort($prefixes);
			if ($reason !== 'INFORM6') {
				$record['addresses'] = $addresses;
				$record['prefixes'] = $prefixes;
			}
			$record['dns'] = self::list($env['new_dhcp6_name_servers'] ?? '', static fn(string $v): bool => self::ip($v));
			$record['domains'] = self::list($env['new_dhcp6_domain_search'] ?? '',
				static fn(string $v): bool => preg_match('/\A[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9.])?\z/D', $v) === 1);
		} elseif ($reason === 'DELEGATED6') {
			$delegated = $env['new_delegated_dhcp6_prefix'] ?? '';
			$parts = explode('/', $delegated, 2);
			$record['delegated'] = count($parts) === 2 && self::ip($parts[0]) && ctype_digit($parts[1]) && (int)$parts[1] <= 128
				? inet_ntop(inet_pton($parts[0])) . '/' . $parts[1] : null;
		} elseif ($reason === 'ROUTERADVERT') {
			$from = $env['nd1_from'] ?? '';
			$record['router'] = self::ip($from) ? inet_ntop(inet_pton($from)) : $record['router'];
		} elseif (in_array($reason, self::GONE, true)) {
			$record['addresses'] = [];
			$record['prefixes'] = [];
			$record['delegated'] = null;
		}
		return $record;
	}

	/** Record one hook call. Returns the stored record, or null when the call carried nothing to keep. */
	public function record(array $env, int $time): ?array {
		$interface = $env['interface'] ?? '';
		$previous = InterfaceBinding::validDevice($interface) ? $this->read($interface) : null;
		$record = self::fromEnvironment($env, $time, $previous === null ? null : array_diff_key($previous, ['interface' => 1, 'reason' => 1, 'time' => 1]));
		if ($record === null) {
			return null;
		}
		if (!is_dir($this->directory) && !mkdir($this->directory, 0755, true) && !is_dir($this->directory)) {
			throw new RuntimeException('Cannot create the DHCPv6 lease directory.');
		}
		(new AtomicTextFile())->write($this->file($interface), json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES) . "\n", 0644);
		return $record;
	}

	public function read(string $interface): ?array {
		if (!InterfaceBinding::validDevice($interface)) {
			return null;
		}
		$text = @file_get_contents($this->file($interface), length: 65536);
		$data = $text === false ? null : json_decode($text, true);
		return is_array($data) && ($data['interface'] ?? null) === $interface ? $data : null;
	}

	/** Forget a stopped client's records, so status does not show an old lease as current. */
	public function clear(array $interfaces): void {
		foreach ($interfaces as $interface) {
			if (InterfaceBinding::validDevice($interface) && is_file($this->file($interface))) {
				unlink($this->file($interface));
			}
		}
	}

	private function file(string $interface): string {
		return $this->directory . '/' . $interface . '.json';
	}

	private static function ip(string $value): bool {
		return filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
	}

	/** @return list<string> */
	private static function list(string $value, callable $valid): array {
		return array_values(array_slice(array_filter(preg_split('/\s+/', trim($value)) ?: [], static fn(string $v): bool => $v !== '' && $valid($v)), 0, 16));
	}
}
