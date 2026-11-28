<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\VirtualIp;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\Interfaces\StaticIpv6;
use FreeSense\Config\PrivateFile;
use FreeSense\System\KernelBoot;
use FreeSense\Validation\TextFormat;
use RuntimeException;

/** The configuration lock serializes mutations. Every change to native ownership is committed atomically. */
final readonly class VirtualIpReceipt {
	private const int LIMIT = 98304;
	public function __construct(private string $directory) {}

	public static function installed(): self {
		return new self(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
	}

	public static function boot(): string {
		return KernelBoot::current();
	}

	public static function links(mixed $map, bool $ownership = false): array {
		if (!is_array($map) || count($map) > 2 * VirtualIps::MAX) throw new RuntimeException('Invalid virtual IP ownership map.');
		$addresses = [];
		foreach ($map as $id => $link) {
			if (!is_string($id) || !TextFormat::Identifier128->accepts($id) || !is_array($link)
				|| array_keys($link) !== ($ownership ? ['role','device','address','primary','prefix','hardware']
					: ['role','device','address','primary','prefix']) || !in_array($link['role'], ['lan','wan'], true)
				|| !is_string($link['device']) || !InterfaceBinding::validDevice($link['device']) || !is_string($link['primary'])
				|| !is_string($link['address']) || !is_int($link['prefix']) || isset($addresses[$link['address']]) || $link['primary'] === $link['address']) {
				throw new RuntimeException('Invalid virtual IP ownership entry.');
			}
			if ($ownership && $link['hardware'] !== null && (!is_string($link['hardware']) || !preg_match('/\A(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\z/', $link['hardware']))) {
				throw new RuntimeException('Invalid interface identity in virtual IP ownership.');
			}
			$address = $link['address'];
			$primary = $link['primary'];
			$prefix = $link['prefix'];
			if (str_contains($address, ':')) {
				if (!TextFormat::Ipv6RoutedHost->accepts($address) || !TextFormat::Ipv6RoutedHost->accepts($primary) || $prefix !== 64
					|| StaticIpv6::network($address) !== StaticIpv6::network($primary) || inet_ntop(inet_pton($address)) !== $address) {
					throw new RuntimeException('Invalid IPv6 ownership entry.');
				}
			} elseif (!TextFormat::Ipv4Unicast->accepts($address) || !TextFormat::Ipv4Unicast->accepts($primary)
				|| $prefix < 1 || $prefix > 32 || !LanAddress::isHostOnNetwork($address, LanAddress::network("$primary/$prefix"))) {
				throw new RuntimeException('Invalid IPv4 ownership entry.');
			}
			$addresses[$address] = true;
		}
		return $map;
	}

	public function read(): array {
		$file = $this->directory . '/virtual-ip-ownership.json';
		$bytes = PrivateFile::read($file, self::LIMIT);
		if ($bytes === null) return ['boot'=>null,'active'=>[],'previous'=>null,'owned'=>[]];
		$record = json_decode($bytes, true, 16, JSON_THROW_ON_ERROR);
		if (!is_array($record) || array_keys($record) !== ['boot','active','previous','owned'] || !KernelBoot::valid($record['boot'])) {
			throw new RuntimeException('Invalid virtual IP ownership file.');
		}
		self::links($record['active']);
		self::links($record['owned'], true);
		if ($record['previous'] !== null) self::links($record['previous']);
		return $record;
	}

	public function save(array $record): void {
		$bytes = json_encode($record, JSON_THROW_ON_ERROR);
		if (strlen($bytes) > self::LIMIT) throw new RuntimeException('Virtual IP ownership exceeds its size limit.');
		PrivateFile::replace($this->directory . '/virtual-ip-ownership.json', $bytes);
	}

	/** Return only current-boot ownership. A missing/foreign address must never relax another service's checks. */
	public function owned(?array $devices = null): array {
		$record = $this->read();
		if (!$record['owned'] || $record['boot'] !== self::boot()) return [];
		$devices ??= (new SnapshotCollector())->collect()->devices;
		return array_filter($record['owned'], static fn(array $link, string $id): bool =>
			($record['active'][$id] ?? null) === array_diff_key($link, ['hardware'=>true]) && self::sameInterface($link, $devices), ARRAY_FILTER_USE_BOTH);
	}

	public static function sameInterface(array $link, array $devices): bool {
		return isset($devices[$link['device']]) && ($devices[$link['device']]['mac'] ?? null) === $link['hardware'];
	}

	public static function recognizes(array $owned, string $device, array $entry, bool $allowDad = false): bool {
		foreach ($owned as $link) {
			if ($device === $link['device'] && $entry['address'] === $link['address']
				&& $entry['prefix'] === (str_contains($link['address'], ':') ? 128 : 32) && array_diff($entry['flags'] ?? [], $allowDad ? ['tentative','duplicated'] : []) === []) {
				return true;
			}
		}
		return false;
	}
}
