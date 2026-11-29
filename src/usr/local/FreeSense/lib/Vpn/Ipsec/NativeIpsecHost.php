<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;

/**
 * Interface facts for the IPsec writer from the configured role bindings and a kernel interface snapshot. Addresses are
 * the first global address of the family on the bound device (else the configured static address). A phase 1 endpoint
 * may also be a virtual IP (_vip<id>: its address on its interface) or a gateway group (IpsecEndpoints). Host names resolve
 * through the system resolver. An endpoint on a CARP address is a backup while this node does not hold it.
 */
final readonly class NativeIpsecHost implements IpsecHost {
	/** @var array<string,string> role => device */
	private array $devices;
	/** @var array<string,array<string,array{address:string,prefix:int}>> role => family => configured static address (used when the device has none yet) */
	private array $configured;
	public IpsecEndpoints $endpoints;

	/** @param array<string,array{gateway:string,next_hop?:string,local_address?:string}> $live gateway group name => current member (IpsecFailover) */
	public function __construct(private DOMDocument $document, private InterfaceSnapshot $snapshot, array $live = []) {
		$this->devices = InterfaceBinding::diagnosticAssignments($document);
		$configured = [];
		$xpath = new \DOMXPath($document);
		foreach (array_keys($this->devices) as $role) {
			foreach (['inet' => ['ipaddr', 'subnet'], 'inet6' => ['ipaddrv6', 'subnetv6']] as $family => [$addressField, $prefixField]) {
				$address = trim($xpath->evaluate('string(/*/interfaces/' . $role . '/' . $addressField . ')'));
				$prefix = trim($xpath->evaluate('string(/*/interfaces/' . $role . '/' . $prefixField . ')'));
				if (filter_var($address, FILTER_VALIDATE_IP) !== false && ctype_digit($prefix)) {
					$configured[$role][$family] = ['address' => $address, 'prefix' => (int)$prefix];
				}
			}
		}
		$this->configured = $configured;
		$this->endpoints = new IpsecEndpoints($document, $live);
	}

	public function address(string $interface, string $family): string {
		$endpoint = $this->endpoints->resolve($interface);
		if ($endpoint !== null && $endpoint['address'] !== '') {
			return ($family === 'inet6') === str_contains($endpoint['address'], ':') ? $endpoint['address'] : '';
		}
		$fact = $this->fact($endpoint['role'] ?? $interface, $family);
		return $fact === null ? '' : $fact['address'];
	}

	public function subnet(string $interface, string $family): string {
		$fact = $this->fact($this->endpoints->resolve($interface)['role'] ?? $interface, $family);
		if ($fact === null || !is_int($fact['prefix'] ?? null)) {
			return '';
		}
		return self::network($fact['address'], $fact['prefix']);
	}

	public static function network(string $address, int $prefix): string {
		$packed = inet_pton($address);
		if ($packed === false || $prefix < 0 || $prefix > strlen($packed) * 8) {
			return '';
		}
		$out = '';
		for ($i = 0; $i < strlen($packed); ++$i) {
			$bits = max(0, min(8, $prefix - $i * 8));
			$out .= chr(ord($packed[$i]) & ((0xff << (8 - $bits)) & 0xff));
		}
		$text = inet_ntop($out);
		return $text === false ? '' : $text . '/' . $prefix;
	}

	public function resolve(string $host, string $family): string {
		if (preg_match('/\A(?=.{1,253}\z)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\z/', $host) !== 1) {
			return '';
		}
		if ($family !== 'inet6') {
			$v4 = gethostbynamel($host);
			if (is_array($v4) && $v4 !== []) {
				return $v4[0];
			}
		}
		if ($family !== 'inet') {
			$records = @dns_get_record($host, DNS_AAAA);
			if (is_array($records) && is_string($records[0]['ipv6'] ?? null)) {
				return $records[0]['ipv6'];
			}
		}
		return '';
	}

	public function carpBackup(string $interface): bool {
		return (new \FreeSense\Network\VirtualIp\CarpStatus())->standby($this->document, $interface);
	}

	public function device(string $interface): string {
		return $this->devices[$this->endpoints->resolve($interface)['role'] ?? $interface] ?? '';
	}

	public function interfaces(): array {
		return array_keys($this->devices);
	}

	/** @return array{address:string,prefix:?int}|null */
	private function fact(string $interface, string $family): ?array {
		$device = $this->devices[$interface] ?? '';
		foreach ($this->snapshot->devices[$device][$family] ?? [] as $fact) {
			if ($family === 'inet6' && ($fact['scope'] ?? '') !== 'global' && ($fact['scope'] ?? '') !== 'ula') {
				continue;
			}
			return $fact;
		}
		return $this->configured[$interface][$family] ?? null;
	}
}
