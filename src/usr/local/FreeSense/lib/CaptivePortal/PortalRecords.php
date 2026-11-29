<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal;

use DOMDocument;
use DomainException;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** The MACs, Allowed IP Addresses and Allowed Hostnames lists of a zone, validated and sorted as 1.2 stores them. */
enum PortalRecords: string {
	case Mac = 'passthrumac';
	case Ip = 'allowedip';
	case Hostname = 'allowedhostname';

	public const int MAX_RECORDS = 4096;
	public const int MAX_BANDWIDTH = 999999;
	public const array DIRECTIONS = ['both', 'from', 'to'];

	/** The field that identifies and sorts a record. */
	public function key(): string {
		return match ($this) { self::Mac => 'mac', self::Ip => 'ip', self::Hostname => 'hostname' };
	}

	/** @return list<string> stored member names in order */
	private function members(): array {
		return match ($this) {
			self::Mac => ['action', 'mac', 'bw_up', 'bw_down', 'username', 'descr', 'logintype', 'ip'],
			self::Ip => ['ip', 'sn', 'descr', 'dir', 'bw_up', 'bw_down'],
			self::Hostname => ['hostname', 'sn', 'dir', 'descr', 'bw_up', 'bw_down'],
		};
	}

	/** @return list<array<string,string>> */
	public function all(DOMDocument $doc, string $zone): array {
		return PortalConfig::records(PortalConfig::zone($doc, $zone), $this->value);
	}

	/**
	 * Add a record (null index) or replace the one at the index.
	 * @param array<string,mixed> $values
	 * @param list<string> $ownMacs MAC addresses of the firewall's interfaces, which cannot be listed
	 */
	public function save(DOMDocument $doc, string $zone, ?int $index, array $values, array $ownMacs = []): void {
		$records = $this->all($doc, $zone);
		if ($index !== null && !isset($records[$index])) throw new DomainException('The entry no longer exists.');
		$record = $this->validated($values, $ownMacs);
		foreach ($records as $other => $existing) {
			if ($other === $index) continue;
			$same = match ($this) {
				self::Mac => strcasecmp($existing['mac'] ?? '', $record['mac']) === 0,
				self::Ip => ($existing['ip'] ?? '') === $record['ip'] && (int)($existing['sn'] ?? 32) === (int)$record['sn'],
				self::Hostname => strcasecmp($existing['hostname'] ?? '', $record['hostname']) === 0,
			};
			if ($same) {
				throw new InvalidField($this->key(), match ($this) {
					self::Mac => 'This MAC address is already listed.',
					self::Ip => "[{$record['ip']}/{$record['sn']}] already exists.",
					self::Hostname => 'This hostname is already allowed.',
				});
			}
		}
		if ($index === null) {
			if (count($records) >= self::MAX_RECORDS) throw new InvalidField($this->key(), 'The list is full.');
			$records[] = $record;
		} else {
			// Auto-added pass-through entries keep their login type and address.
			$records[$index] = $record + array_intersect_key($records[$index], ['logintype' => 0, 'ip' => 0, 'username' => 0]);
		}
		$this->write($doc, $zone, $records);
	}

	public function remove(DOMDocument $doc, string $zone, int $index): array {
		$records = $this->all($doc, $zone);
		$removed = $records[$index] ?? throw new DomainException('The entry no longer exists.');
		array_splice($records, $index, 1);
		$this->write($doc, $zone, $records);
		return $removed;
	}

	/** @param list<array<string,string>> $records */
	public function write(DOMDocument $doc, string $zone, array $records): void {
		$key = $this->key();
		usort($records, static fn(array $a, array $b): int => strnatcmp($a[$key] ?? '', $b[$key] ?? ''));
		$order = array_flip($this->members());
		foreach ($records as &$record) {
			uksort($record, static fn(string $a, string $b): int => ($order[$a] ?? 99) <=> ($order[$b] ?? 99));
		}
		unset($record);
		PortalConfig::replaceRecords(PortalConfig::zone($doc, $zone), $this->value, $records);
	}

	/** @return array<string,string> */
	private function validated(array $values, array $ownMacs): array {
		$text = static fn(string $field): string => trim((string)($values[$field] ?? ''));
		$descr = $text('descr');
		if (strlen($descr) > 255 || preg_match('/\p{Cc}/u', $descr) === 1) throw new InvalidField('descr', 'Enter a description of one line, up to 255 bytes.');
		$bandwidth = [];
		foreach (['bw_up' => 'Upload bandwidth', 'bw_down' => 'Download bandwidth'] as $field => $label) {
			$value = $text($field);
			if ($value !== '' && (preg_match('/\A[1-9][0-9]{0,5}\z/D', $value) !== 1 || (int)$value > self::MAX_BANDWIDTH)) {
				throw new InvalidField($field, "$label value must be an integer from 1 to " . self::MAX_BANDWIDTH . '.');
			}
			if ($value !== '') $bandwidth[$field] = $value;
		}
		if ($this === self::Mac) {
			$action = $text('action');
			if (!in_array($action, ['pass', 'block'], true)) throw new InvalidField('action', 'Choose Pass or Block.');
			$mac = self::mac($text('mac')) ?? throw new InvalidField('mac', 'A valid MAC address must be specified. [' . $text('mac') . ']');
			if (in_array($mac, $ownMacs, true)) throw new InvalidField('mac', "The MAC address $mac belongs to a local interface.");
			return ['action' => $action, 'mac' => $mac] + $bandwidth + ($descr === '' ? [] : ['descr' => $descr]);
		}
		$direction = $text('dir') ?: 'both';
		if (!in_array($direction, self::DIRECTIONS, true)) throw new InvalidField('dir', 'Choose a direction.');
		if ($this === self::Ip) {
			$ip = $text('ip');
			if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
				throw new InvalidField('ip', 'A valid IP address must be specified. [' . substr($ip, 0, 64) . ']');
			}
			$prefix = $text('sn') ?: '32';
			if (preg_match('/\A(?:[1-9]|[12][0-9]|3[0-2])\z/D', $prefix) !== 1) throw new InvalidField('sn', 'Choose a subnet mask from 1 to 32.');
			return ['ip' => $ip, 'sn' => $prefix, 'descr' => $descr, 'dir' => $direction] + $bandwidth;
		}
		$host = $text('hostname');
		if (preg_match('/\A(?=.{1,253}\z)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?\z/D', $host) !== 1) {
			throw new InvalidField('hostname', 'A valid Hostname must be specified. [' . substr($host, 0, 64) . ']');
		}
		return ['hostname' => $host, 'sn' => '', 'dir' => $direction, 'descr' => $descr] + $bandwidth;
	}

	/** `aa:bb:cc:dd:ee:ff`, optionally with a mask length (`/24`), as 1.2 accepts; lower case. */
	public static function mac(string $text): ?string {
		$text = strtolower(str_replace('-', ':', $text));
		return preg_match('~\A[0-9a-f]{2}(?::[0-9a-f]{2}){5}(?:/(?:[1-9]|[1-3][0-9]|4[0-8]))?\z~D', $text) === 1 ? $text : null;
	}

	/** Throw for a stored record no page would accept, so it never reaches the packet filter. */
	public function usable(array $record): bool {
		try {
			$this->validated($record + ['action' => 'pass'], []);
			return true;
		} catch (InvalidArgumentException) {
			return false;
		}
	}
}
