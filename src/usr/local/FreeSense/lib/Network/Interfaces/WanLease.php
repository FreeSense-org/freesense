<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use DateTimeImmutable;
use DateTimeZone;
use RuntimeException;

/* Verify the last lease written by the stock FreeBSD dhclient for this interface. */
final readonly class WanLease {
	private const int LIMIT = 1048576;

	private function __construct(public string $device, public string $address, public int $prefix, public string $gateway,
		public int $expiresAt) {}

	public static function confirm(string $device, string $address, int $prefix, string $gateway, string $directory = '/var/db'): self {
		$bytes = self::read($device, $directory);
		return self::observation($bytes, $device, $address, $prefix, $gateway, time())
			?? throw new RuntimeException('The current DHCP lease does not confirm the WAN address and gateway.');
	}

	private static function read(string $device, string $directory): string {
		if (!InterfaceBinding::validDevice($device)) {
			throw new RuntimeException('Invalid DHCP lease interface.');
		}
		$file = $directory . '/dhclient.leases.' . $device;
		clearstatcache(true, $file);
		$before = @lstat($file);
		if (!is_array($before) || ($before['mode'] & 0170022) !== 0100000 || $before['uid'] !== 0
			|| $before['nlink'] !== 1 || $before['size'] > self::LIMIT) {
			throw new RuntimeException('A trusted FreeBSD DHCP lease is required.');
		}
		$stream = @fopen($file, 'rb');
		if ($stream === false) {
			throw new RuntimeException('Cannot open the DHCP lease.');
		}
		try {
			$fields = array_flip(['dev', 'ino', 'mode', 'uid', 'nlink', 'size', 'mtime', 'ctime']);
			$identity = array_intersect_key($before, $fields);
			$same = static fn(array|false $stat): bool => $stat !== false && array_intersect_key($stat, $fields) === $identity;
			if (!$same(fstat($stream))) {
				throw new RuntimeException('The DHCP lease was replaced before verification.');
			}
			$bytes = stream_get_contents($stream, self::LIMIT + 1);
			clearstatcache(true, $file);
			if (!is_string($bytes) || strlen($bytes) !== $before['size'] || !$same(fstat($stream)) || !$same(@lstat($file))) {
				throw new RuntimeException('The DHCP lease changed during verification.');
			}
		} finally {
			fclose($stream);
		}
		return $bytes;
	}

	/**
	 * The address, prefix and first router of the interface's unexpired lease, for the dynamic IPv4 gateway of a DHCP
	 * interface. Null without a trusted lease file or a usable router.
	 * @return ?array{address:string,prefix:int,gateway:string}
	 */
	public static function current(string $device, ?string $directory = null, ?int $now = null): ?array {
		try {
			$text = self::read($device, $directory ?? (getenv('FREESENSE_DHCP_LEASE_DIR') ?: '/var/db'));
		} catch (RuntimeException) {
			return null;
		}
		$start = strrpos($text, "lease {\n");
		$last = $start === false ? '' : substr($text, $start);
		$field = static fn(string $pattern): string => preg_match('/^  ' . $pattern . ';$/m', $last, $m) === 1 ? $m[1] : '';
		$address = $field('fixed-address ([0-9.]+)');
		$mask = ip2long($field('option subnet-mask ([0-9.]+)'));
		$gateway = $field('option routers ([0-9.]+)(?:,[0-9.]+)*');
		$end = self::expiry($field('expire ([^;]+)'));
		if ($field('interface "([^"]+)"') !== $device || $mask === false || $end === null || $end->getTimestamp() <= ($now ?? time())) {
			return null;
		}
		$prefix = substr_count(decbin($mask), '1');
		if ($prefix === 0 || long2ip(-1 << (32 - $prefix)) !== long2ip($mask)) return null;
		foreach ([$address, $gateway] as $host) {
			if (!\FreeSense\Network\IpLiteral::parse($host)?->isIpv4Unicast() || str_starts_with($host, '169.254.')) return null;
		}
		try {
			WanAddress::checkGateway($address, (string)$prefix, $gateway);
		} catch (\InvalidArgumentException) {
			return null;
		}
		return ['address' => $address, 'prefix' => $prefix, 'gateway' => $gateway];
	}

	/** Match the most recent record, retaining its UTC deadline with the confirmed link values. */
	public static function observation(string $text, string $device, string $address, int $prefix, string $gateway, int $now): ?self {
		if (strlen($text) > self::LIMIT || !InterfaceBinding::validDevice($device) || $prefix < 1 || $prefix > 31) {
			return null;
		}
		try {
			WanAddress::checkGateway($address, (string)$prefix, $gateway);
		} catch (\InvalidArgumentException) {
			return null;
		}
		if (str_starts_with($address, '169.254.') || str_starts_with($gateway, '169.254.')) {
			return null;
		}
		$fields = self::lastFields($text);
		if ($fields === null || ($fields['interface'] ?? '') !== '"' . $device . '"' || ($fields['fixed-address'] ?? '') !== $address
			|| ($fields['option routers'] ?? '') !== $gateway || ($fields['option subnet-mask'] ?? '') !== long2ip(-1 << (32 - $prefix))) {
			return null;
		}
		$end = self::expiry($fields['expire'] ?? '');
		return $end !== null && $end->getTimestamp() > $now ? new self($device, $address, $prefix, $gateway, $end->getTimestamp()) : null;
	}

	/** Only remove an address that the trusted lease file assigns to this device. A router option is optional. */
	public static function assignedAddress(string $device, string $directory): ?string {
		$fields = self::lastFields(self::read($device, $directory));
		$address = $fields['fixed-address'] ?? '';
		return ($fields['interface'] ?? null) === '"' . $device . '"' && \FreeSense\Network\IpLiteral::parse($address)?->isIpv4Unicast() ? $address : null;
	}

	private static function lastFields(string $text): ?array {
		$start = strrpos($text, "\nlease {\n");
		$last = $start === false ? $text : substr($text, $start + 1);
		$lines = explode("\n", rtrim($last, "\n"));
		if (array_pop($lines) !== '}') {
			return null;
		}
		$fields = [];
		while (($line = array_pop($lines)) !== null && $line !== 'lease {') {
			if (!preg_match('/\A  (interface|fixed-address|option [a-z0-9-]+|expire|renew|rebind|next-server|filename|server-name) (.+);\z/D', $line, $m)
				|| isset($fields[$m[1]])) {
				return null;
			}
			$fields[$m[1]] = $m[2];
		}
		return $line === null ? null : $fields;
	}

	/* A lease deadline as dhclient writes it: weekday, then a UTC date whose month and day have no leading zero. */
	private static function expiry(string $text): ?DateTimeImmutable {
		if (!preg_match('/\A[0-6] (\d{4})\/(\d{1,2})\/(\d{1,2}) ([01]\d|2[0-3]):([0-5]\d):([0-5]\d)\z/D', $text, $m)
			|| !checkdate((int)$m[2], (int)$m[3], (int)$m[1])) {
			return null;
		}
		return (new DateTimeImmutable('@0'))->setTimezone(new DateTimeZone('UTC'))
			->setDate((int)$m[1], (int)$m[2], (int)$m[3])->setTime((int)$m[4], (int)$m[5], (int)$m[6]);
	}
}
