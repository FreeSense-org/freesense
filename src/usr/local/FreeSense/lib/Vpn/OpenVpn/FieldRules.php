<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

/**
 * The field checks the three OpenVPN editors share (the pinned openvpn_validate_* functions and the page checks), collecting
 * one message per field. Network fields may name host or network aliases (the names the caller passes).
 */
final class FieldRules {
	public const array NETBIOS_TYPES = ['0' => 'none', '1' => 'b-node', '2' => 'p-node', '4' => 'm-node', '8' => 'h-node'];
	public const array PING_ACTIONS = ['ping_restart' => 'ping-restart -- Restart OpenVPN after timeout', 'ping_exit' => 'ping-exit -- Exit OpenVPN after timeout'];

	/** @var array<string,string> */
	private array $errors = [];

	/** @param array<string,mixed> $values @param list<string> $aliases host/network alias names */
	public function __construct(private array $values, private array $aliases = []) {}

	public function text(string $name): string {
		$value = $this->values[$name] ?? '';
		return is_string($value) ? $value : (is_int($value) ? (string)$value : '');
	}

	public function on(string $name): bool {
		$value = $this->values[$name] ?? false;
		return $value === true || $value === 'yes';
	}

	/** @return list<string> */
	public function items(string $name): array {
		$value = $this->values[$name] ?? [];
		return is_array($value) ? array_values(array_map('strval', $value)) : [];
	}

	public function fail(string $field, string $message): void {
		$this->errors[$field] ??= $message;
	}

	public function check(bool $valid, string $field, string $message): void {
		if (!$valid) {
			$this->fail($field, $message);
		}
	}

	/** @param array<string|int,mixed> $choices */
	public function choice(string $field, array $choices, string $message, bool $allowEmpty = true): void {
		$value = $this->text($field);
		if (($value !== '' || !$allowEmpty) && !array_key_exists($value, $choices)) {
			$this->fail($field, $message);
		}
	}

	public function digits(string $field, string $message): void {
		$value = $this->text($field);
		$this->check($value === '' || preg_match('/\A[0-9]{1,9}\z/', $value) === 1, $field, $message);
	}

	public function port(string $field, string $label, int $first = 0): void {
		$value = trim($this->text($field));
		$this->check(preg_match('/\A[0-9]{1,5}\z/', $value) === 1 && $value !== '0' && (int)$value >= $first && (int)$value <= 65535,
			$field, "The field '{$label}' must contain a valid port, ranging from {$first} to 65535.");
	}

	public function host(string $field, string $label): void {
		$value = trim($this->text($field));
		$this->check($value !== '' && (self::ip($value) || self::domain($value)), $field, "The field '{$label}' must contain a valid IP address or domain name.");
	}

	public function ipAddress(string $field, string $message, int $family = 0): void {
		$value = trim($this->text($field));
		$this->check($value === '' || self::ip($value, $family), $field, $message);
	}

	/** Comma separated networks or host/network aliases (openvpn_validate_cidr with multiple and alias). */
	public function networks(string $field, string $label, int $family): void {
		$value = trim($this->text($field));
		if ($value === '') {
			return;
		}
		foreach (explode(',', $value) as $network) {
			$network = trim($network);
			$valid = in_array($network, $this->aliases, true) || ($family === 4 ? TunnelMath::isSubnet($network, 4)
				: TunnelMath::isSubnet(str_contains($network, '/') ? $network : $network . '/128', 6));
			if (!$valid) {
				$this->fail($field, "The field '{$label}' must contain only valid ipv{$family} CIDR range(s) or FQDN(s) separated by commas.");
				return;
			}
		}
	}

	public function tunnel(string $field, int $family): void {
		$value = trim($this->text($field));
		if ($value !== '' && !in_array($value, $this->aliases, true) && !TunnelMath::isSubnet($value, $family)) {
			$this->fail($field, $family === 4
				? "The field 'IPv4 Tunnel Network' must contain a valid IPv4 subnet with CIDR mask or an alias with a single IPv4 subnet with CIDR mask."
				: "The field 'IPv6 Tunnel Network' must contain a valid IPv6 prefix or an alias with a single IPv6 prefix.");
		}
	}

	public function staticKey(string $field, string $message): void {
		$value = $this->text($field);
		$this->check(str_contains($value, '-----BEGIN OpenVPN Static key V1-----') && str_contains($value, '-----END OpenVPN Static key V1-----'), $field, $message);
	}

	/** The DNS, NTP and NetBIOS options of servers and overrides. */
	public function pushedOptions(): void {
		if ($this->on('dns_domain_enable')) {
			$this->check(self::domain($this->text('dns_domain')), 'dns_domain', "The field 'DNS Default Domain' must contain a valid domain name");
		}
		if ($this->on('netbios_enable') && $this->text('netbios_scope') !== '') {
			$this->check(preg_match('/\A[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*\z/', $this->text('netbios_scope')) === 1, 'netbios_scope',
				"The field 'NetBIOS Scope ID' may only contain letters, digits, hyphens, underscores and dots");
		}
		if ($this->on('dns_server_enable')) {
			for ($i = 1; $i <= 4; ++$i) {
				$this->ipAddress("dns_server{$i}", "The field 'DNS Server #{$i}' must contain a valid IPv4 or IPv6 address");
			}
		}
		if ($this->on('ntp_server_enable')) {
			for ($i = 1; $i <= 2; ++$i) {
				$this->ipAddress("ntp_server{$i}", "The field 'NTP Server #{$i}' must contain a valid IP address");
			}
		}
		if ($this->on('netbios_enable')) {
			if ($this->on('wins_server_enable')) {
				$this->ipAddress('wins_server1', "The field 'WINS Server #1' must contain a valid IP address");
				$this->ipAddress('wins_server2', "The field 'WINS Server #2' must contain a valid IP address");
			}
			if ($this->on('nbdd_server_enable')) {
				$this->ipAddress('nbdd_server1', "The field 'NetBIOS Data Distribution Server #1' must contain a valid IP address");
				$this->ipAddress('nbdd_server2', "The field 'NetBIOS Data Distribution Server #2' must contain a valid IP address");
			}
			$this->choice('netbios_ntype', self::NETBIOS_TYPES, 'The selected NetBIOS Node Type is not valid.');
		}
	}

	/** The stored pushed options, in the pinned order of a server record. @return array<string,string|bool|null> */
	public function pushedRecord(bool $override = false): array {
		$record = [];
		if ($this->on('dns_domain_enable')) {
			$record['dns_domain'] = $this->text('dns_domain');
		}
		if ($this->on('dns_server_enable')) {
			for ($i = 1; $i <= 4; ++$i) {
				$record["dns_server{$i}"] = trim($this->text("dns_server{$i}"));
			}
		}
		if ($override) {
			$record['push_blockoutsidedns'] = $this->yes('push_blockoutsidedns');
			$record['push_register_dns'] = $this->yes('push_register_dns');
		}
		return $record;
	}

	/** @return array<string,string> */
	public function netbiosRecord(): array {
		$record = ['netbios_enable' => $this->yes('netbios_enable')];
		if ($this->on('netbios_enable')) {
			$record['netbios_ntype'] = $this->text('netbios_ntype');
			$record['netbios_scope'] = $this->text('netbios_scope');
			if ($this->on('wins_server_enable')) {
				$record['wins_server1'] = trim($this->text('wins_server1'));
				$record['wins_server2'] = trim($this->text('wins_server2'));
			}
			if ($this->on('nbdd_server_enable')) {
				$record['nbdd_server1'] = trim($this->text('nbdd_server1'));
				$record['nbdd_server2'] = trim($this->text('nbdd_server2'));
			}
		}
		return $record;
	}

	/** A pinned checkbox value: 'yes' when checked, '' otherwise. */
	public function yes(string $name): string {
		return $this->on($name) ? 'yes' : '';
	}

	public function throwIfAny(): void {
		if ($this->errors !== []) {
			throw new EditorErrors($this->errors);
		}
	}

	public static function ip(string $value, int $family = 0): bool {
		$flags = $family === 4 ? FILTER_FLAG_IPV4 : ($family === 6 ? FILTER_FLAG_IPV6 : 0);
		return filter_var($value, FILTER_VALIDATE_IP, $flags) !== false;
	}

	public static function domain(string $value): bool {
		return strlen($value) <= 253 && preg_match('/\A(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.?\z/', $value) === 1;
	}
}
