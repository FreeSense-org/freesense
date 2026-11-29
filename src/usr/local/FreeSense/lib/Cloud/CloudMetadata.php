<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Cloud;

use FreeSense\Network\IpLiteral;
use FreeSense\Validation\TextFormat;

/**
 * What first boot takes from a cloud datasource: the document of `cloud-init query --all`, with the selected cloud-config
 * keys (hostname, fqdn, timezone, ssh_authorized_keys, freesense) and the network description merged into its top level.
 * Everything is checked here, before anything is applied; invalid data applies nothing.
 */
final readonly class CloudMetadata {
	private const int MAX_KEYS = 64;
	private const int MAX_CIDRS = 64;
	private const string KEY = '/\A(?:ssh-(?:rsa|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+\/]+={0,3}(?: [^\p{Cc}]*)?\z/u';
	private const array FLEET_MODES = ['attended', 'pin', 'unattended'];

	/**
	 * @param list<string> $sshKeys public keys for the administrator
	 * @param list<CloudInterface> $interfaces
	 * @param array<string,string> $roles device, name or MAC => role
	 * @param list<string> $managementCidrs where SSH may come from on a machine with one card
	 * @param ?array<string,mixed> $fleetSeed
	 */
	private function __construct(public string $instanceId, public ?string $hostname, public ?string $domain, public ?string $timezone,
		public array $sshKeys, public array $interfaces, public array $roles, public array $managementCidrs, public ?array $fleetSeed) {}

	/**
	 * @param array<string,mixed> $query
	 * @param bool $declaresKeys the raw user data names ssh_authorized_keys, so none arriving is a failure
	 */
	public static function fromQuery(array $query, bool $declaresKeys = false): self {
		$meta = is_array($query['ds']['meta_data'] ?? null) ? $query['ds']['meta_data'] : [];
		$v1 = is_array($query['v1'] ?? null) ? $query['v1'] : [];
		$first = static function (mixed ...$values): ?string {
			return array_find($values, static fn(mixed $value): bool => is_string($value) && trim($value) !== '');
		};
		$instance = $first($query['instance_id'] ?? null, $meta['instance-id'] ?? null, $meta['uuid'] ?? null);
		if ($instance === null || strlen($instance) > 128 || preg_match('/\A[A-Za-z0-9._:-]+\z/', $instance) !== 1) {
			throw new InvalidMetadata('The datasource gives no usable instance ID.');
		}
		// The datasource's own value comes before cloud-init's cut-down views, which would lose the domain.
		[$hostname, $domain] = self::name($first($query['fqdn'] ?? null, $query['hostname'] ?? null, $meta['local-hostname'] ?? null,
			$meta['hostname'] ?? null, $meta['local_hostname'] ?? null, $query['local_hostname'] ?? null, $query['local-hostname'] ?? null,
			$v1['hostname'] ?? null, $v1['local_hostname'] ?? null, $v1['local-hostname'] ?? null));
		$timezone = $query['timezone'] ?? null;
		if ($timezone !== null && $timezone !== '' && (!is_string($timezone) || preg_match('/\A[A-Za-z0-9_+-]+(?:\/[A-Za-z0-9_+-]+){0,2}\z/', $timezone) !== 1)) {
			throw new InvalidMetadata('The time zone is not valid.');
		}
		$keys = self::keys($query['ssh_authorized_keys'] ?? $query['public_ssh_keys'] ?? $meta['public_keys'] ?? $meta['public-keys'] ?? []);
		if ($declaresKeys && $keys === []) {
			throw new InvalidMetadata('The user data declares ssh_authorized_keys but none arrived.');
		}
		$extension = $query['freesense'] ?? [];
		if (!is_array($extension)) {
			throw new InvalidMetadata('The freesense extension is not an object.');
		}
		return new self($instance, $hostname, $domain, $timezone === '' ? null : $timezone, $keys,
			CloudNetwork::interfaces($query['network'] ?? $query['ds']['network_json'] ?? $query['ds']['network_config'] ?? null),
			self::roles($extension['interfaces'] ?? []), self::cidrs($extension['management_cidrs'] ?? []), self::fleet($extension['fleet'] ?? null));
	}

	/** @return array{0:?string,1:?string} */
	private static function name(?string $name): array {
		if ($name === null) {
			return [null, null];
		}
		$name = rtrim(trim($name), '.');
		[$host, $domain] = array_pad(explode('.', $name, 2), 2, null);
		if (strlen($name) > 253 || !TextFormat::DnsLabel->accepts($host) || ($domain !== null && !TextFormat::Hostname->accepts($domain))) {
			throw new InvalidMetadata('The host name is not valid.');
		}
		return [$host, $domain];
	}

	/** @return list<string> */
	private static function keys(mixed $values): array {
		if (!is_array($values)) {
			throw new InvalidMetadata('ssh_authorized_keys is not a list.');
		}
		$keys = [];
		foreach ($values as $value) {
			$value = is_string($value) ? trim($value) : '';
			$data = preg_match(self::KEY, $value) === 1 ? base64_decode(explode(' ', $value)[1], true) : false;
			if ($data === false || strlen($data) < 16 || strlen($value) > 8192) {
				throw new InvalidMetadata('An SSH public key is not valid.');
			}
			$keys[$value] = true;
		}
		if (count($keys) > self::MAX_KEYS) {
			throw new InvalidMetadata('There are too many SSH public keys.');
		}
		return array_keys($keys);
	}

	/** A list of {match, role} records, or a map of match => role. @return array<string,string> */
	private static function roles(mixed $mapping): array {
		if (!is_array($mapping)) {
			throw new InvalidMetadata('The FreeSense interface mapping is not a list.');
		}
		$roles = [];
		foreach ($mapping as $key => $value) {
			[$match, $role] = is_array($value) ? [$value['match'] ?? $value['name'] ?? $value['mac'] ?? null, $value['role'] ?? null] : [$key, $value];
			if (!is_string($match) || $match === '' || !is_string($role) || isset($roles[$match])) {
				throw new InvalidMetadata('The FreeSense interface mapping is not valid.');
			}
			$roles[$match] = $role;
		}
		return $roles;
	}

	/** @return list<string> networks with the host bits cleared */
	private static function cidrs(mixed $values): array {
		if (!is_array($values) || count($values) > self::MAX_CIDRS) {
			throw new InvalidMetadata('management_cidrs is not a list.');
		}
		$result = [];
		foreach ($values as $value) {
			$parsed = is_string($value) ? IpLiteral::parse($value) : null;
			if ($parsed === null) {
				throw new InvalidMetadata('A management network is not valid.');
			}
			$address = (string)inet_pton(explode('/', $value)[0]);
			$bits = $parsed->prefix ?? 8 * strlen($address);
			$mask = str_repeat("\xff", intdiv($bits, 8)) . ($bits % 8 === 0 ? '' : chr(0xff << (8 - $bits % 8) & 0xff));
			$result[] = inet_ntop($address & str_pad($mask, strlen($address), "\0")) . '/' . $bits;
		}
		return array_values(array_unique($result));
	}

	/** The Fleet join seed; Fleet checks it fully when it is used. @return ?array<string,mixed> */
	private static function fleet(mixed $seed): ?array {
		if ($seed === null) {
			return null;
		}
		if (!is_array($seed) || ($seed['version'] ?? null) !== 1 || !in_array($seed['mode'] ?? null, self::FLEET_MODES, true)
			|| !is_string($seed['link'] ?? null) || !str_starts_with($seed['link'], 'https://')) {
			throw new InvalidMetadata('freesense.fleet is not a FreeSense Fleet join seed (version 1, mode, https link).');
		}
		return $seed;
	}
}
