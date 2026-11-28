<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use InvalidArgumentException;

/** One subject alternative name: the pinned types FQDN or hostname (DNS), IP address, URI and email address. */
final readonly class AltName {
	public const array TYPES = ['DNS', 'IP', 'URI', 'email'];

	public function __construct(public string $type, public string $value) {
		$plain = preg_match('/\A[\x21-\x7E]{1,253}\z/', $value) === 1 && strpbrk($value, '$#"\'\\') === false;
		$valid = $plain && match ($type) {
			'DNS' => preg_match('/\A(?:\*\.)?[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?\z/', $value) === 1,
			'IP' => filter_var($value, FILTER_VALIDATE_IP) !== false,
			'URI' => preg_match('~\A[A-Za-z][A-Za-z0-9+.-]*:\S+\z~', $value) === 1,
			'email' => filter_var($value, FILTER_VALIDATE_EMAIL) !== false,
			default => false,
		};
		if (!$valid) {
			throw new InvalidArgumentException('Enter a valid ' . match ($type) {
				'DNS' => 'host name or wildcard name', 'IP' => 'IP address', 'URI' => 'URI', default => 'email address',
			} . '.');
		}
	}

	/**
	 * @param list<array{type:string,value:string}> $rows
	 * @return list<self>
	 */
	public static function fromRows(array $rows): array {
		return array_map(static fn(array $row): self => new self($row['type'], $row['value']), $rows);
	}
}
