<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

/** One `dyndnses/dyndns` record as the update code reads it. The password stays in its stored base64 form until used. */
final readonly class DynamicDnsClient {
	/** @param array<string,string> $fields the stored 1.2 fields; a flag is present when it is set */
	public function __construct(public int $index, private array $fields) {}

	public function text(string $name): string {
		return $this->fields[$name] ?? '';
	}

	public function flag(string $name): bool {
		return isset($this->fields[$name]);
	}

	public function enabled(): bool {
		return $this->flag('enable');
	}

	public function type(): string {
		return $this->text('type');
	}

	/** The monitored interface or gateway group, without the 1.2 6rd/6to4 suffix. */
	public function interface(): string {
		return self::bare($this->text('interface'));
	}

	public function requestInterface(): string {
		return self::bare($this->text('requestif')) ?: $this->interface();
	}

	public static function bare(string $interface): string {
		return str_ends_with($interface, '_stf') ? substr($interface, 0, -4) : $interface;
	}

	/** The name the list shows: host and domain for the providers that keep them apart. */
	public function hostname(): string {
		return ProviderCatalog::splitDomain($this->type()) ? $this->text('host') . '.' . $this->text('domainname') : $this->text('host');
	}

	public function password(): string {
		$decoded = base64_decode($this->text('password'), true);
		return $decoded === false ? '' : $decoded;
	}

	public function checkIpMode(): string {
		return $this->text('check_ip_mode') ?: 'default';
	}

	public function maxCacheDays(): int {
		$days = (int)$this->text('maxcacheage');
		return $days > 0 ? $days : ProviderCatalog::defaultCacheDays($this->type());
	}

	/** Identifies the client's cached state; deleting another client does not move it. */
	public function stateKey(): string {
		return 'dyndns:' . hash('sha256', implode("\0", [$this->text('interface'), $this->type(), $this->hostname(), $this->text('zoneid'),
			$this->text('updateurl')]));
	}

	public function name(): string {
		if (ProviderCatalog::custom($this->type())) return $this->text('descr') ?: 'Custom';
		return $this->hostname() ?: $this->text('descr');
	}
}
