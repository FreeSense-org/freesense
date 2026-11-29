<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

/** One `dnsupdates/dnsupdate` record. */
final readonly class Rfc2136Client {
	/** @param array<string,string> $fields */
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

	public function interface(): string {
		return DynamicDnsClient::bare($this->text('interface'));
	}

	public function recordType(): string {
		return $this->text('recordtype') ?: 'both';
	}

	public function stateKey(): string {
		return 'rfc2136:' . hash('sha256', implode("\0", [$this->text('interface'), $this->text('host'), $this->text('server')]));
	}
}
