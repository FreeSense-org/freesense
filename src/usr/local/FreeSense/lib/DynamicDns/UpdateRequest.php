<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

/** What a provider is asked to publish. `password` is the decoded secret; none of this is ever logged as it is. */
final readonly class UpdateRequest {
	public function __construct(public string $type, public string $host, public string $domain, public string $username,
		public string $password, public string $address, public int $family, public string $ttl = '', public string $mx = '',
		public bool $wildcard = false, public bool $proxied = false, public string $zoneId = '', public string $updateUrl = '',
		public string $resultMatch = '', public bool $forced = false) {}

	/** The name being updated: host and domain for the providers that keep them apart. */
	public function fqdn(): string {
		return ProviderCatalog::splitDomain($this->type) ? $this->host . '.' . $this->domain : $this->host;
	}

	public function recordType(): string {
		return $this->family === 6 ? 'AAAA' : 'A';
	}

	public function withAddress(string $address): self {
		return new self($this->type, $this->host, $this->domain, $this->username, $this->password, $address, $this->family, $this->ttl,
			$this->mx, $this->wildcard, $this->proxied, $this->zoneId, $this->updateUrl, $this->resultMatch, $this->forced);
	}
}
