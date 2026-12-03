<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/** One pkg repository layer of a release: base, system or optional, with the digest of its repository and the address it is served from. */
final readonly class ReleaseLayer {
	public const array NAMES = ['base', 'system', 'optional'];

	public function __construct(public string $name, public string $digest, public string $url, public ?string $version = null) {}

	/** The pkg repository name of the layer, the name Package Manager and the updater use. */
	public function repositoryName(): string {
		return 'FreeSense-' . $this->name;
	}

	public function withUrl(string $url): self {
		return new self($this->name, $this->digest, $url, $this->version);
	}
}
