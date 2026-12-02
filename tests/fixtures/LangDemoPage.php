<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Packages\LangDemo;

use DOMDocument;
use FreeSense\Http\Packages\{PackagePage,PackageRefused};
use FreeSense\Validation\InvalidField;

/* A package provider for PackageLanguageTest: its messages are English sentences that its own language file translates. */
final class Page implements PackagePage {
	public function values(): array {
		return ['status' => ['state' => 'pending', 'summary' => 'Demo waits for a restart.'], 'note' => 'Demo waits for a restart.'];
	}

	public function execute(string $operation, array $fields, DOMDocument $doc): array {
		return match ($fields['name'] ?? '') {
			'refuse' => throw new PackageRefused('The demo refused this.'),
			'bad' => throw new InvalidField('name', 'Demo name is bad.'),
			default => ['message' => 'Demo saved.', 'name' => $fields['name'] ?? ''],
		};
	}
}
