<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Language;

/*
 * One Translator per language, built from the catalogues once and reused while the language files are unchanged (a
 * Catalogues object hands out the same Catalogue until a file's mtime or size changes). Held by the long-lived owner
 * of the requests, not built per request. English has no Translator.
 */
final class Translations {
	/** @var array<string,array{0:Catalogue,1:Translator}> */
	private array $translators = [];

	public function __construct(private readonly Catalogues $catalogues) {}

	public function catalogues(): Catalogues {
		return $this->catalogues;
	}

	public function translator(string $code): ?Translator {
		$catalogue = $this->catalogues->load($code);
		if ($catalogue === null) {
			unset($this->translators[$code]);
			return null;
		}
		if (!isset($this->translators[$code]) || $this->translators[$code][0] !== $catalogue) {
			$this->translators[$code] = [$catalogue, Translator::fromCatalogue($catalogue)];
		}
		return $this->translators[$code][1];
	}
}
