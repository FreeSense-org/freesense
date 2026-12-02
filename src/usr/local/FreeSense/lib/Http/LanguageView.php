<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Language\{Catalogues,LanguageChoice};
use FreeSense\Web\AccountAppearance;

/* GET /api/v1/language: the merged catalogue of the session's language for the WebUI, with an ETag. */
final class LanguageView {
	public const string PATH = '/api/v1/language';

	/**
	 * `lang` (optional) asks for one discovered language; otherwise the account language, then the system language.
	 * English has no catalogue: the bundle is empty.
	 */
	public static function read(Catalogues $catalogues, string $configDir, DOMDocument $document, ApiIdentity $identity, array $query, array $server): ManagementResponse {
		try {
			$account = (new AccountAppearance($configDir, $identity, $catalogues))->read()['language'];
		} catch (\RuntimeException) {
			$account = '';
		}
		$languages = $catalogues->available();
		$code = (new LanguageChoice(array_keys($languages)))->choose($query['lang'] ?? null, $account, AccountAppearance::systemLanguage($document, $catalogues));
		$catalogue = $catalogues->load($code);
		$body = ['data' => ['meta' => $languages[$code] ?? Catalogues::ENGLISH, 'messages' => (object)($catalogue?->entries ?? [])]];
		$etag = '"' . substr(hash('sha256', json_encode($body, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE)), 0, 32) . '"';
		$headers = ['ETag' => $etag, 'Cache-Control' => 'private, no-cache'];
		if (self::matches((string)($server['HTTP_IF_NONE_MATCH'] ?? ''), $etag)) {
			return new ManagementResponse(304, '', headers: $headers);
		}
		return new ManagementResponse(200, $body, headers: $headers);
	}

	private static function matches(string $header, string $etag): bool {
		foreach (explode(',', $header) as $candidate) {
			$candidate = trim($candidate);
			if ($candidate === '*' || $candidate === $etag || $candidate === 'W/' . $etag) {
				return true;
			}
		}
		return false;
	}
}
