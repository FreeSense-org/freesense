<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use FreeSense\Language\{LanguageChoice,ResponseText,Translations};
use FreeSense\Web\AccountAppearance;

/*
 * Translate a response into the request's language where it is built: the account language, else the system language,
 * else English. Plain English requests are returned as they are.
 */
final readonly class ResponseTranslation {
	public function __construct(private Translations $translations, private string $configDir) {}

	/** The language of a request: the signed-in account's, else the system's, else English. */
	public function code(RequestLanguage $request): string {
		if ($request->document === null) {
			return LanguageChoice::DEFAULT;
		}
		$catalogues = $this->translations->catalogues();
		$account = '';
		if ($request->identity !== null) {
			try {
				$account = (new AccountAppearance($this->configDir, $request->identity, $catalogues))->read()['language'];
			} catch (\Throwable) {
				// An unreadable preference leaves the system language.
			}
		}
		return (new LanguageChoice(array_keys($catalogues->available())))
			->choose($account, AccountAppearance::systemLanguage($request->document, $catalogues));
	}

	public function apply(ManagementResponse $response, RequestLanguage $request): ManagementResponse {
		$body = $response->jsonBody();
		if ($body === null || $request->document === null) {
			return $response;
		}
		$code = $this->code($request);
		$translator = $code === LanguageChoice::DEFAULT ? null : $this->translations->translator($code);
		return $translator === null ? $response : $response->withBody((new ResponseText($translator))->body($body));
	}
}
