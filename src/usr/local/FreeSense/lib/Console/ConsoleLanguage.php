<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Language\Catalogues;
use FreeSense\Language\LanguageChoice;
use FreeSense\Language\Translations;
use FreeSense\Tui\Theme;
use FreeSense\Web\AccountAppearance;
use Throwable;

/*
 * The language of one console process: the system language (system/language of the configuration) as it is when the console
 * starts, English when it is not an installed language or the configuration cannot be read. The console is long-lived, so a
 * changed system language applies the next time it starts. Only the console and its helpers use this class; boot and startup
 * (rc scripts, BootProgress, the installer) never load it and stay English.
 */
final readonly class ConsoleLanguage {
	/** `FREESENSE_CONSOLE_ASCII=1` shows ASCII only (a serial terminal that is not UTF-8); `0` allows UTF-8 where the terminal looks basic. */
	public const string ASCII_VARIABLE = 'FREESENSE_CONSOLE_ASCII';

	public function __construct(private Catalogues $catalogues = new Catalogues()) {}

	/** The code of the language to use: the system language if it is installed, else English. */
	public function code(?DOMDocument $document): string {
		$system = '';
		if ($document !== null) {
			try {
				$system = AccountAppearance::systemLanguage($document, $this->catalogues);
			} catch (Throwable) {
				// An unreadable preference leaves English.
			}
		}
		return (new LanguageChoice(array_keys($this->catalogues->available())))->choose($system);
	}

	/** The console's text for the configuration as it is now. */
	public function text(ConfigurationStore|DOMDocument|null $source, bool $ascii): ConsoleText {
		$document = $source;
		if ($source instanceof ConfigurationStore) {
			try {
				// A missing file makes the store warn before it throws; nothing may be printed on the console.
				$document = @$source->document();
			} catch (Throwable) {
				$document = null;
			}
		}
		try {
			$code = $this->code($document);
			$translator = $code === LanguageChoice::DEFAULT ? null : (new Translations($this->catalogues))->translator($code);
		} catch (Throwable) {
			$translator = null;
		}
		return new ConsoleText($translator, $ascii);
	}

	/**
	 * Whether the terminal must get ASCII only. The video console (vt) always draws UTF-8. A serial line or a session
	 * is ASCII when its TERM is a basic one (the ttys entry of the serial console is vt100) or the locale names a character
	 * set other than UTF-8; the override wins in both directions.
	 *
	 * @param array<string,string|false> $environment FREESENSE_CONSOLE_ASCII, LC_ALL, LC_CTYPE, LANG
	 */
	public static function asciiOnly(string $term, bool $video, array $environment): bool {
		$override = $environment[self::ASCII_VARIABLE] ?? false;
		if ($override === '1') {
			return true;
		}
		if ($override === '0') {
			return false;
		}
		if ($video) {
			return false;
		}
		if (Theme::basic($term)) {
			return true;
		}
		foreach (['LC_ALL', 'LC_CTYPE', 'LANG'] as $name) {
			$value = $environment[$name] ?? false;
			if (is_string($value) && $value !== '') {
				return preg_match('/utf-?8/i', $value) !== 1;
			}
		}
		return false;
	}
}
