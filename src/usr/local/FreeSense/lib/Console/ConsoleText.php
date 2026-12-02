<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use FreeSense\Language\Translator;

/*
 * The words of the console in the console's language. English is the source text and the key, so without a Translator the
 * text is the English text as it is. One ConsoleText lives for one console process (the language is chosen when the console
 * starts, see ConsoleLanguage). Console classes receive it through their constructor and call t().
 *
 * Words the operator must type (REBOOT, FACTORY RESET, ENABLE ...) are never translated: they are passed in as values,
 * `t('Type {word} to continue.', ['word' => self::CONFIRM])`, and the catalogue text only repeats the placeholder.
 *
 * On a terminal that cannot show accented letters the translated text is transliterated to ASCII (ä to ae, å to aa,
 * é to e); a text that has a letter without a transliteration stays English.
 */
final readonly class ConsoleText {
	/** Letters and signs that become ASCII text. Applied to translated text only, never to values. */
	private const array ASCII = [
		'ä' => 'ae', 'ö' => 'oe', 'ü' => 'ue', 'Ä' => 'Ae', 'Ö' => 'Oe', 'Ü' => 'Ue', 'ß' => 'ss', 'ẞ' => 'SS', 'æ' => 'ae', 'Æ' => 'AE',
		'ø' => 'oe', 'Ø' => 'OE', 'å' => 'aa', 'Å' => 'Aa', 'œ' => 'oe', 'Œ' => 'OE', 'ð' => 'd', 'Ð' => 'D', 'þ' => 'th', 'Þ' => 'Th',
		'à' => 'a', 'á' => 'a', 'â' => 'a', 'ã' => 'a', 'ā' => 'a', 'ă' => 'a', 'ą' => 'a', 'À' => 'A', 'Á' => 'A', 'Â' => 'A', 'Ã' => 'A', 'Ā' => 'A', 'Ă' => 'A', 'Ą' => 'A',
		'ç' => 'c', 'ć' => 'c', 'č' => 'c', 'Ç' => 'C', 'Ć' => 'C', 'Č' => 'C', 'ď' => 'd', 'Ď' => 'D', 'đ' => 'd', 'Đ' => 'D',
		'è' => 'e', 'é' => 'e', 'ê' => 'e', 'ë' => 'e', 'ē' => 'e', 'ę' => 'e', 'ě' => 'e', 'È' => 'E', 'É' => 'E', 'Ê' => 'E', 'Ë' => 'E', 'Ē' => 'E', 'Ę' => 'E', 'Ě' => 'E',
		'ğ' => 'g', 'Ğ' => 'G', 'ì' => 'i', 'í' => 'i', 'î' => 'i', 'ï' => 'i', 'ī' => 'i', 'ı' => 'i', 'Ì' => 'I', 'Í' => 'I', 'Î' => 'I', 'Ï' => 'I', 'İ' => 'I',
		'ł' => 'l', 'Ł' => 'L', 'ĺ' => 'l', 'ľ' => 'l', 'ñ' => 'n', 'ń' => 'n', 'ň' => 'n', 'Ñ' => 'N', 'Ń' => 'N', 'Ň' => 'N',
		'ò' => 'o', 'ó' => 'o', 'ô' => 'o', 'õ' => 'o', 'ō' => 'o', 'ő' => 'o', 'Ò' => 'O', 'Ó' => 'O', 'Ô' => 'O', 'Õ' => 'O', 'Ō' => 'O', 'Ő' => 'O',
		'ř' => 'r', 'Ř' => 'R', 'ś' => 's', 'š' => 's', 'ş' => 's', 'Ś' => 'S', 'Š' => 'S', 'Ş' => 'S', 'ť' => 't', 'ţ' => 't', 'Ť' => 'T', 'Ţ' => 'T',
		'ù' => 'u', 'ú' => 'u', 'û' => 'u', 'ū' => 'u', 'ů' => 'u', 'ű' => 'u', 'ų' => 'u', 'Ù' => 'U', 'Ú' => 'U', 'Û' => 'U', 'Ū' => 'U', 'Ů' => 'U', 'Ű' => 'U',
		'ý' => 'y', 'ÿ' => 'y', 'Ý' => 'Y', 'Ÿ' => 'Y', 'ź' => 'z', 'ż' => 'z', 'ž' => 'z', 'Ź' => 'Z', 'Ż' => 'Z', 'Ž' => 'Z',
		"\u{2018}" => "'", "\u{2019}" => "'", "\u{201A}" => "'", "\u{201C}" => '"', "\u{201D}" => '"', "\u{201E}" => '"', "\u{2013}" => '-', "\u{2014}" => '-',
		"\u{2026}" => '...', "\u{00AB}" => '<<', "\u{00BB}" => '>>', "\u{20AC}" => 'EUR', "\u{00A0}" => ' ', "\u{202F}" => ' ', "\u{00B7}" => '.',
		"\u{2192}" => '->', "\u{2190}" => '<-', "\u{00D7}" => 'x',
	];

	public function __construct(private ?Translator $translator = null, private bool $ascii = false) {}

	/** Whether translated text may use letters outside ASCII (a translator is set and the terminal can show them). */
	public function unicode(): bool {
		return $this->translator !== null && !$this->ascii;
	}

	/** @param array<string,scalar|\Stringable> $values filled into the `{name}` placeholders */
	public function t(string $english, array $values = []): string {
		return $this->render($english, $values, static fn(Translator $translator, array $keep): string => $translator->text($english, $keep));
	}

	/**
	 * The form of a plural entry for `$count`; `{count}` is the count unless `$values` names it. `$key` is the English text of
	 * the "other" form; `$one` is the English text for exactly one, used while the catalogue has no entry of its own.
	 *
	 * @param array<string,scalar|\Stringable> $values
	 */
	public function plural(string $key, int $count, array $values = [], ?string $one = null): string {
		$values += ['count' => $count];
		$text = $this->render($key, $values, static fn(Translator $translator, array $keep): string => $translator->plural($key, $count, $keep));
		return $one !== null && $count === 1 && $text === self::fill($key, $values) ? self::fill($one, $values) : $text;
	}

	/**
	 * A sentence another class built (an exception message, a receipt): translated when the catalogue knows it, as the
	 * WebUI does. Several lines are translated one by one; what is not known stays.
	 */
	public function message(string $sentence): string {
		if ($this->translator === null) {
			return $sentence;
		}
		$lines = [];
		foreach (explode("\n", $sentence) as $line) {
			$translated = $this->translator->message($line);
			$lines[] = $translated !== $line && $this->ascii ? (self::transliterate($translated) ?? $line) : $translated;
		}
		return implode("\n", $lines);
	}

	/** Text for the screen: no control characters, nothing a terminal could take for a command. English text is ASCII only. */
	public function display(string $text): string {
		$valid = preg_match('//u', $text) === 1;
		if (!$this->unicode() || !$valid) {
			// One "?" for each character that is not printable ASCII (each byte when the text is not valid UTF-8).
			return preg_replace($valid ? '/[^\x20-\x7e\n]/u' : '/[^\x20-\x7e\n]/', '?', $text) ?? '';
		}
		// Letters, marks, numbers, punctuation, symbols and spaces; controls (C0, C1), format characters and line separators become "?".
		return preg_replace('/[^\p{L}\p{M}\p{N}\p{P}\p{S}\p{Zs}\n]/u', '?', $text) ?? '';
	}

	/** The text as ASCII, or null when a letter has no transliteration. */
	public static function transliterate(string $text): ?string {
		$ascii = strtr($text, self::ASCII);
		return preg_match('/[^\x00-\x7f]/', $ascii) === 1 ? null : $ascii;
	}

	/**
	 * @param array<string,scalar|\Stringable> $values
	 * @param \Closure(Translator, array<string,string>): string $translate gets the placeholders left as they are
	 */
	private function render(string $english, array $values, \Closure $translate): string {
		if ($this->translator === null) {
			return self::fill($english, $values);
		}
		// The template is translated first and the values go in afterwards, so a user name is never transliterated.
		$keep = [];
		foreach ($values as $name => $value) {
			$keep[$name] = $name === 'count' ? (string)$value : '{' . $name . '}';
		}
		$template = $translate($this->translator, $keep);
		if ($this->ascii) {
			$template = self::transliterate($template) ?? self::stay($english, $keep);
		}
		return self::fill($template, $values);
	}

	/** The English template with its placeholders kept; a plural English key shows its own text. @param array<string,string> $keep */
	private static function stay(string $english, array $keep): string {
		return self::fill($english, $keep);
	}

	/** @param array<string,scalar|\Stringable> $values */
	private static function fill(string $text, array $values): string {
		if ($values === []) {
			return $text;
		}
		return (string)preg_replace_callback('/\{(\w+)\}/', static fn(array $found): string => array_key_exists($found[1], $values)
			&& (is_scalar($values[$found[1]]) || $values[$found[1]] instanceof \Stringable) ? (string)$values[$found[1]] : $found[0], $text);
	}
}
