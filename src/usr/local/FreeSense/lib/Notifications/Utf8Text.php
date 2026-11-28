<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Notifications;

/**
 * Drops bytes that are not valid UTF-8, keeping every valid character. Pure PCRE: the appliance's PHP is built without
 * iconv and mbstring, so `iconv('UTF-8', 'UTF-8//IGNORE', ...)` is not available there.
 */
final class Utf8Text {
	private const string CHARACTER = '/[\x00-\x7F]|[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}'
		. '|\xED[\x80-\x9F][\x80-\xBF]|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2}/';

	public static function scrub(string $text): string {
		if (preg_match('//u', $text) === 1) return $text;
		return preg_match_all(self::CHARACTER, $text, $matches) ? implode('', $matches[0]) : '';
	}
}
