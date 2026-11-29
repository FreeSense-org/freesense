<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Schedules;

use DateTimeImmutable;
use DateTimeZone;
use DOMDocument;
use DOMXPath;
use Exception;

/**
 * Wall clock time in the time zone of System > General Setup (`system/timezone`), which schedules are written in. PHP's own
 * default zone is not used: the appliance commands run without one. An unset or unknown zone is UTC, as in 1.2.
 */
final class LocalTime {
	public static function of(DOMDocument $document, int $timestamp): DateTimeImmutable {
		$name = trim((string)(new DOMXPath($document))->evaluate('string(/*/system/timezone)'));
		try {
			$zone = new DateTimeZone($name === '' ? 'UTC' : $name);
		} catch (Exception) {
			$zone = new DateTimeZone('UTC');
		}
		return (new DateTimeImmutable('@' . $timestamp))->setTimezone($zone);
	}
}
