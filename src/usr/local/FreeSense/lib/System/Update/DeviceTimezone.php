<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use DateTimeZone;
use DOMDocument;
use Exception;
use FreeSense\System\GeneralSettings;

/**
 * The time zone of this firewall as the administrator set it (System > General Setup). PHP itself runs in UTC, because the base
 * system's zone is not PHP's `date.timezone`; the update policy says "03:00 on this firewall", so every schedule and window of
 * the policy is worked out in this zone.
 */
final readonly class DeviceTimezone {
	public static function read(DOMDocument $document): DateTimeZone {
		try {
			return new DateTimeZone(GeneralSettings::fromDocument($document)->timezone);
		} catch (Exception) {
			return new DateTimeZone(GeneralSettings::DEFAULT_TIMEZONE);
		}
	}
}
