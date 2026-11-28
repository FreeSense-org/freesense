<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

use DateTimeImmutable;
use InvalidArgumentException;

/** Account expiry dates. Accepts MM/DD/YYYY and YYYY-MM-DD, keeps the stored MM/DD/YYYY form. */
final readonly class AccountExpiry {
	/** @return string '' for no expiry, otherwise MM/DD/YYYY */
	public function normalize(string $raw): string {
		$raw = trim($raw);
		if ($raw === '') {
			return '';
		}
		// PHP accepts one-digit parts and two-digit years; require the exact shapes first.
		$formats = ['#\A\d{2}/\d{2}/\d{4}\z#' => '!m/d/Y', '#\A\d{4}-\d{2}-\d{2}\z#' => '!Y-m-d'];
		foreach ($formats as $shape => $format) {
			if (preg_match($shape, $raw) !== 1) {
				continue;
			}
			$date = DateTimeImmutable::createFromFormat($format, $raw);
			$errors = DateTimeImmutable::getLastErrors();
			if ($date !== false && ($errors === false || ($errors['warning_count'] === 0 && $errors['error_count'] === 0))) {
				return $date->format('m/d/Y');
			}
		}
		throw new InvalidArgumentException('Invalid expiration date format; use MM/DD/YYYY instead.');
	}

	public function expired(string $stored, int $now): bool {
		if ($stored === '') {
			return false;
		}
		$date = DateTimeImmutable::createFromFormat('!m/d/Y', $stored);
		return $date === false || $date->getTimestamp() <= $now;
	}
}
