<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http;

use Closure;
use InvalidArgumentException;
use RuntimeException;

/** Like DiagnosticSnapshot, but a value that is only checkable against live data (a drive or table name) may also fail in the reader. */
final class ValidatedSnapshot {
	public static function read(string $uri, array $fields, Closure $validate, Closure $read, string $code, string $unavailable): ManagementResponse {
		[, $raw] = ManagementRoute::splitUri($uri);
		try {
			$query = ManagementRoute::decodeQuery($raw, array_keys($fields));
		} catch (InvalidArgumentException) {
			return ManagementResponse::error(400, 'invalid_query', 'Use each declared filter once with valid URL encoding.');
		}
		try {
			return new ManagementResponse(200, ['data' => $read($validate($query))]);
		} catch (InvalidArgumentException $error) {
			return FormError::validation($error, $fields, 'Check the diagnostic filters.')->response();
		} catch (RuntimeException) {
			return ManagementResponse::error(503, $code, $unavailable);
		}
	}
}
