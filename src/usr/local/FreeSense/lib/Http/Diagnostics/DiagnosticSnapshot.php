<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\FormError;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\ManagementRoute;
use Closure;
use InvalidArgumentException;
use RuntimeException;

/** Validate an authenticated GET before invoking its bounded, read-only data source. */
final class DiagnosticSnapshot {
	public static function read(string $uri, array $fields, Closure $validate, Closure $read, string $code, string $unavailable): ManagementResponse {
		[, $raw] = ManagementRoute::splitUri($uri);
		try {
			$query = ManagementRoute::decodeQuery($raw, array_keys($fields));
		} catch (InvalidArgumentException) {
			return ManagementResponse::error(400, 'invalid_query', 'Use each declared filter once with valid URL encoding.');
		}
		try {
			$filter = $validate($query);
		} catch (InvalidArgumentException $error) {
			return FormError::validation($error, $fields, 'Check the diagnostic filters.')->response();
		}
		try {
			return new ManagementResponse(200, ['data' => $read($filter)]);
		} catch (RuntimeException) {
			return ManagementResponse::error(503, $code, $unavailable);
		}
	}
}
