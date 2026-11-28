<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Http\Interfaces;

use Closure;
use FreeSense\Network\Nic\NicStatus;

/* Call after authentication. The authorization service must check the user's grant and credential scope. */
final readonly class NicStatusRoutes {
	public const string LIST_PATH = '/api/v1/status/nics';
	public const string PAGE = 'status_interfaces.php';
	public const string SCOPE = 'status:read';

	/** @param Closure(string, string): bool $allowed Receives the page and credential scope. */
	public function __construct(private NicStatus $status, private Closure $allowed) {}

	/** Returns [HTTP status, decoded body] for a path with its query string already split. */
	public function handle(string $method, string $path, array $query = []): array {
		$list = $path === self::LIST_PATH;
		$detail = !$list && str_starts_with($path, self::LIST_PATH . '/')
			? substr($path, strlen(self::LIST_PATH) + 1) : '';
		if (!$list && ($detail === '' || str_contains($detail, '/'))) {
			return self::error(404, 'not_found', 'No such resource.');
		}
		if ($method !== 'GET') {
			return self::error(405, 'method_not_allowed', 'Only GET is supported.');
		}
		if (($this->allowed)(self::PAGE, self::SCOPE) !== true) {
			return self::error(403, 'forbidden', 'Insufficient privileges for interface status.');
		}
		if ($list) {
			$filter = $query['if'] ?? '';
			if (!is_string($filter)) {
				return self::error(400, 'invalid_query', 'Interface filter must be a comma-separated string.');
			}
			$names = array_values(array_filter(array_map('trim', explode(',', $filter)), strlen(...)));
			return [200, ['data' => $this->status->listing($names)]];
		}
		$data = $this->status->detail(rawurldecode($detail));
		return $data === null ? self::error(404, 'not_found', 'No such interface.') : [200, ['data' => $data]];
	}

	private static function error(int $status, string $code, string $message): array {
		return [$status, ['error' => ['code' => $code, 'message' => $message]]];
	}
}
