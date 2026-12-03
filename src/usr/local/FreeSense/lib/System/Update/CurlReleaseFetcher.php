<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/** https only, verified certificate, no redirects, no cache, bounded answer, one deadline. No proxy support yet (pkg has its own). */
final readonly class CurlReleaseFetcher implements ReleaseFetcher {
	public function __construct(private int $seconds = 30) {}

	public function fetch(string $url, int $limit): string {
		$failure = new UpdateRefused('The update server could not be reached.', UpdateRefused::NETWORK);
		if (!str_starts_with($url, 'https://') || !function_exists('curl_init')) {
			throw $failure;
		}
		$handle = curl_init();
		$body = '';
		curl_setopt_array($handle, [CURLOPT_URL => $url, CURLOPT_CONNECTTIMEOUT => 15, CURLOPT_TIMEOUT => $this->seconds, CURLOPT_FOLLOWLOCATION => false,
			CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_PROTOCOLS_STR => 'https', CURLOPT_USERAGENT => 'FreeSense updater',
			CURLOPT_HTTPHEADER => ['Cache-Control: no-cache', 'Pragma: no-cache'],
			CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$body, $limit): int {
				if (strlen($body) + strlen($chunk) > $limit) {
					return 0;
				}
				$body .= $chunk;
				return strlen($chunk);
			}]);
		$done = curl_exec($handle);
		$code = (int)curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
		if ($done === false || $code !== 200) {
			throw $failure;
		}
		return $body;
	}
}
