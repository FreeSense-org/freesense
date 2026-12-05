<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use FreeSense\System\Misc\ProxySettings;

/** https only, verified certificate, no redirects, no cache, bounded answer, one deadline. The saved proxy of Advanced > Miscellaneous is used when there is one. */
final readonly class CurlReleaseFetcher implements ReleaseFetcher {
	public function __construct(private int $seconds = 30, private ?ProxySettings $proxy = null) {}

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
		if ($this->proxy !== null) {
			curl_setopt_array($handle, $this->proxy->curlOptions());
		}
		$done = curl_exec($handle);
		$code = (int)curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
		if ($done === false || $code === 0) {
			throw $failure;
		}
		if ($code !== 200) {
			throw self::refusal($url, $code);
		}
		return $body;
	}

	/**
	 * What an answer other than 200 means to the operator. All of them keep the reason `network`: the server did not give what was asked,
	 * so the copy of the trust information and the last check on this system stay as they are.
	 */
	public static function refusal(string $url, int $code): UpdateRefused {
		if ($code !== 404) {
			return new UpdateRefused('The update server answered with an error.', UpdateRefused::NETWORK);
		}
		$channel = preg_match('#/v2/channels/(test|devel|stable)\.json(?:\.sig)?\z#', $url, $found) === 1 ? $found[1] : null;
		return new UpdateRefused(match ($channel) {
			'test' => 'The test channel has no published release.',
			'devel' => 'The devel channel has no published release.',
			'stable' => 'The stable channel has no published release.',
			default => 'The update server does not have the file that was asked for.',
		}, UpdateRefused::NETWORK);
	}
}
