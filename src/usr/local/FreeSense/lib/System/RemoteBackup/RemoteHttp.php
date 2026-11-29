<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RemoteBackup;

use Closure;

/** The HTTP exchange of the S3 and WebDAV targets: verified certificates, no redirects, bounded answers. */
final readonly class RemoteHttp {
	public const int MAX_BYTES = 67108864;

	/** @param ?Closure(string,string,list<string>,?string,?string): array{code:int,body:string,error:string} $send replaces curl in tests */
	public function __construct(private ?Closure $send = null) {}

	/**
	 * @param list<string> $headers
	 * @return array{code:int,body:string}
	 */
	public function request(string $method, string $url, array $headers = [], ?string $body = null, ?string $userPassword = null): array {
		$result = ($this->send ?? self::curl(...))($method, $url, $headers, $body, $userPassword);
		if ($result['error'] !== '') {
			throw new RemoteFailure(substr($result['error'], 0, 200));
		}
		return ['code' => $result['code'], 'body' => $result['body']];
	}

	/** A short, single-line reason from an HTTP answer. */
	public static function failure(array $result): RemoteFailure {
		$detail = preg_match('#<Message>(.*?)</Message>#s', $result['body'], $match) === 1
			? ': ' . preg_replace('/\s+/', ' ', html_entity_decode(trim($match[1]), ENT_QUOTES | ENT_XML1)) : '';
		return new RemoteFailure('HTTP ' . $result['code'] . substr($detail, 0, 200));
	}

	private static function curl(string $method, string $url, array $headers, ?string $body, ?string $userPassword): array {
		$handle = curl_init();
		$received = '';
		curl_setopt_array($handle, [CURLOPT_URL => $url, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers,
			CURLOPT_CONNECTTIMEOUT => 15, CURLOPT_TIMEOUT => 300, CURLOPT_FOLLOWLOCATION => false, CURLOPT_SSL_VERIFYPEER => true,
			CURLOPT_SSL_VERIFYHOST => 2, CURLOPT_USERAGENT => 'FreeSense remote backup', CURLOPT_PROTOCOLS_STR => 'http,https',
			CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$received): int {
				if (strlen($received) + strlen($chunk) > self::MAX_BYTES) {
					return 0;
				}
				$received .= $chunk;
				return strlen($chunk);
			}]);
		if ($body !== null) {
			curl_setopt($handle, CURLOPT_POSTFIELDS, $body);
		}
		if ($userPassword !== null) {
			curl_setopt($handle, CURLOPT_HTTPAUTH, CURLAUTH_BASIC | CURLAUTH_DIGEST);
			curl_setopt($handle, CURLOPT_USERPWD, $userPassword);
		}
		$done = curl_exec($handle);
		return ['code' => (int)curl_getinfo($handle, CURLINFO_RESPONSE_CODE), 'body' => $received,
			'error' => $done === false ? curl_error($handle) : ''];
	}
}
