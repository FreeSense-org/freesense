<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RemoteBackup;

use Closure;

/** S3-compatible storage (AWS S3, Cloudflare R2, MinIO, Backblaze B2) signed with AWS Signature Version 4. */
final readonly class S3Storage implements RemoteStorage {
	/** @param array<string,mixed> $target @param ?Closure(): int $clock */
	public function __construct(private array $target, private RemoteHttp $http = new RemoteHttp(), private ?Closure $clock = null) {}

	public function put(string $name, string $data): void {
		$this->expect($this->request('PUT', $this->key($name), [], $data), [200, 201, 204]);
	}

	public function get(string $name): string {
		return $this->expect($this->request('GET', $this->key($name)), [200])['body'];
	}

	public function delete(string $name): void {
		$this->expect($this->request('DELETE', $this->key($name)), [200, 204]);
	}

	/** ListObjectsV2, every page, files directly under the prefix. */
	public function names(): array {
		$prefix = trim($this->target['s3_prefix'], '/');
		$prefix = $prefix === '' ? '' : "$prefix/";
		$names = [];
		$token = null;
		for ($page = 0; $page < 100; $page++) {
			$query = ['list-type' => '2', 'prefix' => $prefix, 'delimiter' => '/'] + ($token === null ? [] : ['continuation-token' => $token]);
			$body = $this->expect($this->request('GET', '', $query), [200])['body'];
			preg_match_all('#<Contents>.*?<Key>(.*?)</Key>.*?</Contents>#s', $body, $matches);
			foreach ($matches[1] as $key) {
				$key = html_entity_decode($key, ENT_QUOTES | ENT_XML1);
				$name = str_starts_with($key, $prefix) ? substr($key, strlen($prefix)) : '';
				if ($name !== '' && !str_contains($name, '/')) {
					$names[] = $name;
				}
			}
			if (preg_match('#<IsTruncated>\s*true\s*</IsTruncated>#i', $body) !== 1
				|| preg_match('#<NextContinuationToken>(.*?)</NextContinuationToken>#s', $body, $next) !== 1) {
				break;
			}
			$token = html_entity_decode($next[1], ENT_QUOTES | ENT_XML1);
		}
		return $names;
	}

	/**
	 * The SigV4 Authorization value. `$headers` maps lower-case names to values and every one of them is signed.
	 * @param array<string,string> $query @param array<string,string> $headers
	 */
	public static function authorization(string $method, string $uri, array $query, array $headers, string $payloadHash, string $accessKey,
		string $secretKey, string $region, string $date): string {
		ksort($headers, SORT_STRING);
		$canonical = '';
		foreach ($headers as $name => $value) {
			$canonical .= $name . ':' . trim((string)preg_replace('/\s+/', ' ', $value)) . "\n";
		}
		$signed = implode(';', array_keys($headers));
		$request = implode("\n", [$method, $uri, self::query($query), $canonical, $signed, $payloadHash]);
		$day = substr($date, 0, 8);
		$scope = "$day/$region/s3/aws4_request";
		$key = "AWS4$secretKey";
		foreach ([$day, $region, 's3', 'aws4_request'] as $part) {
			$key = hash_hmac('sha256', $part, $key, true);
		}
		$signature = hash_hmac('sha256', implode("\n", ['AWS4-HMAC-SHA256', $date, $scope, hash('sha256', $request)]), $key);
		return "AWS4-HMAC-SHA256 Credential=$accessKey/$scope, SignedHeaders=$signed, Signature=$signature";
	}

	private function key(string $name): string {
		$prefix = trim($this->target['s3_prefix'], '/');
		return $prefix === '' ? $name : "$prefix/$name";
	}

	private function request(string $method, string $key, array $query = [], string $body = ''): array {
		$endpoint = parse_url(rtrim($this->target['s3_endpoint'], '/'));
		$host = strtolower($endpoint['host']) . (isset($endpoint['port']) ? ':' . $endpoint['port'] : '');
		$base = rtrim($endpoint['path'] ?? '', '/');
		if ($this->target['s3_path_style']) {
			$path = "$base/{$this->target['s3_bucket']}/$key";
		} else {
			$host = "{$this->target['s3_bucket']}.$host";
			$path = "$base/$key";
		}
		$uri = implode('/', array_map('rawurlencode', explode('/', $path)));
		$hash = hash('sha256', $body);
		$date = gmdate('Ymd\THis\Z', $this->clock === null ? time() : ($this->clock)());
		$headers = ['host' => $host, 'x-amz-content-sha256' => $hash, 'x-amz-date' => $date];
		$send = ["x-amz-content-sha256: $hash", "x-amz-date: $date", 'Authorization: ' . self::authorization($method, $uri, $query, $headers, $hash,
			$this->target['s3_access_key'], $this->target['s3_secret_key'], $this->target['s3_region'], $date), 'Expect:'];
		if ($method === 'PUT') {
			$send[] = 'Content-Type: application/octet-stream';
		}
		$url = strtolower($endpoint['scheme']) . "://$host$uri" . ($query === [] ? '' : '?' . self::query($query));
		return $this->http->request($method, $url, $send, $method === 'PUT' ? $body : null);
	}

	private static function query(array $query): string {
		$pairs = [];
		foreach ($query as $key => $value) {
			$pairs[rawurlencode((string)$key)] = rawurlencode((string)$value);
		}
		ksort($pairs, SORT_STRING);
		return implode('&', array_map(static fn(string $key, string $value): string => "$key=$value", array_keys($pairs), $pairs));
	}

	private function expect(array $result, array $codes): array {
		if (!in_array($result['code'], $codes, true)) {
			throw RemoteHttp::failure($result);
		}
		return $result;
	}
}
