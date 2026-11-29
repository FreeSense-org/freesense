<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RemoteBackup;

/** A WebDAV folder (Nextcloud, ownCloud, NAS appliances). */
final readonly class WebDavStorage implements RemoteStorage {
	/** @param array<string,mixed> $target */
	public function __construct(private array $target, private RemoteHttp $http = new RemoteHttp()) {}

	public function put(string $name, string $data): void {
		$headers = ['Content-Type: application/octet-stream', 'Expect:'];
		$result = $this->send('PUT', $name, $headers, $data);
		if (in_array($result['code'], [404, 409], true)) {
			// The collection does not exist yet: create it once and retry.
			$this->send('MKCOL', '');
			$result = $this->send('PUT', $name, $headers, $data);
		}
		$this->expect($result, [200, 201, 204]);
	}

	public function get(string $name): string {
		return $this->expect($this->send('GET', $name), [200])['body'];
	}

	public function delete(string $name): void {
		$this->expect($this->send('DELETE', $name), [200, 204]);
	}

	public function names(): array {
		$result = $this->send('PROPFIND', '', ['Depth: 1', 'Content-Type: application/xml; charset=utf-8'],
			'<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>');
		return $result['code'] === 404 ? [] : self::parse($this->expect($result, [207])['body']);
	}

	/** File names, not collections, of a Depth 1 multistatus. Namespace prefixes vary by server. @return list<string> */
	public static function parse(string $xml): array {
		$names = [];
		preg_match_all('#<(?:[A-Za-z0-9]+:)?response\b.*?</(?:[A-Za-z0-9]+:)?response>#s', $xml, $responses);
		foreach ($responses[0] as $response) {
			if (preg_match('#<(?:[A-Za-z0-9]+:)?href>(.*?)</(?:[A-Za-z0-9]+:)?href>#s', $response, $href) !== 1
				|| preg_match('#<(?:[A-Za-z0-9]+:)?collection\s*/?>#', $response) === 1) {
				continue;
			}
			$name = rawurldecode(basename(rtrim((string)parse_url(html_entity_decode(trim($href[1]), ENT_QUOTES | ENT_XML1), PHP_URL_PATH), '/')));
			if ($name !== '') {
				$names[] = $name;
			}
		}
		return $names;
	}

	private function send(string $method, string $name, array $headers = [], ?string $body = null): array {
		$user = $this->target['dav_username'];
		return $this->http->request($method, rtrim($this->target['dav_url'], '/') . '/' . rawurlencode($name), $headers, $body,
			$user === '' ? null : $user . ':' . $this->target['dav_password']);
	}

	private function expect(array $result, array $codes): array {
		if (!in_array($result['code'], $codes, true)) {
			throw RemoteHttp::failure($result);
		}
		return $result;
	}
}
