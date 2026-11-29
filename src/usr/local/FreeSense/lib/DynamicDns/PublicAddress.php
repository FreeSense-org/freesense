<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use DOMDocument;
use FreeSense\DynamicDns\Net\HttpClient;
use FreeSense\DynamicDns\Net\HttpRequest;
use FreeSense\DynamicDns\Net\Route;
use InvalidArgumentException;

/**
 * The address a record should hold (the pinned dyndnsCheckIP()): the interface address when it is public, otherwise the
 * address the Check IP service sees. Mode "never" always takes the interface address, "always" always asks the service.
 */
final readonly class PublicAddress {
	public function __construct(private HttpClient $client) {}

	public function detect(DOMDocument $document, SourceAddress $source, string $mode): ?string {
		if ($source->address === null) return null;
		$family = str_contains($source->address, ':') ? 6 : 4;
		if ($mode === 'never' || ($mode !== 'always' && self::isPublic($source->address))) return $source->address;
		$service = CheckIpServices::active($document);
		if ($service === null) return null;
		$proxy = isset($service['curl_proxy']) ? Proxy::configured($document) : null;
		try {
			$username = $service['username'] ?? '';
			$request = new HttpRequest($service['url'] ?? '', auth: $username === '' ? null : [$username, $service['password'] ?? '']);
		} catch (InvalidArgumentException) {
			return null;
		}
		// The factory default has no certificate to check (plain HTTP); a saved service decides for itself, as 1.2.
		$response = $this->client->send($request, new Route($source->address, $family, isset($service['verifysslpeer']), $proxy, 60));
		return $response->error === '' && $response->status < 400 ? self::parse($response->body, $family) : null;
	}

	/** The first address of the wanted family in the answer ("Current IP Address: x.x.x.x" or the bare address). */
	public static function parse(string $body, int $family): ?string {
		$pattern = $family === 6 ? '/[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}(?:\.[0-9]{1,3}){0,3}/' : '/(?:[0-9]{1,3}\.){3}[0-9]{1,3}/';
		preg_match_all($pattern, substr($body, 0, 8192), $matches);
		foreach ($matches[0] as $candidate) {
			if (filter_var($candidate, FILTER_VALIDATE_IP, $family === 6 ? FILTER_FLAG_IPV6 : FILTER_FLAG_IPV4) !== false) return $candidate;
		}
		return null;
	}

	/** Whether an address is reachable from the internet: IPv4 outside private and reserved ranges, IPv6 global unicast. */
	public static function isPublic(string $address): bool {
		if (str_contains($address, ':')) {
			$binary = @inet_pton($address);
			return $binary !== false && (ord($binary[0]) & 0xE0) === 0x20;
		}
		if (filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) return false;
		// Carrier grade NAT 100.64.0.0/10 is not reachable either.
		return (ip2long($address) & 0xFFC00000) !== (ip2long('100.64.0.0') & 0xFFC00000);
	}
}
