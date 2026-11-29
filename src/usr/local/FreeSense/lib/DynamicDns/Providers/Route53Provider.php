<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use Closure;
use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/**
 * Amazon Route 53: an UPSERT of one record set, signed with AWS Signature Version 4. The user name is the access key ID and
 * the password the secret access key.
 */
final readonly class Route53Provider implements Provider {
	private const string HOST = 'route53.amazonaws.com';
	private const string REGION = 'us-east-1';

	/** @param ?Closure():int $clock */
	public function __construct(private ?Closure $clock = null) {}

	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		$zone = trim($r->zoneId);
		if (preg_match('~\A(?:/hostedzone/)?([A-Z0-9]{1,64})\z~', $zone, $match) !== 1) throw new ProviderError('Enter the AWS Zone ID in Zone ID.');
		$escape = static fn(string $text): string => htmlspecialchars($text, ENT_XML1 | ENT_QUOTES, 'UTF-8');
		$body = '<?xml version="1.0" encoding="UTF-8"?>'
			. '<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeBatch><Changes><Change>'
			. '<Action>UPSERT</Action><ResourceRecordSet><Name>' . $escape($r->host) . '</Name><Type>' . $r->recordType() . '</Type><TTL>'
			. ((int)$r->ttl > 0 ? (int)$r->ttl : 300) . '</TTL><ResourceRecords><ResourceRecord><Value>' . $escape($r->address)
			. '</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>';
		$path = '/2013-04-01/hostedzone/' . $match[1] . '/rrset';
		$response = $session->request('https://' . self::HOST . $path, 'POST',
			self::sign($r->username, $r->password, $path, $body, $this->clock === null ? time() : ($this->clock)()), $body);
		if ($response->status === 200 && !str_contains($response->body, 'ErrorResponse')) return UpdateResult::success();
		$reason = preg_match('~<Code>([A-Za-z0-9]{1,80})</Code>~', $response->body, $code) === 1 ? $code[1] : 'HTTP ' . $response->status;
		return UpdateResult::failure("Route 53 API call failed: $reason.");
	}

	/** @return array<string,string> the headers of a signed POST */
	public static function sign(string $key, string $secret, string $path, string $body, int $time): array {
		$stamp = gmdate('Ymd\THis\Z', $time);
		$date = gmdate('Ymd', $time);
		$signed = 'content-type;host;x-amz-date';
		$canonical = "POST\n$path\n\ncontent-type:text/xml\nhost:" . self::HOST . "\nx-amz-date:$stamp\n\n$signed\n" . hash('sha256', $body);
		$scope = "$date/" . self::REGION . '/route53/aws4_request';
		$sign = "AWS4-HMAC-SHA256\n$stamp\n$scope\n" . hash('sha256', $canonical);
		$signing = hash_hmac('sha256', $date, 'AWS4' . $secret, true);
		foreach ([self::REGION, 'route53', 'aws4_request'] as $part) $signing = hash_hmac('sha256', $part, $signing, true);
		return ['Content-Type' => 'text/xml', 'X-Amz-Date' => $stamp, 'Authorization' => 'AWS4-HMAC-SHA256 Credential=' . "$key/$scope"
			. ", SignedHeaders=$signed, Signature=" . hash_hmac('sha256', $sign, $signing)];
	}
}
