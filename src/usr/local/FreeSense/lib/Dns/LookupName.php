<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** The printable operator entry, its canonical ASCII value and the absolute DNS question. */
final readonly class LookupName {
	private function __construct(public string $display, public string $query, public string $question, public bool $isIp) {}

	public static function supportsIdn(): bool {
		return function_exists('idn_to_ascii') && function_exists('idn_to_utf8');
	}

	public static function parse(string $host): ?self {
		if ($host === '' || strlen($host) > 253 || !preg_match('//u', $host) || preg_match('/[\p{C}\p{Z}]/u', $host)) return null;
		if ($host[0] === '[') {
			if (!str_ends_with($host, ']') || !TextFormat::Ipv6->accepts(substr($host, 1, -1))) return null;
			$host = substr($host, 1, -1);
		}
		$literal = IpLiteral::parse($host);
		if ($literal !== null && $literal->prefix === null) {
			$ip = $literal->selector();
			$labels = $literal->version() === 4 ? explode('.', $ip) : str_split(bin2hex(inet_pton($ip)));
			$suffix = $literal->version() === 4 ? '.in-addr.arpa' : '.ip6.arpa';
			return new self($ip, $ip, implode('.', array_reverse($labels)) . $suffix, true);
		}
		$ascii = $host;
		if (preg_match('/[^\x00-\x7f]/', $host)) {
			if (!self::supportsIdn()) return null;
			$ascii = idn_to_ascii($host, IDNA_USE_STD3_RULES | IDNA_NONTRANSITIONAL_TO_ASCII, INTL_IDNA_VARIANT_UTS46, $details);
			if ($ascii === false || $details['errors'] !== 0) return null;
		}
		if (!TextFormat::Hostname->accepts($ascii)) return null;
		$name = strtolower(rtrim($ascii, '.'));
		if (str_contains($name, '.') && preg_match('/\A[0-9.]+\z/', $name)) return null;
		$display = $host;
		if (self::supportsIdn() && preg_match('/(?:^|\.)xn--/i', $name)) {
			$display = idn_to_utf8($ascii, IDNA_NONTRANSITIONAL_TO_UNICODE, INTL_IDNA_VARIANT_UTS46, $details);
			if ($display === false || $details['errors'] !== 0) return null;
		}
		return new self($display, $name, $name, false);
	}

	public function types(?string $type): array {
		if ($this->isIp) {
			if ($type === null || $type === 'PTR') return ['PTR'];
			throw new InvalidField('type', 'Choose PTR for an IP address.');
		}
		if ($type === null) return ['A', 'AAAA', 'CNAME'];
		if (in_array($type, ['A', 'AAAA', 'CNAME'], true)) return [$type];
		throw new InvalidField('type', 'Choose A, AAAA or CNAME for a hostname.');
	}
}
