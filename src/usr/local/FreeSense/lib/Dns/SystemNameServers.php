<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use DOMDocument;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use RuntimeException;

/** Fixed local resolver observations and the administrator's eligible diagnostic timing targets. */
final class SystemNameServers {
	public const int MAX_DIAGNOSTIC = 16;

	public static function observed(string $path = '/etc/resolv.conf'): array {
		$body = @file_get_contents($path, length:16385);
		if (!is_string($body) || strlen($body) > 16384) return [];
		$servers = [];
		foreach (preg_split('/\R/', $body) as $line) {
			if (preg_match('/^\s*nameserver\s+([^#;\s]+)(?:\s|$)/', $line, $m) && filter_var($m[1], FILTER_VALIDATE_IP)) $servers[$m[1]] = true;
			if (count($servers) === 8) break;
		}
		return array_keys($servers);
	}

	public static function forDiagnostics(DOMDocument $doc, ?array $observed = null): array {
		$xp = new DOMXPath($doc);
		$values = [];
		if (($xp->evaluate('boolean(/freesense/unbound/enable)') || Forwarder\ForwarderConfig::servesLocalhost($doc))
			&& $xp->evaluate('string(/freesense/system/dnslocalhost)') !== 'remote') {
			$values = ['127.0.0.1', '::1'];
		}
		if ($xp->evaluate('boolean(/freesense/system/dnsallowoverride)')) {
			array_push($values, ...($observed ?? self::observed()));
		}
		foreach ($xp->query('/freesense/system/dnsserver') as $field) $values[] = XmlFields::text($field);
		$servers = [];
		foreach ($values as $value) {
			$server = is_string($value) ? self::address($value) : null;
			if ($server === null) continue;
			$servers[$server] = true;
			if (count($servers) > self::MAX_DIAGNOSTIC) throw new RuntimeException('The configured DNS server list exceeds the diagnostic limit.');
		}
		return array_keys($servers);
	}

	/** A DNS timing request accepts a numeric endpoint; a zone is valid only for link-local IPv6. */
	public static function address(string $value): ?string {
		[$address,$zone] = array_pad(explode('%', $value, 2), 2, null);
		$ip = IpLiteral::parse($address);
		if ($ip === null || $ip->prefix !== null || in_array($ip->selector(), ['0.0.0.0','255.255.255.255','::'], true)
			|| $ip->overlaps(IpLiteral::parse($ip->version() === 4 ? '224.0.0.0/4' : 'ff00::/8'))) return null;
		if ($zone === null) return $ip->selector();
		return $ip->version() === 6 && $ip->overlaps(IpLiteral::parse('fe80::/10')) && InterfaceBinding::validDevice($zone)
			? $ip->selector() . '%' . $zone : null;
	}
}
