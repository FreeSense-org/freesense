<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use FreeSense\Network\IpLiteral;
use FreeSense\Validation\TextFormat;
use RuntimeException;

/** Verify the approved v1 monitor membership before installing any credential. */
final class EnrollmentReply {
	public static function verify(array $reply, string $controllerKey, string $expectedRole = 'monitor'): array {
		$overlay = $reply['overlay_address'] ?? null;
		$peer = $reply['peers'] ?? null;
		$signing = $reply['signing_key'] ?? null;
		if (!in_array($expectedRole,['monitor','managed'],true) || ($reply['role'] ?? null) !== $expectedRole || ($reply['method'] ?? null) !== 'wireguard'
			|| !is_string($reply['node_id'] ?? null) || !preg_match('/\Anode-[a-f0-9]{16}\z/', $reply['node_id'])
			|| !self::overlay($overlay) || !is_array($peer) || !array_is_list($peer) || count($peer) !== 1
			|| !is_string($signing) || !self::signingKey($signing)) throw new RuntimeException('Invalid approved Fleet membership.');
		$peer = $peer[0] instanceof \stdClass ? get_object_vars($peer[0]) : $peer[0];
		$allowed = is_array($peer) ? ($peer['allowed_ips'] ?? null) : null;
		if (!is_array($peer) || ($peer['public_key'] ?? null) !== $controllerKey
			|| !self::endpoint($peer['endpoint'] ?? null) || !is_array($allowed) || !array_is_list($allowed) || count($allowed) !== 1
			|| !is_string($allowed[0]) || !str_ends_with($allowed[0], '/128') || !self::overlay($peerIp = substr($allowed[0], 0, -4))
			|| inet_pton($overlay) === inet_pton($peerIp) || substr(inet_pton($overlay), 0, 8) !== substr(inet_pton($peerIp), 0, 8)) {
			throw new RuntimeException('Invalid controller peer in the approved Fleet membership.');
		}
		foreach (['hostname'=>TextFormat::DnsLabel,'domain'=>TextFormat::DnsDomain] as $name=>$format) {
			$value = $reply[$name] ?? '';
			if (!is_string($value) || ($value !== '' && !$format->accepts($value))) throw new RuntimeException('Invalid assigned Fleet name.');
		}
		return ['role'=>$expectedRole,'node'=>$reply['node_id'],'signing_key'=>$signing,'overlay'=>$overlay,'controller_key'=>$controllerKey,
			'endpoint'=>$peer['endpoint'],'allowed_ip'=>$allowed[0],'hostname'=>$reply['hostname'] ?? '','domain'=>$reply['domain'] ?? ''];
	}

	private static function overlay(mixed $address): bool {
		if (!is_string($address)) return false;
		$ip = IpLiteral::parse($address);
		return $ip?->version() === 6 && $ip->prefix === null && $ip->isRoutedIpv6();
	}

	private static function endpoint(mixed $endpoint): bool {
		if (!is_string($endpoint) || !preg_match('/\A(\[[a-f0-9A-F:.]+\]|[A-Za-z0-9.-]{1,253}):([1-9][0-9]{0,4})\z/', $endpoint, $parts)
			|| (int)$parts[2] > 65535) return false;
		$ip = IpLiteral::parse(trim($parts[1], '[]'));
		return $ip === null ? TextFormat::Hostname->accepts($parts[1]) : $ip->prefix === null && $ip->isBindHost();
	}

	private static function signingKey(string $pem): bool {
		if (!preg_match('~\A-----BEGIN PUBLIC KEY-----\r?\n([A-Za-z0-9+/=\r\n]{110,135})\r?\n-----END PUBLIC KEY-----\s*\z~', $pem, $match)) return false;
		$der = base64_decode($match[1], true);
		// EC SPKI on prime256v1 with one uncompressed 65-byte public point.
		if (!is_string($der) || strlen($der) !== 91 || !str_starts_with($der, hex2bin('3059301306072a8648ce3d020106082a8648ce3d03010703420004'))) return false;
		$proc = proc_open(['/usr/bin/openssl','pkey','-pubin','-pubcheck','-noout'],
			[0=>['pipe','r'],1=>['file','/dev/null','w'],2=>['file','/dev/null','w']],$pipes);
		if (!is_resource($proc)) return false;
		$written = fwrite($pipes[0],$pem);
		fclose($pipes[0]);
		return proc_close($proc) === 0 && $written === strlen($pem);
	}
}
