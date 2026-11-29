<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Runtime;

use DOMDocument;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\RadiusAccounting;
use FreeSense\Auth\Servers\RadiusFailure;
use FreeSense\CaptivePortal\PortalConfig;

/** The RADIUS accounting records of a zone (Accounting-On/Off, Start, Interim-Update, Stop) with the 1.2 attributes. */
final readonly class Accounting {
	public const int START = 1;
	public const int STOP = 2;
	public const int INTERIM = 3;
	public const int ON = 7;
	public const int OFF = 8;

	public function __construct(private RadiusAccounting $client, private AuthServers $servers, private PortalLog $log) {}

	public function enabled(DOMDocument $doc, string $zone): bool {
		return PortalConfig::has(PortalConfig::zone($doc, $zone), 'radacct_enable');
	}

	/**
	 * @param ?array<string,int|string|null> $session the session row; null for the zone's own On and Off records
	 * @param ?array{in_bytes:int,in_packets:int,out_bytes:int,out_packets:int} $volume
	 */
	public function send(DOMDocument $doc, string $zoneName, int $status, ?array $session = null, ?array $volume = null,
		int $seconds = 0, int $cause = 0): void {
		if (!$this->enabled($doc, $zoneName)) return;
		$zone = PortalConfig::zone($doc, $zoneName);
		$server = $this->servers->find($doc, PortalConfig::text($zone, 'radacct_server'));
		if ($server === null || $server->type() !== 'radius') return;
		$attributes = [[40, $status], [45, 1], [32, PortalConfig::text($zone, 'radiusnasid') ?: "CaptivePortal-$zoneName"]];
		$nas = PortalAuthenticator::nasAddress($doc, $server);
		if ($nas !== null) $attributes[] = [4, (string)inet_pton($nas)];
		if ($session !== null) {
			$mac = (string)$session['mac'];
			$format = PortalConfig::text($zone, 'radmac_format');
			$user = (string)$session['username'];
			if (PortalConfig::text($zone, 'auth_method') === 'radmac' && $user === 'unauthenticated' && $mac !== '') {
				$user = PortalAuthenticator::macFormat($mac, $format);
			}
			array_push($attributes, [1, $user], [61, 15], [5, (int)$session['pipeno']], [44, (string)$session['sessionid']],
				[8, (string)inet_pton((string)$session['ip'])], [30, (string)$session['station']]);
			if ($mac !== '') $attributes[] = [31, PortalAuthenticator::macFormat($mac, $format)];
			foreach (array_filter(explode("\n", (string)$session['class'])) as $class) $attributes[] = [25, (string)base64_decode($class)];
		}
		if ($volume !== null) {
			// Seen from the NAS, input is what the client sends. "Invert octets" takes the client's view.
			if (PortalConfig::has($zone, 'reverseacct')) {
				$volume = ['in_bytes' => $volume['out_bytes'], 'in_packets' => $volume['out_packets'],
					'out_bytes' => $volume['in_bytes'], 'out_packets' => $volume['in_packets']];
			}
			array_push($attributes, [47, $volume['in_packets']], [42, $volume['in_bytes'] & 0xffffffff], [48, $volume['out_packets']],
				[43, $volume['out_bytes'] & 0xffffffff], [46, max(0, $seconds)], [52, $volume['in_bytes'] >> 32], [53, $volume['out_bytes'] >> 32]);
		}
		if ($status === self::STOP) $attributes[] = [49, $cause ?: 1];
		try {
			if (!$this->client->send($server, $attributes)) $this->log->line($zoneName, 'RADIUS ACCOUNTING FAILED : no valid answer');
		} catch (RadiusFailure $failure) {
			$this->log->line($zoneName, 'RADIUS ACCOUNTING FAILED : ' . $failure->getMessage());
		}
	}
}
