<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

/* Synthetic two-interface appliance with one captive portal zone on OPT1, and the fakes of the portal runtime tests. */

use FreeSense\Auth\Servers\RadiusTransport;
use FreeSense\CaptivePortal\Runtime\PacketFilter;
use FreeSense\CaptivePortal\Runtime\PortalDatabase;
use FreeSense\CaptivePortal\Runtime\PortalLog;
use FreeSense\CaptivePortal\Service\PortalRuntime;
use FreeSense\Config\ConfigurationDocument;

function portalCheck(bool $ok, string $what): void {
	if (!$ok) throw new RuntimeException("Unexpected captive portal result: $what");
}

function portalDocument(string $zone = '', string $system = '', string $extra = ''): DOMDocument {
	$hash = password_hash('synthetic-pass', PASSWORD_BCRYPT, ['cost' => 4]);
	return ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>fw</hostname>'
		. '<group><name>all</name><gid>1998</gid><scope>system</scope></group>'
		. '<group><name>guests</name><gid>2001</gid><scope>local</scope><member>2001</member><priv>user-services-captiveportal-login</priv></group>'
		. "<user><name>guest</name><uid>2001</uid><scope>user</scope><bcrypt-hash>$hash</bcrypt-hash></user>"
		. "<user><name>plain</name><uid>2002</uid><scope>user</scope><bcrypt-hash>$hash</bcrypt-hash></user>$system</system>"
		. '<interfaces><lan><enable/><if>em0</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>'
		. '<opt1><enable/><if>em2</if><descr>Guests</descr><ipaddr>10.9.0.1</ipaddr><subnet>24</subnet></opt1></interfaces>'
		. '<captiveportal><lobby><zoneid>2</zoneid><interface>opt1</interface><descr>Lobby</descr><enable/><auth_method>authserver</auth_method>'
		. "<auth_server>Local Auth - Local Database</auth_server><localauth_priv/>$zone</lobby></captiveportal>$extra</freesense>");
}

/** Records every native command; `$counters` answers the counter queries and `$fail` refuses matching commands. */
final class PortalNative {
	public array $commands = [];
	public array $rules = [];
	public string $counters = '';
	public ?string $fail = null;

	public function filter(): PacketFilter {
		return new PacketFilter(function (array $argv, ?string $input): array {
			$line = implode(' ', [basename($argv[0]), ...array_slice($argv, 1)]);
			$this->commands[] = $line;
			if ($this->fail !== null && str_contains($line, $this->fail)) return [1, ''];
			if (($argv[0] ?? '') === '/sbin/pfctl' && in_array('-f', $argv, true)) $this->rules[$argv[3]] = (string)$input;
			return [0, in_array('-vv', $argv, true) ? $this->counters : ''];
		});
	}
}

final class PortalClock {
	public int $now = 1_800_000_000;
}

final class PortalSink {
	public array $lines = [];
}

/** @return array{PortalRuntime,PortalNative,PortalClock,PortalSink} */
function portalRuntime(DOMDocument $doc, ?RadiusTransport $radius = null): array {
	$native = new PortalNative();
	$clock = new PortalClock();
	$sink = new PortalSink();
	$runtime = new PortalRuntime(new PortalDatabase(':memory:'), $native->filter(), static function (Closure $change) use ($doc): void {
		$change($doc);
	}, new PortalLog(static function (string $line) use ($sink): void {
		$sink->lines[] = $line;
	}), $radius ?? new class implements RadiusTransport {
		public function exchange(string $host, int $port, string $packet, int $timeout): ?string {
			return null;
		}
	}, static fn(string $host): array => $host === 'allowed.example' ? ['203.0.113.9'] : [], static fn(): int => $clock->now);
	return [$runtime, $native, $clock, $sink];
}

/** A request to the portal for the lobby zone from one client. */
function portalRequest(PortalRuntime $runtime, DOMDocument $doc, array $post = [], array $get = [], string $ip = '10.9.0.20', ?string $mac = '02:00:00:00:00:20',
	string $host = '10.9.0.1:8002'): \FreeSense\CaptivePortal\Portal\PortalReply {
	return $runtime->controller->handle($doc, 'lobby', ['ip' => $ip, 'mac' => $mac, 'station' => '02:00:00:00:00:01:fw'], [
		'method' => $post === [] ? 'GET' : 'POST', 'host' => $host, 'uri' => '/index.php', 'authority' => '10.9.0.1:8002', 'https' => false,
		'get' => $get, 'post' => $post]);
}
