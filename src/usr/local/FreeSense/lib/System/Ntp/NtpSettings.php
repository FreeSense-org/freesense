<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ntp;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\System\TimeServers;

/**
 * The stored NTP settings in the pinned 1.2 layout: `system/timeservers` (owned by TimeServers) plus the `ntpd` section with
 * its per-server lists (prefer, noselect, ispool, ispeer, isauth: space separated), the inverted default-restriction flags
 * (`kod`, `nomodify`, `nopeer`, `notrap` present = the restriction is off), `restrictions/row`, `gps` and `pps`.
 * Reading never refuses a damaged value: it reads as the default, so the page that repairs it stays usable.
 */
final readonly class NtpSettings {
	public const int MAX_SERVERS = 10;
	public const int MAX_ACLS = 50;
	public const array SERVER_TYPES = ['server' => 'Server', 'pool' => 'Pool', 'peer' => 'Peer'];
	public const array DNS_RESOLUTION = ['auto' => 'Auto', 'inet' => 'IPv4', 'inet6' => 'IPv6'];
	public const array AUTH_ALGORITHMS = ['md5' => 'MD5', 'sha1' => 'SHA1', 'sha256' => 'SHA256'];
	public const array ACL_FLAGS = ['kod', 'nomodify', 'noquery', 'noserve', 'nopeer', 'notrap'];
	/** Default restrictions stored inverted: the element present means the restriction is not applied. */
	public const array INVERTED_DEFAULTS = ['kod', 'nomodify', 'nopeer', 'notrap'];
	public const array GPS_TYPES = ['Custom', 'Default', 'Generic', 'Garmin', 'MediaTek', 'SiRF', 'U-Blox', 'SureGPS'];
	public const array GPS_SPEEDS = ['0' => '4800', '16' => '9600', '32' => '19200', '48' => '38400', '64' => '57600', '80' => '115200',
		'autoset' => 'Autoset', 'autoalways' => 'Always Auto'];
	public const array NMEA = ['0' => 'All', '1' => 'RMC', '2' => 'GGA', '4' => 'GLL', '8' => 'ZDA or ZDG'];
	public const int POLL_MIN = 3;
	public const int POLL_MAX = 17;

	/**
	 * @param array<string,mixed> $general settings tab values (page names)
	 * @param list<array{server:string,prefer:bool,noselect:bool,auth:bool,type:string}> $servers
	 * @param array<string,bool> $defaults the six default restrictions as applied (true = restriction on)
	 * @param list<array<string,mixed>> $restrictions custom rows: acl_network, mask and the six flags
	 * @param array<string,mixed> $gps
	 * @param array<string,mixed> $pps
	 */
	public function __construct(public bool $enabled, public array $interfaces, public array $servers, public array $general,
		public array $defaults, public array $restrictions, public array $gps, public array $pps) {}

	/** @return array<string,string> poll value => label, '' = default, 'omit' = do not set */
	public static function pollValues(): array {
		$values = ['' => 'Default'];
		for ($i = self::POLL_MIN; $i <= self::POLL_MAX; $i++) {
			$values[(string)$i] = $i . ': ' . number_format(2 ** $i) . ' seconds';
		}
		return $values + ['omit' => 'Omit (Do not set)'];
	}

	public static function fromDocument(DOMDocument $document): self {
		$ntpd = self::element($document, 'ntpd');
		$text = static fn(?DOMElement $parent, string $name): string => $parent === null ? '' : trim(self::childText($parent, $name) ?? '');
		// 1.2 stores a checked box as the element with any value ("yes", "on" or empty) and removes it when unchecked.
		$flag = static fn(?DOMElement $parent, string $name): bool => $parent !== null && self::childText($parent, $name) !== null;
		$list = static fn(string $name): array => preg_split('/\s+/', $text($ntpd, $name), -1, PREG_SPLIT_NO_EMPTY) ?: [];

		$system = self::element($document, 'system');
		$hosts = TimeServers::fromStored($system === null ? null : self::childText($system, 'timeservers'))->hosts;
		[$prefer, $noselect, $pool, $peer, $auth] = [$list('prefer'), $list('noselect'), $list('ispool'), $list('ispeer'), $list('isauth')];
		$servers = [];
		foreach (array_slice($hosts, 0, TimeServers::MAX_SERVERS) as $host) {
			$type = self::isAutoPool($host) || in_array($host, $pool, true) ? 'pool' : (in_array($host, $peer, true) ? 'peer' : 'server');
			$servers[] = ['server' => $host, 'prefer' => in_array($host, $prefer, true), 'noselect' => in_array($host, $noselect, true),
				'auth' => in_array($host, $auth, true), 'type' => $type];
		}

		$poll = static fn(string $value): string => array_key_exists($value, self::pollValues()) ? $value : '';
		$int = static fn(string $value, int $min, int $max): string => preg_match('/\A[0-9]{1,5}\z/', $value) === 1
			&& (int)$value >= $min && (int)$value <= $max ? (string)(int)$value : '';
		$algorithm = $text($ntpd, 'serverauthalgo');
		$general = [
			'ntpmaxpeers' => $int($text($ntpd, 'ntpmaxpeers'), 4, 25),
			'ntporphan' => $int($text($ntpd, 'orphan'), 1, 15),
			'ntpminpoll' => $poll($text($ntpd, 'ntpminpoll')),
			'ntpmaxpoll' => $poll($text($ntpd, 'ntpmaxpoll')),
			'dnsresolv' => array_key_exists($text($ntpd, 'dnsresolv'), self::DNS_RESOLUTION) ? $text($ntpd, 'dnsresolv') : 'auto',
			'statsgraph' => $flag($ntpd, 'statsgraph'), 'logpeer' => $flag($ntpd, 'logpeer'), 'logsys' => $flag($ntpd, 'logsys'),
			'clockstats' => $flag($ntpd, 'clockstats'), 'loopstats' => $flag($ntpd, 'loopstats'), 'peerstats' => $flag($ntpd, 'peerstats'),
			'leaptext' => self::decoded($text($ntpd, 'leapsec')),
			'serverauth' => $flag($ntpd, 'serverauth'),
			'serverauthkeyid' => $int($text($ntpd, 'serverauthkeyid'), 1, 65535) ?: '1',
			'serverauthkey' => self::decoded($text($ntpd, 'serverauthkey')),
			'serverauthalgo' => array_key_exists($algorithm, self::AUTH_ALGORITHMS) ? $algorithm : 'md5',
		];

		$defaults = [];
		foreach (self::ACL_FLAGS as $name) {
			$stored = $ntpd !== null && self::childText($ntpd, $name) !== null;
			$defaults[$name] = in_array($name, self::INVERTED_DEFAULTS, true) ? !$stored : $stored;
		}
		$restrictions = [];
		if ($ntpd !== null) {
			foreach ((new DOMXPath($document))->query('./restrictions/row', $ntpd) as $row) {
				if (!$row instanceof DOMElement || count($restrictions) >= self::MAX_ACLS) continue;
				$entry = ['acl_network' => trim(self::childText($row, 'acl_network') ?? ''), 'mask' => trim(self::childText($row, 'mask') ?? '')];
				foreach (self::ACL_FLAGS as $name) $entry[$name] = self::childText($row, $name) !== null;
				$restrictions[] = $entry;
			}
		}

		$gpsNode = $ntpd === null ? null : self::child($ntpd, 'gps');
		$type = $text($gpsNode, 'type');
		$speed = $text($gpsNode, 'speed');
		$nmea = $text($gpsNode, 'nmea');
		$gps = [
			'gpstype' => in_array($type, self::GPS_TYPES, true) ? $type : 'Default',
			'gpsport' => self::port($text($gpsNode, 'port')),
			'gpsspeed' => array_key_exists($speed, self::GPS_SPEEDS) ? $speed : '0',
			'autobaudinit' => $flag($gpsNode, 'autobaudinit'),
			'gpsnmea' => self::nmeaList(preg_match('/\A[0-9]{1,2}\z/', $nmea) === 1 ? (int)$nmea : 0),
			'processpgrmf' => $flag($gpsNode, 'processpgrmf'),
			'gpsfudge1' => self::decimal($text($gpsNode, 'fudge1')), 'gpsfudge2' => self::decimal($text($gpsNode, 'fudge2')),
			'gpsstratum' => $int($text($gpsNode, 'stratum'), 0, 16),
			'gpsminpoll' => $poll($text($gpsNode, 'gpsminpoll')), 'gpsmaxpoll' => $poll($text($gpsNode, 'gpsmaxpoll')),
			'gpsprefer' => !$flag($gpsNode, 'prefer'), 'gpsnoselect' => $flag($gpsNode, 'noselect'),
			'gpsflag1' => $flag($gpsNode, 'flag1'), 'gpsflag2' => $flag($gpsNode, 'flag2'), 'gpsflag3' => $flag($gpsNode, 'flag3'),
			'gpsflag4' => $flag($gpsNode, 'flag4'), 'gpssubsec' => $flag($gpsNode, 'subsec'), 'extstatus' => $flag($gpsNode, 'extstatus'),
			'gpsrefid' => self::refid($text($gpsNode, 'refid')),
			'gpsinitcmd' => self::decoded($text($gpsNode, 'initcmd')),
			'autocorrect_initcmd' => $flag($gpsNode, 'autocorrect_initcmd'),
		];
		// 2.1 and earlier stored only ntpd/gpsport; the renderer keeps that layout working.
		$legacyPort = $gpsNode === null ? self::port($text($ntpd, 'gpsport')) : '';

		$ppsNode = $ntpd === null ? null : self::child($ntpd, 'pps');
		$pps = [
			'ppsport' => self::port($text($ppsNode, 'port')),
			'ppsfudge1' => self::decimal($text($ppsNode, 'fudge1')),
			'ppsstratum' => $int($text($ppsNode, 'stratum'), 0, 16),
			'ppsminpoll' => $poll($text($ppsNode, 'ppsminpoll')), 'ppsmaxpoll' => $poll($text($ppsNode, 'ppsmaxpoll')),
			'ppsprefer' => !$flag($ppsNode, 'prefer'), 'ppsnoselect' => $flag($ppsNode, 'noselect'),
			'ppsflag2' => $flag($ppsNode, 'flag2'), 'ppsflag3' => $flag($ppsNode, 'flag3'), 'ppsflag4' => $flag($ppsNode, 'flag4'),
			'ppsrefid' => self::refid($text($ppsNode, 'refid')),
		];

		$interfaces = array_values(array_filter(explode(',', $text($ntpd, 'interface')), static fn(string $name): bool =>
			preg_match('/\A(?:lo0|[a-z][a-z0-9_]{0,31})\z/', $name) === 1));
		return new self($text($ntpd, 'enable') !== 'disabled', $interfaces, $servers, $general, $defaults, $restrictions,
			$gps + ['legacyport' => $legacyPort], $pps);
	}

	/** The same settings with another server list (General Setup applies its new list before the document is committed). */
	public function withServers(TimeServers $servers): self {
		$known = array_column($this->servers, null, 'server');
		$rows = [];
		foreach (array_slice($servers->hosts, 0, TimeServers::MAX_SERVERS) as $host) {
			$rows[] = $known[$host] ?? ['server' => $host, 'prefer' => false, 'noselect' => false, 'auth' => false,
				'type' => self::isAutoPool($host) ? 'pool' : 'server'];
		}
		return new self($this->enabled, $this->interfaces, $rows, $this->general, $this->defaults, $this->restrictions, $this->gps, $this->pps);
	}

	public static function isAutoPool(string $host): bool {
		return $host === 'pool.ntp.org' || str_ends_with($host, '.pool.ntp.org');
	}

	/** @return list<string> the selected NMEA values as the page's multi-select shows them */
	public static function nmeaList(int $mask): array {
		if ($mask === 0) return ['0'];
		$selected = [];
		foreach ([1, 2, 4, 8] as $bit) if ($mask & $bit) $selected[] = (string)$bit;
		return $selected;
	}

	private static function decoded(string $base64): string {
		if ($base64 === '') return '';
		$text = base64_decode(preg_replace('/\s+/', '', $base64) ?? '', true);
		return is_string($text) && preg_match('//u', $text) === 1 ? $text : '';
	}

	private static function port(string $name): string {
		return preg_match('/\Acua[a-zA-Z][0-9]{1,2}(?:\.[0-9]{1,2})?\z/', $name) === 1 ? $name : '';
	}

	public static function decimal(string $value): string {
		return preg_match('/\A-?[0-9]{1,6}(?:\.[0-9]{1,9})?\z/', $value) === 1 ? $value : '';
	}

	public static function refid(string $value): string {
		return preg_match('/\A[A-Za-z0-9.]{1,4}\z/', $value) === 1 ? $value : '';
	}

	private static function element(DOMDocument $document, string $name): ?DOMElement {
		return $document->documentElement === null ? null : self::child($document->documentElement, $name);
	}

	private static function child(DOMElement $parent, string $name): ?DOMElement {
		foreach ($parent->childNodes as $node) if ($node instanceof DOMElement && $node->tagName === $name) return $node;
		return null;
	}

	private static function childText(DOMElement $parent, string $name): ?string {
		try {
			return XmlFields::optionalText($parent, $name);
		} catch (\Throwable) {
			return null;
		}
	}
}
