<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ntp;

/**
 * The ntpd.conf, ntp.keys and leap-second texts for the stored settings, line for line as the pinned 1.2
 * system_ntp_configure() writes them (traced at active/freesense 4e9b382, src/etc/inc/system.inc). Pure: the caller says
 * which interfaces resolve to which device and whether the GPS and PPS devices were prepared.
 * Intentional differences: per-server options match whole host names (1.2 used substring matching, so "a.example" also
 * matched "ba.example"), and restrict rows are written only for valid networks and masks.
 */
final readonly class NtpConfig {
	public const string CONFIG = '/var/etc/ntpd.conf';
	public const string KEYS = '/var/etc/ntp.keys';
	public const string LEAP = '/var/db/leap-seconds';
	public const string DRIFT = '/var/db/ntpd.drift';
	public const string STATS = '/var/log/ntp';
	public const string GPS_DEVICE = '/dev/gps0';
	public const string PPS_DEVICE = '/dev/pps0';
	private const array POLL_DEFAULT = ['gps' => ['4', '4'], 'pps' => ['4', '4'], 'server' => ['omit', '9']];

	public function __construct(private NtpSettings $settings) {}

	public function keys(): ?string {
		$g = $this->settings->general;
		if (!$g['serverauth']) return null;
		return $g['serverauthkeyid'] . ' ' . strtoupper($g['serverauthalgo']) . ' ' . $g['serverauthkey'] . "\n";
	}

	public function leap(): ?string {
		return $this->settings->general['leaptext'] === '' ? null : $this->settings->general['leaptext'];
	}

	/** @param array<string,string> $devices interface role (or lo0) => device name */
	public function render(array $devices, bool $gpsReady, bool $ppsReady): string {
		$s = $this->settings;
		$g = $s->general;
		$keyId = $g['serverauthkeyid'];
		$out = "# \n# FreeSense ntp configuration file \n# \n\ntinker panic 0 \n\n";
		if ($g['serverauth']) {
			$out .= "# Authentication settings \nkeys " . self::KEYS . " \ntrustedkey $keyId \nrequestkey $keyId \ncontrolkey $keyId \n\n";
		}
		$out .= "# Orphan mode stratum and Maximum candidate NTP peers\ntos orphan " . ($g['ntporphan'] !== '' ? $g['ntporphan'] : '12')
			. ' maxclock ' . ($g['ntpmaxpeers'] !== '' ? $g['ntpmaxpeers'] : '5') . "\n";

		$p = $s->pps;
		if ($p['ppsport'] !== '' && $ppsReady) {
			$out .= "\n# PPS Setup\nserver 127.127.22.0" . self::poll('minpoll', $p['ppsminpoll'], self::POLL_DEFAULT['pps'][0])
				. self::poll('maxpoll', $p['ppsmaxpoll'], self::POLL_DEFAULT['pps'][1])
				. ($p['ppsprefer'] ? ' prefer' : '') . ($p['ppsnoselect'] ? ' noselect ' : '') . "\n";
			$out .= 'fudge 127.127.22.0' . ($p['ppsfudge1'] !== '' ? ' time1 ' . $p['ppsfudge1'] : '') . ($p['ppsflag2'] ? ' flag2 1' : '')
				. ($p['ppsflag3'] ? ' flag3 1' : ' flag3 0') . ($p['ppsflag4'] ? ' flag4 1' : '')
				. ($p['ppsrefid'] !== '' ? ' refid ' . $p['ppsrefid'] : '') . "\n";
		}

		$gps = $s->gps;
		if ($gps['gpsport'] !== '' && $gpsReady) {
			$mode = array_sum(array_map('intval', $gps['gpsnmea'])) + (is_numeric($gps['gpsspeed']) ? (int)$gps['gpsspeed'] : 0)
				+ ($gps['gpssubsec'] ? 128 : 0) + ($gps['processpgrmf'] ? 256 : 0);
			$out .= "\n# GPS Setup\nserver 127.127.20.0 mode $mode" . self::poll('minpoll', $gps['gpsminpoll'], self::POLL_DEFAULT['gps'][0])
				. self::poll('maxpoll', $gps['gpsmaxpoll'], self::POLL_DEFAULT['gps'][1])
				. ($gps['gpsprefer'] ? ' prefer' : '') . ($gps['gpsnoselect'] ? ' noselect ' : '') . "\n";
			$out .= 'fudge 127.127.20.0' . ($gps['gpsfudge1'] !== '' ? ' time1 ' . $gps['gpsfudge1'] : '')
				. ($gps['gpsfudge2'] !== '' ? ' time2 ' . $gps['gpsfudge2'] : '')
				. ($gps['gpsflag1'] ? ' flag1 1' : ' flag1 0') . ($gps['gpsflag2'] ? ' flag2 1' : '')
				. ($gps['gpsflag3'] ? ' flag3 1' : ' flag3 0') . ($gps['gpsflag4'] ? ' flag4 1' : '')
				. ($gps['gpsrefid'] !== '' ? ' refid ' . $gps['gpsrefid'] : '') . ($gps['gpsstratum'] !== '' ? ' stratum ' . $gps['gpsstratum'] : '') . "\n";
		} elseif ($gps['legacyport'] !== '' && $gpsReady) {
			$out .= "# GPS Setup\nserver 127.127.20.0 mode 0 minpoll 4 maxpoll 4 prefer\n"
				. "fudge 127.127.20.0 time1 0.155 time2 0.000 flag1 1 flag2 0 flag3 1\nserver 127.127.1.0\nfudge 127.127.1.0 stratum 12\n";
		}

		$havePools = false;
		$out .= "\n\n# Upstream Servers\n";
		foreach ($s->servers as $row) {
			$pool = $row['type'] === 'pool';
			$peer = $row['type'] === 'peer';
			$havePools = $havePools || $pool;
			$out .= ($pool ? 'pool ' : ($peer ? 'peer ' : 'server ')) . (['inet' => '-4 ', 'inet6' => '-6 '][$g['dnsresolv']] ?? '');
			$out .= $row['server'] . ($peer ? '' : ' iburst')
				. self::poll('minpoll', $g['ntpminpoll'], self::POLL_DEFAULT['server'][0])
				. self::poll('maxpoll', $g['ntpmaxpoll'], self::POLL_DEFAULT['server'][1])
				. ($row['prefer'] ? ' prefer' : '') . ($row['noselect'] ? ' noselect' : '')
				. ($g['serverauth'] && !$pool && $row['auth'] ? " key $keyId " : '') . "\n";
		}

		$out .= "\n\n";
		if ($g['clockstats'] || $g['loopstats'] || $g['peerstats']) {
			$out .= "enable stats\nstatistics" . ($g['clockstats'] ? ' clockstats' : '') . ($g['loopstats'] ? ' loopstats' : '')
				. ($g['peerstats'] ? ' peerstats' : '') . "\n";
		}
		$out .= 'statsdir ' . self::STATS . "\nlogconfig =syncall +clockall" . ($g['logpeer'] ? ' +peerall' : '') . ($g['logsys'] ? ' +sysall' : '')
			. "\ndriftfile " . self::DRIFT . "\n";

		$d = $s->defaults;
		$common = ($d['kod'] ? ' kod limited' : '') . ($d['nomodify'] ? ' nomodify' : '') . ($d['noquery'] ? ' noquery' : '');
		$out .= 'restrict default' . $common . ($d['nopeer'] ? ' nopeer' : '') . ($d['notrap'] ? ' notrap' : '') . ($d['noserve'] ? ' noserve' : '');
		$out .= "\nrestrict -6 default" . $common . ($d['nopeer'] ? ' nopeer' : '') . ($d['noserve'] ? ' noserve' : '') . ($d['notrap'] ? ' notrap' : '');
		if ($havePools) $out .= "\nrestrict source" . $common . ($d['notrap'] ? ' notrap' : '');
		foreach ($s->restrictions as $acl) {
			$mask = self::mask($acl['acl_network'], $acl['mask']);
			if ($mask === null) continue;
			$line = $acl['acl_network'] . ' mask ' . $mask . ' ';
			foreach (['kod' => ' kod limited', 'nomodify' => ' nomodify', 'noquery' => ' noquery', 'nopeer' => ' nopeer',
				'noserve' => ' noserve', 'notrap' => ' notrap'] as $flag => $word) {
				if ($acl[$flag]) $line .= $word;
			}
			$out .= "\nrestrict $line ";
		}
		$out .= "\n";
		if ($this->leap() !== null) $out .= 'leapfile ' . self::LEAP . "\n";

		$listen = [];
		foreach ($s->interfaces as $role) if (isset($devices[$role])) $listen[] = $devices[$role];
		if ($listen !== []) {
			$out .= "interface ignore all\ninterface ignore wildcard\n";
			foreach (array_unique($listen) as $device) $out .= "interface listen $device\n";
		}
		return $out;
	}

	private static function poll(string $type, string $value, string $default): string {
		$value = $value === '' ? $default : $value;
		return $value === 'omit' ? '' : " $type $value";
	}

	/** The dotted mask for an IPv4 or IPv6 network and prefix length, or null when the pair is not valid. */
	public static function mask(string $network, string $prefix): ?string {
		$binary = @inet_pton($network);
		if ($binary === false || preg_match('/\A[0-9]{1,3}\z/', $prefix) !== 1) return null;
		$bits = strlen($binary) * 8;
		$length = (int)$prefix;
		if ($length < 0 || $length > $bits) return null;
		$mask = str_repeat("\xff", intdiv($length, 8)) . ($length % 8 ? chr((0xff << (8 - $length % 8)) & 0xff) : '');
		$mask = str_pad($mask, strlen($binary), "\0");
		$text = inet_ntop($mask);
		return $text === false ? null : $text;
	}
}
