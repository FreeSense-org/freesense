<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ntp;

/**
 * GPS initialization commands of the Serial GPS tab: the NMEA checksum, the "auto correct" rewrite and which sentences a
 * command list enables (stored as `ntpd/gps/nmeaset`, read by Status > NTP for the extended GPS view). Ported from the
 * pinned services_ntpd_gps.php (NMEAChecksum, autocorrect_initcmd, parse_initcmd and its u-blox/Garmin/MTK/SiRF parsers).
 */
final class NmeaCommands {
	/** The built-in command sets of the GPS Type presets (base64 as in 1.2). */
	public const array PRESETS = [
		'Default' =>
			'JFBVQlgsNDAsR1NWLDAsMCwwLDAqNTkNCiRQVUJYLDQwLEdMTCwwLDAsMCwwKjVDDQokUFVCWCw0MCxaREEsMCwwLDAsMCo0NA0KJFBVQlgsNDAsVlRHLDAsMCwwLDAqNUUNCiRQVUJYLDQwLEdTViwwLDAsMCwwKjU5DQokUFVCWCw0MCxHU0EsMCwwLDAsMCo0RQ0KJFBVQlgsNDAsR0dBLDAsMCwwLDANCiRQVUJYLDQwLFRYVCwwLDAsMCwwDQokUFVCWCw0MCxSTUMsMCwwLDAsMCo0Ng0KJFBVQlgsNDEsMSwwMDA3LDAwMDMsNDgwMCwwDQokUFVCWCw0MCxaREEsMSwxLDEsMQ0K',
	];

	public static function checksum(string $command): string {
		$sum = 0;
		for ($i = 0, $n = strlen($command); $i < $n; $i++) $sum ^= ord($command[$i]);
		return strtoupper(str_pad(dechex($sum), 2, '0', STR_PAD_LEFT));
	}

	public static function autocorrect(string $commands): string {
		$out = '';
		foreach (preg_split('/\s+/', $commands, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $line) {
			$begin = $line[0] === '$' ? 1 : 0;
			$star = strrpos($line, '*');
			$end = $star !== false ? $star : strlen($line);
			$body = substr($line, $begin, $end - $begin);
			$out .= '$' . $body . '*' . self::checksum($body) . "\r\n";
		}
		return $out;
	}

	/** @return list<string> sentence names (GPRMC, GPGGA, ...) the commands switch on, in first-seen order */
	public static function sentences(string $commands): array {
		$set = [];
		$mtk = [1 => 'GPGLL', 2 => 'GPRMC', 3 => 'GPVTG', 4 => 'GPGGA', 5 => 'GPGSA', 6 => 'GPGSV', 7 => 'GPGRS', 8 => 'GPGST'];
		$sirf = [0 => 'GPGGA', 1 => 'GPGLL', 2 => 'GPGSA', 3 => 'GPGSV', 4 => 'GPRMC', 5 => 'GPVTG'];
		foreach (preg_split('/\s+/', $commands, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $line) {
			$f = preg_split('/[,*]+/', $line) ?: [];
			switch ($f[0] ?? '') {
				case '$PUBX':
					if (($f[1] ?? '') === '40' && !empty($f[4]) && isset($f[2])) $set['GP' . $f[2]] = true;
					break;
				case '$PGRMO':
					if (($f[2] ?? '') === '1' && isset($f[1])) $set[$f[1]] = true;
					break;
				case '$PMTK314':
					for ($x = 1; $x < 9; $x++) if (!empty($f[$x])) $set[$mtk[$x]] = true;
					break;
				case '$PSRF103':
					if (!(int)($f[2] ?? 0) && (int)($f[3] ?? 0) && isset($sirf[(int)($f[1] ?? -1)])) $set[$sirf[(int)$f[1]]] = true;
					break;
			}
		}
		return array_values(array_filter(array_keys($set), static fn(string $name): bool => preg_match('/\A[A-Z][A-Z0-9]{1,15}\z/', $name) === 1));
	}
}
