<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Wireless;

/**
 * The ifconfig and sysctl arguments that put the saved wireless settings of one interface on its net80211 clone. Pure: the
 * values are those of WirelessSettings::effective(); every argument is one argv word, so no value is ever parsed by a shell.
 */
final class WirelessCommands {
	/** The arguments after `ifconfig <clone>`, in the order the pinned release gave them in one call. @return list<string> */
	public static function settings(array $v, string $radio): array {
		$words = [];
		$standard = (string)$v['standard'];
		if ($standard !== 'auto') {
			array_push($words, 'mode', $standard);
		}
		// The pinned release switches A-MPDU off on mwl radios in 11n modes: it loses packets under load there.
		if (str_starts_with($radio, 'mwl') && in_array($standard, ['11ng', '11na'], true)) {
			$words[] = '-ampdu';
		}
		if ((string)$v['ssid'] !== '') {
			array_push($words, 'ssid', (string)$v['ssid']);
		}
		array_push($words, 'protmode', (string)$v['protmode']);
		if ((string)$v['channel'] === '0') {
			array_push($words, 'channel', 'any');
		} else {
			array_push($words, 'channel', (string)$v['channel'] . ((string)$v['channel_width'] !== '0' ? ':' . $v['channel_width'] : ''));
		}
		foreach (['hostap', 'adhoc'] as $mode) {
			array_push($words, $v['mode'] === $mode ? 'mediaopt' : '-mediaopt', $mode);
		}
		$words[] = $v['hidessid_enable'] ? 'hidessid' : '-hidessid';
		if ($v['puremode'] === '11g') {
			array_push($words, 'mode', '11g', 'pureg');
		} else {
			$words[] = '-pureg';
		}
		$words[] = $v['puremode'] === '11n' ? 'puren' : '-puren';
		$words[] = $v['apbridge_enable'] ? 'apbridge' : '-apbridge';
		array_push($words, $v['turbo'] ? 'mediaopt' : '-mediaopt', 'turbo');
		$words[] = $v['wme_enable'] ? 'wme' : '-wme';
		array_push($words, 'authmode', $v['wpa_enable'] ? 'wpa' : 'open', 'wepmode', 'off');
		return $words;
	}

	/** The arguments that set the regulatory domain, country and location. @return list<string> */
	public static function regulatory(array $v): array {
		$words = [];
		foreach (['regdomain' => 'regdomain', 'regcountry' => 'country'] as $field => $word) {
			if ((string)$v[$field] !== '') {
				array_push($words, $word, (string)$v[$field]);
			}
		}
		if ((string)$v['reglocation'] !== '') {
			$words[] = (string)$v['reglocation'];
		}
		return $words;
	}

	/**
	 * Whether the regulatory settings differ from what the clone reports: only then are they applied, because that takes down
	 * every network on the radio.
	 */
	public static function regulatoryChanging(array $v, string $ifconfig): bool {
		$has = static fn(string $pattern): bool => preg_match($pattern, $ifconfig) === 1;
		if ($v['regcountry'] === 'DEBUG') {
			return !$has('/\sregdomain\s+DEBUG\s/i');
		}
		if ($v['regdomain'] !== '' && !$has('/\sregdomain\s+' . preg_quote((string)$v['regdomain'], '/') . '\s/i')) {
			return true;
		}
		if ($v['regcountry'] !== '' && !$has('/\scountry\s+' . preg_quote((string)$v['regcountry'], '/') . '\s/i')) {
			return true;
		}
		if ($v['reglocation'] === 'anywhere') {
			return $has('/\s(?:indoor|outdoor)\s/i');
		}
		return $v['reglocation'] !== '' && !$has('/\s' . preg_quote((string)$v['reglocation'], '/') . '\s/i');
	}

	/** The `dev.<driver>.<unit>` prefix of an adapter, or null for a name that is not `<driver><unit>`. */
	public static function sysctlPrefix(string $radio): ?string {
		return preg_match('/\A([a-z]+)([0-9]+)\z/', $radio, $match) === 1 ? "dev.{$match[1]}.{$match[2]}" : null;
	}

	/** Antenna settings as sysctl name => value; a setting the operator left on Default is not set. @return array<string,string> */
	public static function antennas(array $v, string $radio): array {
		$prefix = self::sysctlPrefix($radio);
		$settings = [];
		foreach (['diversity', 'txantenna', 'rxantenna'] as $name) {
			if ($prefix !== null && (string)$v[$name] !== '') {
				$settings["$prefix.$name"] = (string)$v[$name];
			}
		}
		return $settings;
	}

	/**
	 * ACK and CTS timers for the distance between access point and client (the pinned athctrl.sh job). The round trip of 150 m is
	 * one microsecond, which is added to the slot time and to both timeouts. @return array<string,string> sysctl name => value
	 */
	public static function distance(string $radio, int $meters): array {
		$prefix = self::sysctlPrefix($radio);
		if ($prefix === null || $meters <= 0) {
			return [];
		}
		$extra = intdiv($meters + 149, 150);
		return ["$prefix.slottime" => (string)(9 + $extra), "$prefix.acktimeout" => (string)(48 + $extra), "$prefix.ctstimeout" => (string)(48 + $extra)];
	}
}
