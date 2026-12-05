<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Wireless;

use InvalidArgumentException;

/**
 * The configuration of hostapd (access point) and wpa_supplicant (infrastructure client) for one wireless interface. Pure.
 * The SSID, the keys and the EAP identity are written as hex strings, which both daemons accept without quoting, so no value
 * can add a line or an option; the PSK is the PBKDF2 key of the passphrase and SSID, which is what the daemons derive.
 */
final class WirelessDaemons {
	public const string HOSTAPD_CONTROL = '/var/run/hostapd';
	public const string SUPPLICANT_CONTROL = '/var/run/wpa_supplicant';

	/** Whether the network needs a daemon, and which. */
	public static function kind(array $v): ?string {
		if (!$v['wpa_enable']) {
			return null;
		}
		return match ($v['mode']) { 'hostap' => 'hostapd', 'bss' => 'wpa_supplicant', default => null };
	}

	public static function hex(string $text): string {
		return bin2hex($text);
	}

	/** The 256-bit pre-shared key of a passphrase on a network, as 64 hex digits. */
	public static function psk(string $passphrase, string $ssid): string {
		return hash_pbkdf2('sha1', $passphrase, $ssid, 4096, 64, false);
	}

	/**
	 * @param array<string,mixed> $v WirelessSettings::effective()
	 * @param string $dump where hostapd keeps its state dump
	 */
	public static function hostapd(array $v, string $device, string $dump): string {
		if (preg_match('/\A[a-z][a-z0-9_]{0,14}\z/', $device) !== 1) {
			throw new InvalidArgumentException('Invalid wireless device name.');
		}
		$lines = ["interface=$device", 'driver=bsd', 'logger_syslog=-1', 'logger_syslog_level=0', 'logger_stdout=-1', 'logger_stdout_level=0',
			"dump_file=$dump", 'ctrl_interface=' . self::HOSTAPD_CONTROL, 'ctrl_interface_group=wheel', 'ssid2=' . self::hex((string)$v['ssid'])];
		if (preg_match('/\A[0-4]\z/', (string)$v['debug_mode']) === 1) {
			$lines[] = 'debug=' . $v['debug_mode'];
		}
		array_push($lines, 'wpa=' . $v['wpa_mode'], 'wpa_key_mgmt=' . $v['wpa_key_mgmt'], 'wpa_pairwise=' . $v['wpa_pairwise'],
			'wpa_group_rekey=' . $v['wpa_group_rekey'], 'wpa_gmk_rekey=' . $v['wpa_gmk_rekey'], 'wpa_strict_rekey=' . ($v['wpa_strict_rekey'] ? '1' : '0'));
		if ((string)$v['passphrase'] !== '') {
			$lines[] = 'wpa_psk=' . self::psk((string)$v['passphrase'], (string)$v['ssid']);
		}
		if ($v['rsn_preauth']) {
			array_push($lines, '# Pre-authentication speeds up roaming between access points.', 'rsn_preauth=1', "rsn_preauth_interfaces=$device");
		}
		if ($v['ieee8021x']) {
			$lines[] = 'ieee8021x=1';
			foreach (['', '2'] as $suffix) {
				$address = (string)$v["auth_server_addr$suffix"];
				$secret = (string)$v["auth_server_shared_secret$suffix"];
				if ($address === '' || $secret === '') {
					// The secondary server only follows a working primary one, as in the pinned file.
					break;
				}
				$port = (string)$v["auth_server_port$suffix"];
				array_push($lines, '', "auth_server_addr=$address", 'auth_server_port=' . ($port !== '' && ctype_digit($port) ? (string)(int)$port : '1812'),
					"auth_server_shared_secret=$secret");
			}
		}
		return implode("\n", $lines) . "\n";
	}

	/**
	 * @param array<string,mixed> $v WirelessSettings::effective()
	 * @param array{ca:?string,cert:?string,key:?string} $files paths of the EAP files the service wrote; null when there is none
	 */
	public static function supplicant(array $v, array $files): string {
		$lines = ['ctrl_interface=' . self::SUPPLICANT_CONTROL, 'ctrl_interface_group=0', 'ap_scan=1', 'network={', 'ssid=' . self::hex((string)$v['ssid']),
			'scan_ssid=1', 'priority=5', 'key_mgmt=' . $v['wpa_key_mgmt'], 'pairwise=' . $v['wpa_pairwise'], 'group=' . $v['wpa_pairwise']];
		if (str_contains($v['wpa_key_mgmt'], 'WPA-EAP')) {
			$mode = (string)$v['wpa_eap_client_mode'];
			if ($mode === 'PEAP' || $mode === 'TTLS') {
				if ($v['wpa_eap_inner_auth'] === 'MSCHAPV2') {
					$lines[] = 'phase1="peaplabel=0"';
				}
				array_push($lines, 'phase2="auth=' . $v['wpa_eap_inner_auth'] . '"', 'identity=' . self::hex((string)$v['wpa_eap_inner_id']),
					'password=' . self::hex((string)$v['wpa_eap_inner_password']));
			}
			if (str_contains($mode, 'TLS')) {
				if ($files['cert'] !== null && $files['key'] !== null) {
					array_push($lines, 'client_cert="' . $files['cert'] . '"', 'private_key="' . $files['key'] . '"');
				}
			}
			if ($files['ca'] !== null) {
				$lines[] = 'ca_cert="' . $files['ca'] . '"';
			}
			$lines[] = "eap=$mode";
		}
		if (str_contains($v['wpa_key_mgmt'], 'WPA-PSK')) {
			$lines[] = 'psk=' . self::psk((string)$v['passphrase'], (string)$v['ssid']);
		}
		$lines[] = '}';
		return implode("\n", $lines) . "\n";
	}
}
