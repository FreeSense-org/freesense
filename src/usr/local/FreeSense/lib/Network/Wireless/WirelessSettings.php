<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Wireless;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Devices\WirelessKind;
use FreeSense\Validation\InvalidField;
use FreeSense\Vpn\Ipsec\Pki;

/**
 * The wireless settings of one assigned interface, kept in the Development 1.2 element shape below `interfaces/<role>/wireless`:
 * standard, mode, protmode, ssid, channel, channel_width, distance, diversity, txantenna, rxantenna, regdomain, regcountry,
 * reglocation, the flags hidessid, wme, apbridge, pureg and puren (an `enable` child), and `wpa/*` with the WPA, EAP and RADIUS
 * options. The editor works on flat values named like the pinned page fields. Secrets (passphrase, EAP password, RADIUS shared
 * secrets) are never returned; an empty value keeps the stored one. Elements this class does not own (txpower, authmode,
 * debug_mode, macaddr_acl, mac_acl, ext_wpa_sw, turbo) stay as saved.
 */
final class WirelessSettings {
	public const array MODES = ['bss' => 'Infrastructure (BSS)', 'adhoc' => 'Ad-hoc (IBSS)', 'hostap' => 'Access Point'];
	public const array STANDARDS = ['auto', '11a', '11b', '11g', '11ng', '11na'];
	public const array PROTECTION = ['off' => 'Off', 'cts' => 'CTS to self', 'rtscts' => 'RTS and CTS'];
	public const array PURE = ['any' => 'Any', '11g' => '802.11g', '11n' => '802.11n'];
	public const array LOCATIONS = ['' => 'Default', 'indoor' => 'Indoor', 'outdoor' => 'Outdoor', 'anywhere' => 'Anywhere'];
	public const array WPA_MODES = ['1' => 'WPA', '2' => 'WPA2', '3' => 'Both'];
	public const array PAIRWISE = ['CCMP TKIP' => 'Both', 'CCMP' => 'AES (recommended)', 'TKIP' => 'TKIP'];
	public const array KEY_MANAGEMENT = ['WPA-PSK' => 'Pre-Shared Key', 'WPA-EAP' => 'Extensible Authentication Protocol', 'WPA-PSK WPA-EAP' => 'Both'];
	public const array EAP_MODES = ['PEAP' => 'PEAP', 'TLS' => 'TLS', 'TTLS' => 'TTLS'];
	public const array INNER_AUTH = ['MSCHAPV2' => 'MSCHAPv2', 'MD5' => 'MD5', 'PAP' => 'PAP'];
	public const array ANTENNA = ['' => 'Default', '0' => 'Auto', '1' => '#1', '2' => '#2'];
	public const array DIVERSITY = ['' => 'Default', '0' => 'Off', '1' => 'On'];

	/** Settings the clones of one radio share (the pinned interface_sync_wireless_clones). */
	public const array SHARED = ['standard', 'turbo', 'protmode', 'txpower', 'channel', 'diversity', 'txantenna', 'rxantenna', 'distance',
		'regdomain', 'regcountry', 'reglocation'];
	private const array TEXTS = ['standard', 'mode', 'protmode', 'ssid', 'channel', 'channel_width', 'distance', 'diversity', 'txantenna', 'rxantenna',
		'regdomain', 'regcountry', 'reglocation'];
	private const array WPA_TEXTS = ['wpa_mode', 'wpa_key_mgmt', 'wpa_pairwise', 'wpa_group_rekey', 'wpa_gmk_rekey', 'wpa_eap_client_mode',
		'wpa_eap_inner_auth', 'wpa_eap_inner_id', 'wpa_eap_cert', 'wpa_eap_ca', 'auth_server_addr', 'auth_server_port', 'auth_server_addr2', 'auth_server_port2'];
	/** The secrets: value name => [element below wireless, name of the "stored" flag]. */
	public const array SECRETS = ['passphrase' => ['wpa/passphrase', 'passphraseStored'], 'wpa_eap_inner_password' => ['wpa/wpa_eap_inner_password', 'eapPasswordStored'],
		'auth_server_shared_secret' => ['wpa/auth_server_shared_secret', 'radiusSecretStored'],
		'auth_server_shared_secret2' => ['wpa/auth_server_shared_secret2', 'radiusSecret2Stored']];

	/** Flat editor values of an interface: stored values with the pinned defaults, never a secret. */
	public static function read(DOMDocument $doc, DOMElement $interface): array {
		$values = self::effective($doc, $interface);
		$out = $values;
		foreach (self::SECRETS as $name => [, $flag]) {
			$out[$flag] = $values[$name] !== '';
			unset($out[$name]);
		}
		return $out;
	}

	/** Every value with defaults, secrets included (the daemons read this). EAP and RADIUS values live below `wpa`. */
	public static function effective(DOMDocument $doc, DOMElement $interface): array {
		$wireless = self::child($interface, 'wireless');
		$text = static fn(string $path): string => self::text($wireless, $path);
		$values = [];
		foreach (self::TEXTS as $name) {
			$values[$name] = $text($name);
		}
		// The pinned page reads the RADIUS fields from `wireless/*` and saves them below `wireless/wpa`; both are read.
		foreach (self::WPA_TEXTS as $name) {
			$values[$name] = $text("wpa/$name") !== '' ? $text("wpa/$name") : (str_starts_with($name, 'auth_server') ? $text($name) : '');
		}
		foreach (['auth_server_shared_secret', 'auth_server_shared_secret2'] as $name) {
			$values[$name] = $text("wpa/$name") !== '' ? $text("wpa/$name") : $text($name);
		}
		$values['passphrase'] = $text('wpa/passphrase');
		$encoded = $text('wpa/wpa_eap_inner_password');
		$decoded = $encoded === '' ? false : base64_decode($encoded, true);
		$values['wpa_eap_inner_password'] = is_string($decoded) ? $decoded : '';
		// A new interface starts from what the radio kept (persisted common settings), then from the pinned defaults.
		if ($wireless === null || $text('standard') === '') {
			foreach (self::persisted($doc, $interface) as $name => $value) {
				$values[$name] = $value;
			}
		}
		$values['standard'] = $values['standard'] === '' ? '11ng' : $values['standard'];
		$values['protmode'] = $values['protmode'] === '' ? 'off' : $values['protmode'];
		$values['channel'] = $values['channel'] === '' ? '0' : $values['channel'];
		$values['channel_width'] = $values['channel_width'] === '' ? '0' : $values['channel_width'];
		$values['mode'] = $values['mode'] === '' ? self::cloneMode($doc, $interface) : $values['mode'];
		$values['wpa_mode'] = $values['wpa_mode'] === '' ? '2' : $values['wpa_mode'];
		$values['wpa_pairwise'] = $values['wpa_pairwise'] === '' ? 'CCMP' : $values['wpa_pairwise'];
		$values['wpa_key_mgmt'] = $values['wpa_key_mgmt'] === '' ? 'WPA-PSK' : $values['wpa_key_mgmt'];
		$values['wpa_eap_client_mode'] = $values['wpa_eap_client_mode'] === '' ? 'PEAP' : $values['wpa_eap_client_mode'];
		$values['wpa_eap_inner_auth'] = $values['wpa_eap_inner_auth'] === '' ? 'MSCHAPV2' : $values['wpa_eap_inner_auth'];
		$values['wpa_group_rekey'] = $values['wpa_group_rekey'] === '' ? '60' : $values['wpa_group_rekey'];
		$values['wpa_gmk_rekey'] = $values['wpa_gmk_rekey'] === '' ? '3600' : $values['wpa_gmk_rekey'];
		$values['puremode'] = self::has($wireless, 'puren/enable') ? '11n' : (self::has($wireless, 'pureg/enable') ? '11g' : 'any');
		foreach (['apbridge' => 'apbridge_enable', 'wme' => 'wme_enable', 'hidessid' => 'hidessid_enable'] as $element => $name) {
			$values[$name] = self::has($wireless, "$element/enable");
		}
		$values['turbo'] = self::has($wireless, 'turbo/enable');
		$values['wpa_enable'] = self::has($wireless, 'wpa/enable');
		$values['wpa_strict_rekey'] = self::has($wireless, 'wpa/wpa_strict_rekey');
		$values['rsn_preauth'] = self::has($wireless, 'wpa/rsn_preauth');
		$values['ieee8021x'] = self::has($wireless, 'wpa/ieee8021x/enable');
		$values['debug_mode'] = self::text($wireless, 'wpa/debug_mode');
		$values['persistcommonwireless'] = self::persistent($doc, $interface);
		return $values;
	}

	/**
	 * Check operator input; the result holds the values to store. Everything is validated before the first write.
	 * @param array<string,mixed> $values editor values, secrets empty to keep
	 * @param array<string,mixed> $stored effective() of the interface
	 * @param ?array{standards:list<string>,channels:array<string,string>,widths:array<string,array<string,list<string>>>} $radio capabilities of the radio, null when unknown
	 * @param ?array{domains:array<string,string>,countries:array<string,array{name:string,domain:string}>} $regulatory
	 */
	public static function validate(DOMDocument $doc, array $values, array $stored, ?array $radio = null, ?array $regulatory = null): array {
		$text = static fn(string $name): string => trim((string)($values[$name] ?? ''));
		$on = static fn(string $name): bool => ($values[$name] ?? false) === true;
		$out = [];
		foreach (array_merge(self::TEXTS, self::WPA_TEXTS) as $name) {
			$out[$name] = $text($name);
		}
		$out['mode'] = self::choice($out['mode'], array_keys(self::MODES), 'mode', 'Choose the mode of this wireless network.');
		$out['standard'] = self::choice($out['standard'] === '' ? '11ng' : $out['standard'], self::STANDARDS, 'standard', 'Choose a wireless standard.');
		if ($radio !== null && $radio['standards'] !== [] && $out['standard'] !== 'auto' && !in_array($out['standard'], $radio['standards'], true)) {
			throw new InvalidField('standard', 'This radio does not support the selected standard.');
		}
		$out['protmode'] = self::choice($out['protmode'] === '' ? 'off' : $out['protmode'], array_keys(self::PROTECTION), 'protmode', 'Invalid option chosen for OFDM Protection Mode');
		$ssid = $values['ssid'] ?? '';
		if (!is_string($ssid) || strlen($ssid) > 32 || preg_match('/[\x00-\x1f\x7f]/', $ssid) === 1) {
			throw new InvalidField('ssid', 'The SSID must be one line of at most 32 bytes.');
		}
		$out['ssid'] = $ssid;
		if ($out['mode'] === 'hostap' && $ssid === '') {
			throw new InvalidField('ssid', 'An SSID must be specified in Access Point mode.');
		}
		$out['channel'] = $out['channel'] === '' ? '0' : $out['channel'];
		if (preg_match('/\A(?:0|[1-9][0-9]{0,2})\z/', $out['channel']) !== 1 || (int)$out['channel'] > 255) {
			throw new InvalidField('channel', 'Invalid channel specified.');
		}
		if ($out['mode'] === 'hostap' && $out['channel'] === '0') {
			throw new InvalidField('channel', 'A specific channel, not auto, must be selected for Access Point mode.');
		}
		if (str_contains($out['standard'], '11a') || str_contains($out['standard'], '11na')) {
			if ($out['channel'] !== '0' && (int)$out['channel'] < 15) {
				throw new InvalidField('channel', 'Channel selected is not valid for 802.11a or 802.11na.');
			}
		}
		if (in_array($out['standard'], ['11b', '11g'], true) && (int)$out['channel'] > 14) {
			throw new InvalidField('channel', 'Channel selected is not valid for 802.11b or 802.11g.');
		}
		if ($radio !== null && $radio['channels'] !== [] && $out['channel'] !== '0' && !isset($radio['channels'][$out['channel']])) {
			throw new InvalidField('channel', 'Channel selected is not available on this radio.');
		}
		$out['channel_width'] = $out['channel_width'] === '' ? '0' : $out['channel_width'];
		if ($out['channel_width'] !== '0' && preg_match('/\Av?ht\/[0-9]{2,3}(?:[+-]|\+[0-9]{2,3})?\z/', $out['channel_width']) !== 1) {
			throw new InvalidField('channel_width', 'Invalid channel width.');
		}
		$wme = $on('wme_enable');
		if (!str_contains($out['standard'], '11n')) {
			if ($out['channel_width'] !== '0') {
				throw new InvalidField('channel_width', 'Channel width selection is only supported by 802.11n standards.');
			}
		} else {
			if (!$wme) {
				throw new InvalidField('wme_enable', '802.11n standards require enabling WME.');
			}
			$allowed = $radio['widths'][$out['standard']][$out['channel']] ?? [];
			if ($out['channel_width'] !== '0' && $out['channel'] !== '0' && $allowed !== [] && !in_array($out['channel_width'], $allowed, true)) {
				throw new InvalidField('channel_width', 'The selected channel width is not available on this channel.');
			}
		}
		if ($out['distance'] !== '' && preg_match('/\A[0-9]{1,6}\z/', $out['distance']) !== 1) {
			throw new InvalidField('distance', 'Distance must be an integer.');
		}
		foreach (['diversity' => ['0', '1'], 'txantenna' => ['0', '1', '2'], 'rxantenna' => ['0', '1', '2']] as $name => $allowed) {
			if ($out[$name] !== '' && !in_array($out[$name], $allowed, true)) {
				throw new InvalidField($name, 'Choose one of the listed antenna settings.');
			}
		}
		$out['reglocation'] = self::choice($out['reglocation'], array_keys(self::LOCATIONS), 'reglocation', 'Choose the location from the list.');
		if ($out['regdomain'] !== '' && ($regulatory !== null ? !isset($regulatory['domains'][$out['regdomain']]) : preg_match('/\A[A-Za-z0-9_-]{1,32}\z/', $out['regdomain']) !== 1)) {
			throw new InvalidField('regdomain', 'Choose a regulatory domain from the list.');
		}
		if ($out['regcountry'] !== '' && ($regulatory !== null ? !isset($regulatory['countries'][$out['regcountry']]) : preg_match('/\A(?:[A-Z]{2}|DEBUG)\z/', $out['regcountry']) !== 1)) {
			throw new InvalidField('regcountry', 'Choose a country from the list.');
		}
		// The pinned save: a chosen country decides the domain.
		if ($out['regdomain'] !== '' && $out['regcountry'] !== '' && $regulatory !== null && ($regulatory['countries'][$out['regcountry']]['domain'] ?? '') !== '') {
			$out['regdomain'] = $regulatory['countries'][$out['regcountry']]['domain'];
		}
		$out['puremode'] = self::choice($text('puremode') === '' ? 'any' : $text('puremode'), array_keys(self::PURE), 'puremode', 'Choose the minimum wireless standard.');
		foreach (['apbridge_enable', 'hidessid_enable', 'wpa_enable', 'wpa_strict_rekey', 'ieee8021x', 'rsn_preauth', 'persistcommonwireless'] as $flag) {
			$out[$flag] = $on($flag);
		}
		$out['wme_enable'] = $wme;
		$out['wpa_mode'] = self::choice($out['wpa_mode'] === '' ? '2' : $out['wpa_mode'], array_keys(self::WPA_MODES), 'wpa_mode', 'Choose the WPA mode.');
		$out['wpa_pairwise'] = self::choice($out['wpa_pairwise'] === '' ? 'CCMP' : $out['wpa_pairwise'], array_keys(self::PAIRWISE), 'wpa_pairwise', 'Choose the WPA pairwise cipher.');
		$out['wpa_key_mgmt'] = self::choice($out['wpa_key_mgmt'] === '' ? 'WPA-PSK' : $out['wpa_key_mgmt'], array_keys(self::KEY_MANAGEMENT), 'wpa_key_mgmt', 'Choose the WPA key management mode.');
		$out['wpa_eap_client_mode'] = self::choice($out['wpa_eap_client_mode'] === '' ? 'PEAP' : $out['wpa_eap_client_mode'], array_keys(self::EAP_MODES), 'wpa_eap_client_mode', 'Choose the EAP client mode.');
		$out['wpa_eap_inner_auth'] = self::choice($out['wpa_eap_inner_auth'] === '' ? 'MSCHAPV2' : $out['wpa_eap_inner_auth'], array_keys(self::INNER_AUTH), 'wpa_eap_inner_auth', 'Choose the inner authentication method.');
		$group = $out['wpa_group_rekey'] === '' ? '60' : $out['wpa_group_rekey'];
		$master = $out['wpa_gmk_rekey'] === '' ? '3600' : $out['wpa_gmk_rekey'];
		if (preg_match('/\A[1-9][0-9]{0,3}\z/', $group) !== 1) {
			throw new InvalidField('wpa_group_rekey', 'Key Rotation must be an integer between 1 and 9999.');
		}
		if (preg_match('/\A[1-9][0-9]{0,3}\z/', $master) !== 1) {
			throw new InvalidField('wpa_gmk_rekey', 'Master Key Regeneration must be an integer between 1 and 9999.');
		}
		if ((int)$group > (int)$master) {
			throw new InvalidField('wpa_gmk_rekey', 'Master Key Regeneration must be greater than Key Rotation.');
		}
		[$out['wpa_group_rekey'], $out['wpa_gmk_rekey']] = [$group, $master];
		foreach (['', '2'] as $suffix) {
			$address = $out["auth_server_addr$suffix"];
			if ($address !== '' && !self::host($address)) {
				throw new InvalidField("auth_server_addr$suffix", $suffix === '' ? 'The authentication server must be an IP address or hostname.'
					: 'The secondary authentication server must be an IP address or hostname.');
			}
			$port = $out["auth_server_port$suffix"];
			if ($port !== '' && (preg_match('/\A[1-9][0-9]{0,4}\z/', $port) !== 1 || (int)$port > 65535)) {
				throw new InvalidField("auth_server_port$suffix", $suffix === '' ? 'The authentication server port must be a valid port number (1-65535).'
					: 'The secondary authentication server port must be a valid port number (1-65535).');
			}
		}
		$out['secrets'] = [];
		foreach (self::SECRETS as $name => [$path]) {
			$value = (string)($values[$name] ?? '');
			if (preg_match('/[\x00-\x1f\x7f]/', $value) === 1 || strlen($value) > 128) {
				throw new InvalidField($name, 'Enter one line of at most 128 characters.');
			}
			$out['secrets'][$name] = $value !== '' ? $value : null;
		}
		$passphrase = $out['secrets']['passphrase'];
		if ($passphrase !== null && (strlen($passphrase) < 8 || strlen($passphrase) > 63 || preg_match('/\A[\x20-\x7e]+\z/', $passphrase) !== 1)) {
			throw new InvalidField('passphrase', 'The WPA passphrase must be between 8 and 63 characters long.');
		}
		if ($out['wpa_enable']) {
			if (($passphrase ?? $stored['passphrase']) === '' && str_contains($out['wpa_key_mgmt'], 'WPA-PSK')) {
				throw new InvalidField('passphrase', 'A WPA Passphrase must be specified when WPA PSK is enabled.');
			}
			if ($out['mode'] === 'bss' && str_contains($out['wpa_key_mgmt'], 'WPA-EAP') && $out['wpa_eap_client_mode'] !== 'TLS') {
				if ($out['wpa_eap_inner_id'] === '' || preg_match('/[\x00-\x1f\x7f]/', $out['wpa_eap_inner_id']) === 1) {
					throw new InvalidField('wpa_eap_inner_id', 'An Inner Authentication Identity must be specified when PEAP/TTLS authentication method is selected.');
				}
				if (($out['secrets']['wpa_eap_inner_password'] ?? $stored['wpa_eap_inner_password']) === '') {
					throw new InvalidField('wpa_eap_inner_password', 'An Inner Authentication Passphrase must be specified when PEAP/TTLS authentication method is selected.');
				}
			}
			if ($out['mode'] === 'bss' && str_contains($out['wpa_key_mgmt'], 'WPA-EAP')) {
				if (Pki::record($doc, 'ca', $out['wpa_eap_ca']) === null) {
					throw new InvalidField('wpa_eap_ca', 'Choose the certificate authority that signed the server certificate.');
				}
				if ($out['wpa_eap_client_mode'] !== 'PEAP' && Pki::record($doc, 'cert', $out['wpa_eap_cert']) === null) {
					throw new InvalidField('wpa_eap_cert', 'Choose a client certificate for TLS/TTLS.');
				}
			}
			if ($out['mode'] === 'adhoc') {
				throw new InvalidField('wpa_enable', 'WPA is available in Infrastructure and Access Point modes.');
			}
		}
		foreach (['wpa_eap_ca', 'wpa_eap_cert'] as $name) {
			if ($out[$name] !== '' && preg_match('/\A[A-Za-z0-9._-]{1,64}\z/', $out[$name]) !== 1) {
				throw new InvalidField($name, 'Choose from the list.');
			}
		}
		return $out;
	}

	/** Store validated values on the interface element; every element this class does not own stays. */
	public static function write(DOMDocument $doc, DOMElement $interface, array $clean): void {
		$wireless = self::ensure($interface, 'wireless');
		foreach (['standard', 'mode', 'protmode', 'ssid', 'channel', 'channel_width', 'distance', 'regdomain', 'regcountry', 'reglocation'] as $name) {
			self::set($wireless, $name, $clean[$name]);
		}
		foreach (['diversity', 'txantenna', 'rxantenna'] as $name) {
			self::set($wireless, $name, $clean[$name] === '' ? null : $clean[$name]);
		}
		foreach (['hidessid' => 'hidessid_enable', 'wme' => 'wme_enable', 'apbridge' => 'apbridge_enable'] as $element => $name) {
			self::setFlag($wireless, "$element/enable", $clean[$name]);
		}
		self::setFlag($wireless, 'pureg/enable', $clean['puremode'] === '11g');
		self::setFlag($wireless, 'puren/enable', $clean['puremode'] === '11n');
		self::setFlag($wireless, 'wpa/enable', $clean['wpa_enable']);
		foreach (['wpa_mode', 'wpa_key_mgmt', 'wpa_pairwise', 'wpa_group_rekey', 'wpa_gmk_rekey', 'wpa_eap_client_mode', 'wpa_eap_inner_auth', 'wpa_eap_inner_id',
			'wpa_eap_cert', 'wpa_eap_ca', 'auth_server_addr', 'auth_server_port', 'auth_server_addr2', 'auth_server_port2'] as $name) {
			self::set($wireless, "wpa/$name", $clean[$name]);
		}
		// The RADIUS settings of a pinned file that sit directly below `wireless` move to where the editor saves them.
		foreach (['auth_server_addr', 'auth_server_port', 'auth_server_shared_secret', 'auth_server_addr2', 'auth_server_port2', 'auth_server_shared_secret2'] as $name) {
			self::set($wireless, $name, null);
		}
		foreach (['wpa_strict_rekey', 'rsn_preauth'] as $name) {
			self::setFlag($wireless, "wpa/$name", $clean[$name]);
		}
		self::setFlag($wireless, 'wpa/ieee8021x/enable', $clean['ieee8021x']);
		foreach (self::SECRETS as $name => [$path]) {
			$value = $clean['secrets'][$name];
			if ($value !== null) {
				self::set($wireless, $path, $name === 'wpa_eap_inner_password' ? base64_encode($value) : $value);
			}
		}
		self::persist($doc, $interface, $clean['persistcommonwireless']);
	}

	/** The mode of the clone this interface is assigned to (the pinned page shows the clone's mode). */
	private static function cloneMode(DOMDocument $doc, DOMElement $interface): string {
		$device = self::deviceOf($interface);
		foreach (DeviceCatalog::records($doc, new WirelessKind()) as $clone) {
			if (($clone['cloneif'] ?? '') === $device && isset(self::MODES[$clone['mode'] ?? ''])) {
				return $clone['mode'];
			}
		}
		return 'bss';
	}

	public static function deviceOf(DOMElement $interface): string {
		$override = self::text($interface, 'device');
		return $override !== '' ? $override : self::text($interface, 'if');
	}

	/** The radio a device belongs to: `ath0_wlan1` is on `ath0`. */
	public static function radioOf(string $device): string {
		$at = stripos($device, '_wlan');
		return $at === false ? $device : substr($device, 0, $at);
	}

	/** Whether an assigned interface is a wireless one: it has settings, or it is on a configured clone. */
	public static function isWireless(DOMDocument $doc, DOMElement $interface): bool {
		if (self::child($interface, 'wireless') !== null) {
			return true;
		}
		$device = self::deviceOf($interface);
		return array_any(DeviceCatalog::records($doc, new WirelessKind()), static fn(array $clone): bool => ($clone['cloneif'] ?? '') === $device);
	}

	/** @return array<string,string> the shared values the radio persisted, when the common settings are kept */
	private static function persisted(DOMDocument $doc, DOMElement $interface): array {
		$node = (new DOMXPath($doc))->query('/freesense/wireless/interfaces/' . self::tag(self::radioOf(self::deviceOf($interface))))->item(0);
		$values = [];
		if ($node instanceof DOMElement) {
			foreach (self::SHARED as $name) {
				$value = self::text($node, $name);
				if ($value !== '') {
					$values[$name] = $value;
				}
			}
		}
		return $values;
	}

	private static function persistent(DOMDocument $doc, DOMElement $interface): bool {
		return (new DOMXPath($doc))->query('/freesense/wireless/interfaces/' . self::tag(self::radioOf(self::deviceOf($interface))))->length > 0;
	}

	/** Keep (or drop) the common settings of the radio, and give them to the other interfaces on it. */
	private static function persist(DOMDocument $doc, DOMElement $interface, bool $keep): void {
		$radio = self::radioOf(self::deviceOf($interface));
		$tag = self::tag($radio);
		$path = new DOMXPath($doc);
		$section = $path->query('/freesense/wireless')->item(0);
		$stored = $path->query("/freesense/wireless/interfaces/$tag")->item(0);
		$wireless = self::child($interface, 'wireless');
		foreach ($path->query('/freesense/interfaces/*') as $other) {
			if ($other instanceof DOMElement && $other !== $interface && self::radioOf(self::deviceOf($other)) === $radio && self::child($other, 'wireless') !== null) {
				$target = self::ensure($other, 'wireless');
				foreach (self::SHARED as $name) {
					self::set($target, $name, self::text($wireless, $name) === '' ? null : self::text($wireless, $name));
				}
			}
		}
		if (!$keep) {
			$stored?->parentNode->removeChild($stored);
			return;
		}
		if (!$section instanceof DOMElement) {
			$section = $doc->documentElement->appendChild($doc->createElement('wireless'));
		}
		$container = self::ensure($section, 'interfaces');
		$stored = self::ensure($container, $tag);
		foreach (self::SHARED as $name) {
			self::set($stored, $name, self::text($wireless, $name) === '' ? null : self::text($wireless, $name));
		}
	}

	private static function tag(string $device): string {
		return preg_match('/\A[a-z][a-z0-9_]{0,31}\z/', $device) === 1 ? $device : 'none';
	}

	/** @param list<string|int> $allowed */
	private static function choice(string $value, array $allowed, string $field, string $message): string {
		if (!in_array($value, array_map('strval', $allowed), true)) {
			throw new InvalidField($field, $message);
		}
		return $value;
	}

	private static function host(string $text): bool {
		return filter_var($text, FILTER_VALIDATE_IP) !== false
			|| (strlen($text) <= 253 && preg_match('/\A(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\z/i', $text) === 1);
	}

	/** The child element at a slash separated path, or null. */
	public static function child(?DOMElement $node, string $path): ?DOMElement {
		foreach ($node === null ? [] : explode('/', $path) as $step) {
			$found = null;
			foreach ($node->childNodes as $candidate) {
				if ($candidate instanceof DOMElement && $candidate->tagName === $step) {
					$found = $candidate;
					break;
				}
			}
			if ($found === null) {
				return null;
			}
			$node = $found;
		}
		return $node;
	}

	public static function text(?DOMElement $node, string $path): string {
		return trim(self::child($node, $path)?->textContent ?? '');
	}

	/** Whether the element at a path exists: a flag is an empty element. */
	private static function has(?DOMElement $node, string $path): bool {
		return self::child($node, $path) !== null;
	}

	private static function ensure(DOMElement $parent, string $path): DOMElement {
		foreach (explode('/', $path) as $step) {
			$found = self::child($parent, $step);
			$parent = $found ?? $parent->appendChild($parent->ownerDocument->createElement($step));
		}
		return $parent;
	}

	/** Set the text at a path (creating it), or remove the element when null. */
	private static function set(DOMElement $parent, string $path, ?string $value): void {
		if ($value === null) {
			$node = self::child($parent, $path);
			$node?->parentNode->removeChild($node);
			return;
		}
		self::ensure($parent, $path)->textContent = $value;
	}

	private static function setFlag(DOMElement $parent, string $path, bool $on): void {
		if (!$on) {
			$node = self::child($parent, $path);
			$node?->parentNode->removeChild($node);
			return;
		}
		if (self::child($parent, $path) === null) {
			self::ensure($parent, $path);
		}
	}
}
