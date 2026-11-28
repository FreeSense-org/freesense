<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use DOMElement;
use FreeSense\Validation\InvalidField;

/**
 * VPN > IPsec > Advanced Settings (settings directly under `ipsec`), following the pinned ipsec_settings_form() and
 * ipsec_settings_save(): log levels per category under `logging`, flags, ports, the inverted `noshuntlaninterfaces`
 * (shown as "Auto-exclude LAN address"), `async_crypto` enabled/disabled and the extra bypass rules. Returns whether
 * charon must be restarted (the settings the pinned page restarted for); the caller applies.
 */
final class AdvancedSettingsEditor {
	public const int MAX_BYPASS_RULES = 99;
	private const array RESTART_FLAGS = ['compression', 'pkcs11support', 'enableinterfacesuse', 'unityplugin', 'acceptunencryptedmainmode'];

	/** @return array<string,mixed> */
	public static function values(DOMDocument $document): array {
		$ipsec = new IpsecSection($document);
		$t = static fn(string $k): string => $ipsec->text($k);
		$rules = [];
		foreach (is_array($ipsec->settings['bypassrules']['rule'] ?? null) ? $ipsec->settings['bypassrules']['rule'] : [] as $rule) {
			if (is_array($rule)) {
				$rules[] = ['source' => IpsecSection::str($rule, 'source'), 'srcmask' => IpsecSection::str($rule, 'srcmask'),
					'destination' => IpsecSection::str($rule, 'destination'), 'dstmask' => IpsecSection::str($rule, 'dstmask')];
			}
		}
		$values = [
			'uniqueids' => $t('uniqueids') ?: 'replace', 'filtermode' => $t('filtermode') ?: 'enc', 'port' => $t('port'), 'port_nat_t' => $t('port_nat_t'),
			'dns_interval' => $t('dns-interval'), 'enableinterfacesuse' => $ipsec->has('enableinterfacesuse'),
			'makebeforebreak' => $ipsec->has('makebeforebreak'), 'maxexchange' => $t('maxexchange'),
			'ikev2_retransmit_enable' => ($t('ikev2_retransmit_tries') . $t('ikev2_retransmit_timeout') . $t('ikev2_retransmit_base')
				. $t('ikev2_retransmit_jitter') . $t('ikev2_retransmit_limit')) !== '',
			'compression' => $ipsec->has('compression'), 'async_crypto' => $t('async_crypto') === 'enabled',
			'strictcrlpolicy' => $ipsec->has('strictcrlpolicy'), 'pkcs11support' => $ipsec->has('pkcs11support'), 'unityplugin' => $ipsec->has('unityplugin'),
			'acceptunencryptedmainmode' => $ipsec->has('acceptunencryptedmainmode'), 'autoexcludelanaddress' => !$ipsec->has('noshuntlaninterfaces'),
			'ipsecbypass' => $ipsec->has('ipsecbypass'), 'bypassrules' => $rules,
			'logging' => (new StrongswanConfWriter())->logLevels($ipsec),
		];
		foreach (['tries', 'timeout', 'base', 'jitter', 'limit'] as $k) {
			$values['ikev2_retransmit_' . $k] = $t('ikev2_retransmit_' . $k);
		}
		return $values;
	}

	/** @param array<string,mixed> $v @return bool whether charon needs a restart */
	public static function save(DOMDocument $document, array $v): bool {
		$s = static fn(string $k): string => is_string($v[$k] ?? null) ? trim($v[$k]) : '';
		$b = static fn(string $k): bool => ($v[$k] ?? false) === true;
		$ipsec = new IpsecSection($document);
		$logging = is_array($v['logging'] ?? null) ? $v['logging'] : [];
		foreach (Catalog::LOG_CATEGORIES as $category => $label) {
			if (!array_key_exists((string)($logging[$category] ?? ''), Catalog::LOG_LEVELS)) {
				throw new InvalidField('logging', sprintf('A valid value must be specified for %s debug.', $label));
			}
		}
		$max = $s('maxexchange');
		if ($max !== '' && (!ctype_digit($max) || (int)$max < 3 || (int)$max > 64)) {
			throw new InvalidField('maxexchange', 'The number of IKEv1 phase 2 exchanges must be between 3 and 64.');
		}
		$interval = $s('dns_interval');
		if ($interval !== '' && (!ctype_digit($interval) || (int)$interval < 1)) {
			throw new InvalidField('dns_interval', 'The FQDN Endpoints Resolve Interval must be more than 0.');
		}
		if (!array_key_exists($s('uniqueids'), Catalog::UNIQUE_IDS)) {
			throw new InvalidField('uniqueids', 'A valid Unique IDs setting must be selected.');
		}
		if (!array_key_exists($s('filtermode'), Catalog::FILTER_MODES)) {
			throw new InvalidField('filtermode', 'A valid IPsec Filter Mode must be selected.');
		}
		$retransmit = $b('ikev2_retransmit_enable');
		$retry = [];
		foreach (['tries' => ['IKEv2 Retransmit Tries', true], 'timeout' => ['IKEv2 Retransmit Timeout', false], 'base' => ['IKEv2 Retransmit Base', false],
			'jitter' => ['IKEv2 Retransmit Jitter', true], 'limit' => ['IKEv2 Retransmit Limit', true]] as $k => [$label, $int]) {
			$value = $retransmit ? $s('ikev2_retransmit_' . $k) : '';
			if ($value !== '' && ($int ? !ctype_digit($value) : !is_numeric($value))) {
				throw new InvalidField('ikev2_retransmit_' . $k, ($int ? 'An integer' : 'A number') . ' must be specified for ' . $label . '.');
			}
			$retry[$k] = $value;
		}
		$rules = [];
		if ($b('ipsecbypass')) {
			$list = is_array($v['bypassrules'] ?? null) ? $v['bypassrules'] : [];
			if (count($list) > self::MAX_BYPASS_RULES) {
				throw new InvalidField('bypassrules', 'Too many IPsec bypass rules.');
			}
			foreach ($list as $rule) {
				$rule = is_array($rule) ? $rule : [];
				$get = static fn(string $k): string => is_string($rule[$k] ?? null) ? trim($rule[$k]) : '';
				$source = $get('source') . '/' . $get('srcmask');
				$destination = $get('destination') . '/' . $get('dstmask');
				if (!Selectors::isSubnet($source)) {
					throw new InvalidField('bypassrules', sprintf('%s is not valid source IP address for IPsec bypass rule', $source));
				}
				if (!Selectors::isSubnet($destination)) {
					throw new InvalidField('bypassrules', sprintf('%s is not valid destination IP address for IPsec bypass rule', $destination));
				}
				if (str_contains($source, ':') !== str_contains($destination, ':')) {
					throw new InvalidField('bypassrules', 'IPsec bypass source and destination addresses must belong to the same address family.');
				}
				$rules[] = [['source', $get('source')], ['srcmask', $get('srcmask')], ['destination', $get('destination')], ['dstmask', $get('dstmask')]];
			}
		}
		foreach (['port' => 'The IKE port number is invalid.', 'port_nat_t' => 'The NAT-T port number is invalid.'] as $field => $message) {
			$port = $s($field);
			if ($port !== '' && (!ctype_digit($port) || (int)$port < 1 || (int)$port > 65535)) {
				throw new InvalidField($field, $message);
			}
		}
		if ($s('port') !== '' && $s('port') === $s('port_nat_t')) {
			throw new InvalidField('port_nat_t', 'IKE and NAT-T port numbers must be different.');
		}
		if (!$b('pkcs11support') && $ipsec->has('pkcs11support')) {
			foreach ($ipsec->phase1() as $p1) {
				if (IpsecSection::str($p1, 'authentication_method') === 'pkcs11' && !IpsecSection::flag($p1, 'disabled')) {
					throw new InvalidField('pkcs11support', 'Unable to disable PKCS#11 support, already in use for Phase 1 authentication.');
				}
			}
		}
		$restart = false;
		foreach (self::RESTART_FLAGS as $flag) {
			if ($b($flag) !== $ipsec->has($flag)) {
				$restart = true;
			}
		}
		if ($max !== $ipsec->text('maxexchange')) {
			$restart = true;
		}
		$section = IpsecDom::section($document);
		$logNode = IpsecDom::child($section, 'logging');
		if (!$logNode instanceof DOMElement) {
			$logNode = $section->appendChild($document->createElement('logging'));
		}
		foreach (array_keys(Catalog::LOG_CATEGORIES) as $category) {
			IpsecDom::set($logNode, $category, (string)$logging[$category]);
		}
		foreach (['compression', 'pkcs11support', 'enableinterfacesuse', 'unityplugin', 'strictcrlpolicy', 'makebeforebreak', 'ipsecbypass', 'acceptunencryptedmainmode'] as $flag) {
			IpsecDom::set($section, $flag, $b($flag));
		}
		IpsecDom::set($section, 'noshuntlaninterfaces', !$b('autoexcludelanaddress'));
		IpsecDom::set($section, 'async_crypto', $b('async_crypto') ? 'enabled' : 'disabled');
		IpsecDom::set($section, 'maxexchange', $max !== '' ? (string)(int)$max : null);
		IpsecDom::set($section, 'dns-interval', $interval !== '' ? (string)(int)$interval : null);
		IpsecDom::set($section, 'uniqueids', $s('uniqueids'));
		IpsecDom::set($section, 'filtermode', $s('filtermode'));
		foreach ($retry as $k => $value) {
			IpsecDom::set($section, 'ikev2_retransmit_' . $k, $value !== '' ? $value : null);
		}
		$bypass = IpsecDom::child($section, 'bypassrules');
		if ($rules === []) {
			IpsecDom::set($section, 'bypassrules', null);
		} else {
			if (!$bypass instanceof DOMElement) {
				$bypass = $section->appendChild($document->createElement('bypassrules'));
			}
			IpsecDom::rebuild($bypass, array_map(static fn(array $rule): array => ['rule', $rule], $rules), ['rule']);
		}
		IpsecDom::set($section, 'port_nat_t', $s('port_nat_t') !== '' ? $s('port_nat_t') : null);
		IpsecDom::set($section, 'port', $s('port') !== '' ? $s('port') : null);
		return $restart;
	}
}
