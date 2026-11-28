<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * strongswan.conf (charon settings, logging, plugins, mobile client attributes and EAP-RADIUS servers) from the stored
 * settings, following the pinned ipsec_setup_strongswan(). Pure: the text can hold the RADIUS shared secret, so the
 * caller writes it as a private file.
 */
final readonly class StrongswanConfWriter {
	public const string XAUTH_SCRIPT = '/usr/local/libexec/freesense-ipsec-xauth';

	public function __construct(private string $baseDirectory = '/var/etc/ipsec') {}

	/** @return array<int|string,mixed> */
	public function tree(DOMDocument $document, IpsecSection $ipsec, GatewayScan $scan, IpsecHost $host): array {
		$conf = ['# Automatically generated config file - DO NOT MODIFY. Changes will be overwritten.'];
		$conf['starter'] = ['load_warning' => 'no'];
		$charon = ['# number of worker threads in charon', 'threads' => '16', 'ikesa_table_size' => '32', 'ikesa_table_segments' => '4',
			'init_limit_half_open' => '1000', 'install_routes' => 'no', 'load_modular' => 'yes', 'ignore_acquire_ts' => 'yes'];
		if ($scan->aggressivePsk) {
			$charon['i_dont_care_about_security_and_use_aggressive_mode_psk'] = 'yes';
		}
		if ($ipsec->has('acceptunencryptedmainmode')) {
			$charon['accept_unencrypted_mainmode_messages'] = 'yes';
		}
		if ($ipsec->text('maxexchange') !== '') {
			$charon['max_ikev1_exchanges'] = $ipsec->text('maxexchange');
		}
		$unity = $ipsec->has('unityplugin') ? 'yes' : 'no';
		$charon['cisco_unity'] = $unity;
		if ($ipsec->has('enableinterfacesuse') && $scan->devices !== []) {
			$charon['interfaces_use'] = implode(',', $scan->devices);
		}
		if ($ipsec->has('makebeforebreak')) {
			$charon['make_before_break'] = 'yes';
		}
		foreach (['port' => 'port', 'port_nat_t' => 'port_nat_t', 'ikev2_retransmit_tries' => 'retransmit_tries',
			'ikev2_retransmit_timeout' => 'retransmit_timeout', 'ikev2_retransmit_base' => 'retransmit_base',
			'ikev2_retransmit_jitter' => 'retransmit_jitter', 'ikev2_retransmit_limit' => 'retransmit_limit'] as $stored => $key) {
			if ($ipsec->text($stored) !== '' && $ipsec->text($stored) !== '0') {
				$charon[$key] = $ipsec->text($stored);
			}
		}
		$charon['syslog'] = ['identifier' => 'charon',
			'# log everything under daemon since it ends up in the same place regardless with our syslog.conf',
			'daemon' => ['ike_name' => 'yes'] + $this->logLevels($ipsec),
			'# disable logging under auth so logs aren\'t duplicated',
			'auth' => ['default' => '-1']];
		$plugins = ['# Load defaults', 'include ' . $this->baseDirectory . '/strongswan.d/charon/*.conf',
			'unity' => ['load' => $unity], 'curve25519' => ['load' => 'yes']];
		if ($ipsec->has('pkcs11support')) {
			$plugins['pkcs11'] = ['load' => 'yes', 'modules' => ['opensc' => ['load_certs' => 'yes', 'path' => '/usr/local/lib/opensc-pkcs11.so']]];
		}
		$client = $ipsec->client();
		$sources = IpsecSection::str($client, 'user_source');
		$radius = [];
		$last = null;
		foreach (explode(',', $sources) as $source) {
			$server = self::authServer($document, $source);
			$last = $server ?? $last;
			if ($server !== null && ($server['type'] ?? '') === 'radius') {
				$name = strtolower((string)preg_replace('/[\s\.]+/', '_', $source));
				$radius[$name] = ['address' => $server['host'] ?? '', 'secret' => '"' . ($server['radius_secret'] ?? '') . '"',
					'auth_port' => ($server['radius_auth_port'] ?? '') !== '' ? $server['radius_auth_port'] : '1812',
					'acct_port' => ($server['radius_acct_port'] ?? '') !== '' ? $server['radius_acct_port'] : '1813'];
			}
		}
		if ($radius !== [] && $scan->mobileAuth === 'eap-radius') {
			$eap = ['load' => '2', 'class_group' => 'yes', 'eap_start' => 'no'];
			if ($last !== null && isset($last['radius_acct_port']) && IpsecSection::str($client, 'radiusaccounting') === 'enabled') {
				$eap += ['accounting' => 'yes', 'accounting_close_on_timeout' => 'no', 'accounting_requires_vip' => 'yes'];
			}
			foreach (['radius_retransmit_base' => 'retransmit_base', 'radius_retransmit_timeout' => 'retransmit_timeout',
				'radius_retransmit_tries' => 'retransmit_tries', 'radius_sockets' => 'sockets'] as $stored => $key) {
				if (IpsecSection::str($client, $stored) !== '' && IpsecSection::str($client, $stored) !== '0') {
					$eap[$key] = IpsecSection::str($client, $stored);
				}
			}
			$eap['servers'] = $radius;
			$plugins['eap-radius'] = $eap;
		}
		if ($ipsec->clientEnabled()) {
			if ($sources !== 'none') {
				$names = array_map(static fn(string $s): string => $s === 'system' ? 'Local Database' : $s, array_values(array_filter(explode(',', $sources))));
				$plugins['xauth-generic'] = ['script' => self::XAUTH_SCRIPT, 'authcfg' => implode(',', $names)];
			}
			$plugins['attr'] = $this->attributes($ipsec, $client, $host);
		}
		$charon['plugins'] = $plugins;
		$conf['charon'] = $charon;
		return $conf;
	}

	/** @return array<string,string> every log category with its level (stored, else 2 for ike/chd/cfg and 1 otherwise) */
	public function logLevels(IpsecSection $ipsec): array {
		$stored = is_array($ipsec->settings['logging'] ?? null) ? $ipsec->settings['logging'] : [];
		$levels = [];
		foreach (array_keys(Catalog::LOG_CATEGORIES) as $category) {
			$value = is_string($stored[$category] ?? null) ? $stored[$category] : '';
			$value = $value !== '' ? $value : (in_array($category, ['ike', 'chd', 'cfg'], true) ? '2' : '1');
			if (array_key_exists($value, Catalog::LOG_LEVELS)) {
				$levels[$category] = $value;
			}
		}
		return $levels;
	}

	/** @param array<string,mixed> $client @return array<int|string,string> */
	private function attributes(IpsecSection $ipsec, array $client, IpsecHost $host): array {
		$attr = [];
		$dns = array_values(array_filter(array_map(static fn(int $i): string => IpsecSection::str($client, 'dns_server' . $i), [1, 2, 3, 4])));
		if ($dns !== []) {
			$attr['dns'] = implode(',', $dns);
		}
		$wins = array_values(array_filter(array_map(static fn(int $i): string => IpsecSection::str($client, 'wins_server' . $i), [1, 2])));
		if ($wins !== []) {
			$attr['nbns'] = implode(',', $wins);
		}
		$networks = [];
		if (IpsecSection::flag($client, 'net_list')) {
			foreach ($ipsec->phase2() as $p2) {
				if (IpsecSection::flag($p2, 'disabled') || !IpsecSection::flag($p2, 'mobile')) {
					continue;
				}
				$net = Selectors::cidr(is_array($p2['localid'] ?? null) ? $p2['localid'] : [], true, IpsecSection::str($p2, 'mode'), $host);
				if (Selectors::isSubnet($net)) {
					$networks[] = $net;
				}
			}
		}
		if ($networks !== []) {
			$attr['subnet'] = implode(',', $networks);
			$attr['split-include'] = implode(',', $networks);
		}
		$domain = IpsecSection::str($client, 'dns_domain');
		$split = IpsecSection::str($client, 'dns_split');
		if ($domain !== '') {
			$attr[] = '# Search domain and default domain';
			$attr['28674'] = $domain;
			if ($split !== '') {
				$attr['28675'] = $domain;
			}
		}
		if ($split !== '') {
			$attr[] = '# Split DNS (UNITY_SPLITDNS_NAME)';
			$attr['28675'] = $split;
			$attr[] = '# Split DNS (INTERNAL_DNS_DOMAIN, RFC 8598)';
			$attr['25'] = str_replace(' ', ',', $split);
		}
		$banner = IpsecSection::str($client, 'login_banner');
		if ($banner !== '' && preg_match('/[\x00-\x1f\x7f{}"\\\\]/', $banner) !== 1) {
			$attr[] = '# Login Banner';
			$attr['28672'] = $banner;
		}
		if (IpsecSection::flag($client, 'save_passwd')) {
			$attr[] = '# Save Xauth Password';
			$attr['28673'] = '1';
		}
		if (IpsecSection::str($client, 'pfs_group') !== '' && IpsecSection::str($client, 'pfs_group') !== '0') {
			$attr[] = '# Phase2 PFS Group';
			$attr['28679'] = IpsecSection::str($client, 'pfs_group');
		}
		return $attr;
	}

	/** @return array<string,string>|null the named authentication server (system/authserver) as flat fields */
	public static function authServer(DOMDocument $document, string $name): ?array {
		if ($name === '') {
			return null;
		}
		$xpath = new DOMXPath($document);
		foreach ($xpath->query('/*/system/authserver') ?: [] as $node) {
			if ($node instanceof DOMElement && trim($xpath->evaluate('string(name)', $node)) === $name) {
				$fields = [];
				foreach ($node->childNodes as $child) {
					if ($child instanceof DOMElement) {
						$fields[$child->tagName] = trim($child->textContent);
					}
				}
				return $fields;
			}
		}
		return null;
	}
}
