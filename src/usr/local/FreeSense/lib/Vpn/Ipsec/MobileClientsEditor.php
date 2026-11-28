<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * VPN > IPsec > Mobile Clients (`ipsec/client`), following the pinned ipsec_mobile_form() and ipsec_mobile_save():
 * the same checkbox-enables-value pairs, checks and stored values (`radiusaccounting` enabled/disabled, `group_source`,
 * comma-joined `user_source` and `auth_groups`, flags for enable, net_list, save_passwd, radius_ip_priority_enable).
 */
final class MobileClientsEditor {
	public const array MANAGED = ['enable', 'radiusaccounting', 'user_source', 'group_source', 'auth_groups', 'pool_address', 'pool_netbits',
		'radius_ip_priority_enable', 'pool_address_v6', 'pool_netbits_v6', 'radius_retransmit_base', 'radius_retransmit_timeout',
		'radius_retransmit_tries', 'radius_sockets', 'net_list', 'save_passwd', 'dns_domain', 'dns_split', 'dns_server1', 'dns_server2',
		'dns_server3', 'dns_server4', 'wins_server1', 'wins_server2', 'pfs_group', 'login_banner'];

	/** @return array<string,string> user source choices: stored name => label */
	public static function userSources(DOMDocument $document): array {
		$list = [];
		$xpath = new DOMXPath($document);
		foreach ($xpath->query('/*/system/authserver') ?: [] as $node) {
			$name = trim($xpath->evaluate('string(name)', $node));
			if ($name !== '') {
				$list[$name] = $name;
			}
		}
		return $list + ['Local Database' => 'Local Database'];
	}

	/** Groups with the IPsec dial-in or all-pages privilege (ipsec_mobile_auth_groups()). @return array<string,string> */
	public static function authGroups(DOMDocument $document): array {
		$list = [];
		$xpath = new DOMXPath($document);
		foreach ($xpath->query('/*/system/group') ?: [] as $group) {
			$privileges = array_map(static fn($n): string => trim($n->textContent), iterator_to_array($xpath->query('priv', $group) ?: []));
			if (array_intersect($privileges, ['page-all', 'user-ipsec-xauth-dialin']) === []) {
				continue;
			}
			$name = trim($xpath->evaluate('string(name)', $group));
			$descr = trim($xpath->evaluate('string(description)', $group));
			$list[$name] = $descr !== '' ? $descr . ' (' . $name . ')' : $name;
		}
		return $list;
	}

	/** The form values (secrets: none on this tab). @return array<string,mixed> */
	public static function values(DOMDocument $document): array {
		$c = (new IpsecSection($document))->client();
		$t = static fn(string $k): string => IpsecSection::str($c, $k);
		$sources = array_values(array_filter(array_map(static fn(string $s): string => $s === 'system' ? 'Local Database' : $s, explode(',', $t('user_source')))));
		return [
			'enable' => IpsecSection::flag($c, 'enable'), 'user_source' => $sources,
			'group_source' => $t('group_source') === 'enabled', 'auth_groups' => array_values(array_filter(explode(',', $t('auth_groups')))),
			'radiusaccounting' => $t('radiusaccounting') === 'enabled',
			'pool_enable' => $t('pool_address') !== '' && $t('pool_netbits') !== '', 'pool_address' => $t('pool_address'), 'pool_netbits' => $t('pool_netbits') ?: '24',
			'pool_enable_v6' => $t('pool_address_v6') !== '' && $t('pool_netbits_v6') !== '', 'pool_address_v6' => $t('pool_address_v6'),
				'pool_netbits_v6' => $t('pool_netbits_v6') ?: '120',
			'radius_ip_priority_enable' => IpsecSection::flag($c, 'radius_ip_priority_enable'), 'net_list_enable' => IpsecSection::flag($c, 'net_list'),
			'dns_domain_enable' => $t('dns_domain') !== '', 'dns_domain' => $t('dns_domain'),
			'dns_split_enable' => $t('dns_split') !== '', 'dns_split' => $t('dns_split'),
			'dns_server_enable' => ($t('dns_server1') . $t('dns_server2') . $t('dns_server3') . $t('dns_server4')) !== '',
			'dns_server1' => $t('dns_server1'), 'dns_server2' => $t('dns_server2'), 'dns_server3' => $t('dns_server3'), 'dns_server4' => $t('dns_server4'),
			'save_passwd_enable' => IpsecSection::flag($c, 'save_passwd'),
			'wins_server_enable' => ($t('wins_server1') . $t('wins_server2')) !== '', 'wins_server1' => $t('wins_server1'), 'wins_server2' => $t('wins_server2'),
			'pfs_group_enable' => IpsecSection::flag($c, 'pfs_group'), 'pfs_group' => $t('pfs_group') ?: '0',
			'login_banner_enable' => $t('login_banner') !== '', 'login_banner' => $t('login_banner'),
			'radius_advanced' => ($t('radius_retransmit_base') . $t('radius_retransmit_timeout') . $t('radius_retransmit_tries') . $t('radius_sockets')) !== '',
			'radius_retransmit_base' => $t('radius_retransmit_base'), 'radius_retransmit_timeout' => $t('radius_retransmit_timeout'),
			'radius_retransmit_tries' => $t('radius_retransmit_tries'), 'radius_sockets' => $t('radius_sockets'),
		];
	}

	/** @param array<string,mixed> $v */
	public static function save(DOMDocument $document, array $v): void {
		$s = static fn(string $k): string => is_string($v[$k] ?? null) ? trim($v[$k]) : '';
		$b = static fn(string $k): bool => ($v[$k] ?? false) === true;
		$ipsec = new IpsecSection($document);
		$mobileP1 = null;
		foreach ($ipsec->phase1() as $p1) {
			if (IpsecSection::flag($p1, 'mobile')) {
				$mobileP1 = $p1;
			}
		}
		$sources = array_values(array_filter(is_array($v['user_source'] ?? null) ? $v['user_source'] : [], 'is_string'));
		if ($sources === []) {
			throw new InvalidField('user_source', 'The field User Authentication Source is required.');
		}
		if (array_diff($sources, array_keys(self::userSources($document))) !== []) {
			throw new InvalidField('user_source', 'A valid User Authentication Source must be selected.');
		}
		$groups = array_values(array_filter(is_array($v['auth_groups'] ?? null) ? $v['auth_groups'] : [], 'is_string'));
		if ($b('group_source') && array_diff($groups, array_keys(self::authGroups($document))) !== []) {
			throw new InvalidField('auth_groups', 'A valid Authentication Group must be selected.');
		}
		if ($b('pool_enable') && (!ctype_digit($s('pool_netbits')) || (int)$s('pool_netbits') > 32)) {
			throw new InvalidField('pool_netbits', "A valid mask for 'Virtual Address Pool Network' must be selected.");
		}
		if ($b('pool_enable_v6') && (!ctype_digit($s('pool_netbits_v6')) || (int)$s('pool_netbits_v6') > 128)) {
			throw new InvalidField('pool_netbits_v6', "A valid mask for 'Virtual IPv6 Address Pool Network' must be selected.");
		}
		if ($b('pfs_group_enable') && !array_key_exists($s('pfs_group'), Catalog::pfsGroups())) {
			throw new InvalidField('pfs_group', 'A valid Phase2 PFS Group must be selected.');
		}
		if ($b('pool_enable') && filter_var($s('pool_address'), FILTER_VALIDATE_IP) === false) {
			throw new InvalidField('pool_address', "A valid IP address for 'Virtual Address Pool Network' must be specified.");
		}
		if ($b('pool_enable_v6') && filter_var($s('pool_address_v6'), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
			throw new InvalidField('pool_address_v6', "A valid IPv6 address for 'Virtual IPv6 Address Pool Network' must be specified.");
		}
		$radius = $b('radius_advanced');
		foreach (['radius_retransmit_base' => ['RADIUS Retransmit Base', false], 'radius_retransmit_timeout' => ['RADIUS Retransmit Timeout', false],
			'radius_retransmit_tries' => ['RADIUS Retransmit Tries', true], 'radius_sockets' => ['RADIUS Sockets', true]] as $field => [$label, $int]) {
			$value = $radius ? $s($field) : '';
			if ($value !== '' && ($int ? !ctype_digit($value) : !is_numeric($value))) {
				throw new InvalidField($field, 'An integer must be specified for ' . $label . '.');
			}
		}
		if ($b('dns_domain_enable') && !TextFormat::DnsDomain->accepts($s('dns_domain'))) {
			throw new InvalidField('dns_domain', "A valid value for 'DNS Default Domain' must be specified.");
		}
		$split = (string)preg_replace('/\s+/', ' ', $s('dns_split'));
		if ($b('dns_split_enable') && $split !== '') {
			foreach (explode(' ', $split) as $domain) {
				if (!TextFormat::DnsDomain->accepts($domain)) {
					throw new InvalidField('dns_split', 'A valid split DNS domain list must be specified.');
				}
			}
		}
		if ($b('dns_server_enable')) {
			if (($s('dns_server1') . $s('dns_server2') . $s('dns_server3') . $s('dns_server4')) === '') {
				throw new InvalidField('dns_server1', 'At least one DNS server must be specified to enable the DNS Server option.');
			}
			foreach ([1, 2, 3, 4] as $i) {
				$dns = $s('dns_server' . $i);
				if ($dns !== '' && (filter_var($dns, FILTER_VALIDATE_IP) === false || stripos($dns, '::ffff:') === 0)) {
					throw new InvalidField('dns_server' . $i, "A valid IP address for 'DNS Server #$i' must be specified.");
				}
			}
		}
		if ($b('wins_server_enable')) {
			if (($s('wins_server1') . $s('wins_server2')) === '') {
				throw new InvalidField('wins_server1', 'At least one WINS server must be specified to enable the DNS Server option.');
			}
			foreach ([1, 2] as $i) {
				if ($s('wins_server' . $i) !== '' && filter_var($s('wins_server' . $i), FILTER_VALIDATE_IP) === false) {
					throw new InvalidField('wins_server' . $i, "A valid IP address for 'WINS Server #$i' must be specified.");
				}
			}
		}
		if ($b('login_banner_enable')) {
			if ($s('login_banner') === '') {
				throw new InvalidField('login_banner', "A valid value for 'Login Banner' must be specified.");
			}
			if (preg_match('/[\x00-\x1f\x7f{}"\\\\]/', $s('login_banner')) === 1) {
				throw new InvalidField('login_banner', 'The Login Banner must be one line without braces, quotes or backslashes.');
			}
		}
		$eapRadius = $mobileP1 !== null && IpsecSection::str($mobileP1, 'authentication_method') === 'eap-radius';
		if ($eapRadius) {
			foreach ($sources as $source) {
				if ((StrongswanConfWriter::authServer($document, $source)['type'] ?? '') !== 'radius') {
					throw new InvalidField('user_source', 'Only valid RADIUS servers may be selected as a user source when using EAP-RADIUS for authentication on the Mobile IPsec VPN.');
				}
			}
		}
		if ($b('radius_ip_priority_enable') && !$eapRadius) {
			throw new InvalidField('radius_ip_priority_enable', 'RADIUS IP may only take priority when using EAP-RADIUS for authentication on the Mobile IPsec VPN.');
		}
		$section = IpsecDom::section($document);
		$client = IpsecDom::child($section, 'client');
		if (!$client instanceof DOMElement) {
			$client = $section->insertBefore($document->createElement('client'), $section->firstChild);
		}
		$opt = static fn(bool $on, string $value): ?string => $on && $value !== '' ? $value : null;
		$dns = $b('dns_server_enable');
		$wins = $b('wins_server_enable');
		$pairs = [
			['enable', $b('enable')], ['radiusaccounting', $b('radiusaccounting') ? 'enabled' : 'disabled'], ['user_source', implode(',', $sources)],
			['group_source', $b('group_source') && $groups !== [] ? 'enabled' : null], ['auth_groups', $b('group_source') && $groups !== [] ? implode(',', $groups) : null],
			['pool_address', $opt($b('pool_enable'), $s('pool_address'))], ['pool_netbits', $opt($b('pool_enable'), $s('pool_netbits'))],
			['radius_ip_priority_enable', $b('radius_ip_priority_enable')],
			['pool_address_v6', $opt($b('pool_enable_v6'), $s('pool_address_v6'))], ['pool_netbits_v6', $opt($b('pool_enable_v6'), $s('pool_netbits_v6'))],
			['radius_retransmit_base', $opt($radius, $s('radius_retransmit_base'))], ['radius_retransmit_timeout', $opt($radius, $s('radius_retransmit_timeout'))],
			['radius_retransmit_tries', $opt($radius, $s('radius_retransmit_tries'))], ['radius_sockets', $opt($radius, $s('radius_sockets'))],
			['net_list', $b('net_list_enable')], ['save_passwd', $b('save_passwd_enable')],
			['dns_domain', $opt($b('dns_domain_enable'), $s('dns_domain'))], ['dns_split', $opt($b('dns_split_enable'), $split)],
			['dns_server1', $opt($dns, $s('dns_server1'))], ['dns_server2', $opt($dns, $s('dns_server2'))],
				['dns_server3', $opt($dns, $s('dns_server3'))], ['dns_server4', $opt($dns, $s('dns_server4'))],
			['wins_server1', $opt($wins, $s('wins_server1'))], ['wins_server2', $opt($wins, $s('wins_server2'))],
			['pfs_group', $b('pfs_group_enable') ? $s('pfs_group') : null], ['login_banner', $opt($b('login_banner_enable'), $s('login_banner'))],
		];
		IpsecDom::rebuild($client, $pairs, self::MANAGED);
	}
}
