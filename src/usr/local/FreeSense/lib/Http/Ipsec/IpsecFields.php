<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Ipsec;

use DOMDocument;
use DOMXPath;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Vpn\Ipsec\Catalog;
use FreeSense\Vpn\Ipsec\MobileClientsEditor;

/**
 * Field descriptors of the VPN > IPsec forms (labels and order of the pinned pages; choices from the IPsec catalog). The
 * server validators in Vpn\Ipsec own the cross-field rules; these descriptors bound types and sizes for the shared client
 * and server checks.
 */
final class IpsecFields {
	private static function text(string $label, int $max = 255, bool $sensitive = false): array {
		return ['type' => 'string', 'required' => false, 'maxBytes' => $max, 'label' => $label] + ($sensitive ? ['sensitive' => true] : []);
	}

	private static function flag(string $label): array {
		return ['type' => 'boolean', 'required' => false, 'label' => $label];
	}

	/** @param array<string,string> $choices value => label */
	private static function choice(string $label, array $choices, bool $required = true): array {
		return ['type' => 'enum', 'required' => $required, 'label' => $label, 'choices' => array_map('strval', array_keys($choices))];
	}

	/** @return array<string,string> assigned interface roles => label (1.2 get_configured_interface_with_descr()) */
	public static function interfaces(?DOMDocument $document): array {
		if ($document === null) {
			return ['wan' => 'WAN', 'lan' => 'LAN'];
		}
		$list = [];
		$xpath = new DOMXPath($document);
		foreach (InterfaceBinding::diagnosticAssignments($document) as $role => $device) {
			$descr = trim($xpath->evaluate('string(/*/interfaces/' . $role . '/descr)'));
			$list[$role] = $descr !== '' ? $descr : strtoupper($role);
		}
		return $list === [] ? ['wan' => 'WAN'] : $list;
	}

	/** @return array<string,string> phase 1 endpoint choices: interfaces, virtual IPs and gateway groups (ipsec_p1_interface_list()) */
	public static function endpoints(?DOMDocument $document): array {
		return $document === null ? ['wan' => 'WAN', 'lan' => 'LAN'] : ((new \FreeSense\Vpn\Ipsec\IpsecEndpoints($document))->choices() ?: ['wan' => 'WAN']);
	}

	/** @return array<string,string> refid => description of the stored certificates (cert) or authorities (ca) */
	public static function pki(?DOMDocument $document, string $section): array {
		$list = [];
		if ($document === null) {
			return $list;
		}
		$xpath = new DOMXPath($document);
		foreach ($xpath->query('/*/' . $section) ?: [] as $node) {
			$refid = trim($xpath->evaluate('string(refid)', $node));
			if ($refid !== '' && ($section === 'ca' || trim($xpath->evaluate('string(prv)', $node)) !== '')) {
				$list[$refid] = trim($xpath->evaluate('string(descr)', $node)) ?: $refid;
			}
		}
		return $list;
	}

	public static function phase1(?DOMDocument $document): array {
		$interfaces = self::endpoints($document);
		$certs = ['' => 'None'] + self::pki($document, 'cert');
		$cas = ['' => 'None'] + self::pki($document, 'ca');
		$proposal = ['type' => 'record', 'fields' => [
			'algorithm' => ['type' => 'enum', 'required' => true, 'label' => 'Encryption algorithm', 'choices' => array_keys(Catalog::ENCRYPTION)],
			'keylen' => ['type' => 'enum', 'required' => false, 'label' => 'Key length', 'choices' => ['256', '192', '128', '96', '64']],
			'hash' => ['type' => 'enum', 'required' => true, 'label' => 'Hash', 'choices' => array_keys(Catalog::P1_HASH)],
			'prf' => ['type' => 'enum', 'required' => true, 'label' => 'PRF', 'choices' => array_keys(Catalog::P1_HASH)],
			'dhgroup' => ['type' => 'enum', 'required' => true, 'label' => 'DH group', 'choices' => array_map('strval', array_keys(Catalog::DH_GROUPS))],
		]];
		return [
			'descr' => self::text('Description', 1024), 'disabled' => self::flag('Disabled'),
			'iketype' => self::choice('Key exchange version', Catalog::IKE_TYPES), 'mode' => self::choice('Negotiation mode', Catalog::NEGOTIATION, false),
			'protocol' => self::choice('Internet protocol', Catalog::PROTOCOLS), 'interface' => self::choice('Interface', $interfaces),
			'remotegw' => self::text('Remote gateway', 253),
			'authentication_method' => self::choice('Authentication method', array_map(static fn(array $m): string => $m[0], Catalog::AUTH_METHODS)),
			'pskey' => self::text('Pre-shared key', 1024, true), 'certref' => self::choice('My certificate', $certs, false),
			'pkcs11certref' => self::text('PKCS#11 certificate', 255), 'pkcs11pin' => self::text('PKCS#11 PIN', 255, true),
			'caref' => self::choice('Peer certificate authority', $cas, false),
			'myid_type' => self::choice('My identifier', Catalog::MY_ID), 'myid_data' => self::text('My identifier value', 1024),
			'peerid_type' => self::choice('Peer identifier', Catalog::PEER_ID), 'peerid_data' => self::text('Peer identifier value', 1024),
			'encryption' => ['type' => 'list', 'required' => true, 'minItems' => 1, 'maxItems' => 32, 'label' => 'Encryption algorithm', 'items' => $proposal],
			'prfselect_enable' => self::flag('PRF selection'),
			'lifetime' => self::text('Life time', 10), 'rekey_time' => self::text('Rekey time', 10), 'reauth_time' => self::text('Reauth time', 10),
				'rand_time' => self::text('Rand time', 10),
			'startaction' => self::choice('Child SA start action', Catalog::START_ACTIONS, false), 'closeaction' => self::choice('Child SA close action', Catalog::CLOSE_ACTIONS, false),
			'dpd_enable' => self::flag('Dead peer detection'), 'dpd_delay' => self::text('Delay', 10), 'dpd_maxfail' => self::text('Max failures', 10),
			'nat_traversal' => self::choice('NAT traversal', Catalog::NAT_TRAVERSAL), 'mobike' => self::choice('MOBIKE', Catalog::MOBIKE),
			'ikeport' => self::text('Remote IKE port', 5), 'nattport' => self::text('Remote NAT-T port', 5),
			'gw_duplicates' => self::flag('Gateway duplicates'), 'splitconn' => self::flag('Split connections'),
			'tfc_enable' => self::flag('TFC padding'), 'tfc_bytes' => self::text('TFC bytes', 10),
		];
	}

	public static function phase2(?DOMDocument $document): array {
		$local = ['address' => 'Address', 'network' => 'Network'] + array_map(static fn(string $l): string => $l . ' subnet', self::interfaces($document));
		return [
			'descr' => self::text('Description', 1024), 'disabled' => self::flag('Disabled'), 'mode' => self::choice('Mode', Catalog::P2_MODES),
			'localid_type' => self::choice('Local network', $local), 'localid_address' => self::text('Local address', 45), 'localid_netbits' => self::text('Local mask', 3),
			'natlocalid_type' => self::choice('NAT/BINAT translation', ['none' => 'None', 'address' => 'Address', 'network' => 'Network'], false),
			'natlocalid_address' => self::text('NAT address', 45), 'natlocalid_netbits' => self::text('NAT mask', 3),
			'remoteid_type' => self::choice('Remote network', ['address' => 'Address', 'network' => 'Network'], false),
			'remoteid_address' => self::text('Remote address', 45), 'remoteid_netbits' => self::text('Remote mask', 3),
			'proto' => self::choice('Protocol', Catalog::P2_PROTOCOLS),
			'ealgos' => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => 5, 'label' => 'Encryption algorithms', 'items' => ['type' => 'record', 'fields' => [
				'algorithm' => ['type' => 'enum', 'required' => true, 'label' => 'Algorithm', 'choices' => array_keys(Catalog::ENCRYPTION)],
				'keylen' => ['type' => 'enum', 'required' => false, 'label' => 'Key length', 'choices' => ['auto', '256', '192', '128', '96', '64']]]]],
			'halgos' => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => 5, 'unique' => true, 'label' => 'Hash algorithms',
				'items' => ['type' => 'enum', 'choices' => array_keys(Catalog::P2_HASH)]],
			'pfsgroup' => self::choice('PFS key group', Catalog::pfsGroups(), false),
			'pinghost' => self::text('Automatically ping host', 45), 'keepalive' => self::flag('Keep alive'),
			'lifetime' => self::text('Life time', 10), 'rekey_time' => self::text('Rekey time', 10), 'rand_time' => self::text('Rand time', 10),
		];
	}

	public static function mobile(?DOMDocument $document): array {
		$sources = $document === null ? ['Local Database' => 'Local Database'] : MobileClientsEditor::userSources($document);
		$groups = $document === null ? [] : MobileClientsEditor::authGroups($document);
		$fields = [
			'enable' => self::flag('IKE Extensions'),
			'user_source' => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => 32, 'unique' => true, 'label' => 'User Authentication',
				'items' => ['type' => 'enum', 'choices' => array_map('strval', array_keys($sources))]],
			'group_source' => self::flag('Group Authentication'),
			'auth_groups' => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => 64, 'unique' => true, 'label' => 'Groups',
				'items' => $groups === [] ? ['type' => 'string', 'maxBytes' => 64] : ['type' => 'enum', 'choices' => array_map('strval', array_keys($groups))]],
			'radiusaccounting' => self::flag('RADIUS Accounting'),
			'pool_enable' => self::flag('Virtual Address Pool'), 'pool_address' => self::text('Network', 45), 'pool_netbits' => self::text('Mask', 3),
			'pool_enable_v6' => self::flag('Virtual IPv6 Address Pool'), 'pool_address_v6' => self::text('IPv6 Network', 45), 'pool_netbits_v6' => self::text('IPv6 Mask', 3),
			'radius_ip_priority_enable' => self::flag('RADIUS IP address priority'), 'net_list_enable' => self::flag('Network List'),
			'dns_domain_enable' => self::flag('DNS Default Domain'), 'dns_domain' => self::text('Default domain', 253),
			'dns_split_enable' => self::flag('Split DNS'), 'dns_split' => self::text('Split DNS domains', 1024),
			'dns_server_enable' => self::flag('DNS Servers'),
			'dns_server1' => self::text('Server #1', 45), 'dns_server2' => self::text('Server #2', 45), 'dns_server3' => self::text('Server #3', 45),
				'dns_server4' => self::text('Server #4', 45),
			'save_passwd_enable' => self::flag('Save Xauth Password'),
			'wins_server_enable' => self::flag('WINS Servers'), 'wins_server1' => self::text('WINS Server #1', 45), 'wins_server2' => self::text('WINS Server #2', 45),
			'pfs_group_enable' => self::flag('Phase2 PFS Group'), 'pfs_group' => self::choice('Group', Catalog::pfsGroups(), false),
			'login_banner_enable' => self::flag('Login Banner'), 'login_banner' => self::text('Banner text', 1024),
			'radius_advanced' => self::flag('RADIUS Advanced Parameters'),
			'radius_retransmit_base' => self::text('Retransmit Base', 10), 'radius_retransmit_timeout' => self::text('Retransmit Timeout', 10),
			'radius_retransmit_tries' => self::text('Retransmit Tries', 10), 'radius_sockets' => self::text('Sockets', 10),
		];
		return $fields;
	}

	public static function key(): array {
		return [
			'ident' => ['type' => 'string', 'required' => true, 'maxBytes' => 255, 'label' => 'Identifier'],
			'type' => self::choice('Secret type', Catalog::KEY_TYPES),
			'psk' => self::text('Pre-Shared Key', 1024, true),
			'ident_type' => self::choice('Identifier type', Catalog::KEY_ID, false),
			'pool_address' => self::text('Virtual Address Pool', 45), 'pool_netbits' => self::text('Pool mask', 2), 'dns_address' => self::text('DNS Server', 45),
		];
	}

	public static function advanced(): array {
		$levels = [];
		foreach (Catalog::LOG_CATEGORIES as $category => $label) {
			$levels[$category] = ['type' => 'enum', 'required' => true, 'label' => $label, 'choices' => array_map('strval', array_keys(Catalog::LOG_LEVELS))];
		}
		return [
			'uniqueids' => self::choice('Configure Unique IDs as', Catalog::UNIQUE_IDS), 'filtermode' => self::choice('IPsec Filter Mode', Catalog::FILTER_MODES),
			'port' => self::text('IKE port', 5), 'port_nat_t' => self::text('NAT-T port', 5), 'dns_interval' => self::text('FQDN Endpoints Resolve Interval', 6),
			'enableinterfacesuse' => self::flag('Strict interface binding'),
			'makebeforebreak' => self::flag('Make before Break'), 'maxexchange' => self::text('Maximum IKEv1 Phase 2 Exchanges', 2),
			'ikev2_retransmit_enable' => self::flag('IKEv2 Retransmission Parameters'),
			'ikev2_retransmit_tries' => self::text('Retransmit Tries', 10), 'ikev2_retransmit_timeout' => self::text('Retransmit Timeout', 10),
			'ikev2_retransmit_base' => self::text('Retransmit Base', 10), 'ikev2_retransmit_jitter' => self::text('Retransmit Jitter', 10),
			'ikev2_retransmit_limit' => self::text('Retransmit Limit', 10),
			'compression' => self::flag('IP Compression'), 'async_crypto' => self::flag('Asynchronous Cryptography'),
			'strictcrlpolicy' => self::flag('Strict CRL Checking'), 'pkcs11support' => self::flag('PKCS#11 Support'), 'unityplugin' => self::flag('Enable Cisco Extensions'),
			'acceptunencryptedmainmode' => self::flag('Unencrypted payloads in IKEv1 Main Mode'),
			'autoexcludelanaddress' => self::flag('Auto-exclude LAN address'), 'ipsecbypass' => self::flag('Additional IPsec bypass'),
			'bypassrules' => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => 99, 'label' => 'IPsec bypass rules', 'items' => ['type' => 'record', 'fields' => [
				'source' => ['type' => 'string', 'required' => true, 'maxBytes' => 45, 'format' => 'ip', 'label' => 'Source'],
				'srcmask' => ['type' => 'string', 'required' => true, 'maxBytes' => 3, 'label' => 'Source mask'],
				'destination' => ['type' => 'string', 'required' => true, 'maxBytes' => 45, 'format' => 'ip', 'label' => 'Destination'],
				'dstmask' => ['type' => 'string', 'required' => true, 'maxBytes' => 3, 'label' => 'Destination mask']]]],
			'logging' => ['type' => 'record', 'required' => true, 'label' => 'Logging', 'fields' => $levels],
		];
	}

	/** @return array<string,array<string,string>> choice labels for the shared client */
	public static function labels(?DOMDocument $document): array {
		$enumLabels = ['iketype' => Catalog::IKE_TYPES, 'mode' => Catalog::NEGOTIATION, 'protocol' => Catalog::PROTOCOLS, 'interface' => self::endpoints($document),
			'authentication_method' => array_map(static fn(array $m): string => $m[0], Catalog::AUTH_METHODS), 'certref' => ['' => 'None'] + self::pki($document, 'cert'),
			'caref' => ['' => 'None'] + self::pki($document, 'ca'), 'myid_type' => Catalog::MY_ID, 'peerid_type' => Catalog::PEER_ID,
			'startaction' => Catalog::START_ACTIONS, 'closeaction' => Catalog::CLOSE_ACTIONS, 'nat_traversal' => Catalog::NAT_TRAVERSAL, 'mobike' => Catalog::MOBIKE,
			'mode2' => Catalog::P2_MODES, 'proto' => Catalog::P2_PROTOCOLS, 'pfsgroup' => Catalog::pfsGroups(), 'pfs_group' => Catalog::pfsGroups(),
			'type' => Catalog::KEY_TYPES, 'ident_type' => Catalog::KEY_ID, 'uniqueids' => Catalog::UNIQUE_IDS, 'filtermode' => Catalog::FILTER_MODES,
			'natlocalid_type' => ['none' => 'None', 'address' => 'Address', 'network' => 'Network'], 'remoteid_type' => ['address' => 'Address', 'network' => 'Network'],
			'localid_type' => ['address' => 'Address', 'network' => 'Network'] + array_map(static fn(string $l): string => $l . ' subnet', self::interfaces($document)),
			'encryption' => array_map(static fn(array $e): string => $e[0], Catalog::ENCRYPTION), 'p1hash' => Catalog::P1_HASH, 'p2hash' => Catalog::P2_HASH,
			'dhgroup' => Catalog::dhGroups(), 'loglevel' => Catalog::LOG_LEVELS];
		return array_map(static fn(array $l): array => array_combine(array_map('strval', array_keys($l)), array_values($l)), $enumLabels);
	}
}
