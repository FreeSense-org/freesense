<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

/**
 * The choices the pinned 1.2 IPsec pages offer and the stored values they map to (ipsec.inc and globals.inc at the pinned
 * Development revision). Keys are the stored config values; labels are the page labels. Shared by the editors, the swanctl
 * writer and the WebUI schema so that every side accepts the same set.
 */
final class Catalog {
	/** encryption algorithm => [label, key lengths high to low (empty: none)] */
	public const array ENCRYPTION = [
		'aes' => ['AES', ['256', '192', '128']],
		'aes128gcm' => ['AES128-GCM', ['128', '96', '64']],
		'aes192gcm' => ['AES192-GCM', ['128', '96', '64']],
		'aes256gcm' => ['AES256-GCM', ['128', '96', '64']],
		'chacha20poly1305' => ['CHACHA20-POLY1305', []],
	];

	public const array P1_HASH = ['sha1' => 'SHA1', 'sha256' => 'SHA256', 'sha384' => 'SHA384', 'sha512' => 'SHA512', 'aesxcbc' => 'AES-XCBC'];
	public const array P2_HASH = ['hmac_sha1' => 'SHA1', 'hmac_sha256' => 'SHA256', 'hmac_sha384' => 'SHA384', 'hmac_sha512' => 'SHA512', 'aesxcbc' => 'AES-XCBC'];

	/** DH group number => [label, strongSwan keyword] */
	public const array DH_GROUPS = [
		'1' => ['1 (768 bit)', 'modp768'], '2' => ['2 (1024 bit)', 'modp1024'], '5' => ['5 (1536 bit)', 'modp1536'],
		'14' => ['14 (2048 bit)', 'modp2048'], '15' => ['15 (3072 bit)', 'modp3072'], '16' => ['16 (4096 bit)', 'modp4096'],
		'17' => ['17 (6144 bit)', 'modp6144'], '18' => ['18 (8192 bit)', 'modp8192'], '19' => ['19 (nist ecp256)', 'ecp256'],
		'20' => ['20 (nist ecp384)', 'ecp384'], '21' => ['21 (nist ecp521)', 'ecp521'], '22' => ['22 (1024(sub 160) bit)', 'modp1024s160'],
		'23' => ['23 (2048(sub 224) bit)', 'modp2048s224'], '24' => ['24 (2048(sub 256) bit)', 'modp2048s256'],
		'25' => ['25 (nist ecp192)', 'ecp192'], '26' => ['26 (nist ecp224)', 'ecp224'], '27' => ['27 (brainpool ecp224)', 'ecp224bp'],
		'28' => ['28 (brainpool ecp256)', 'ecp256bp'], '29' => ['29 (brainpool ecp384)', 'ecp384bp'], '30' => ['30 (brainpool ecp512)', 'ecp512bp'],
		'31' => ['31 (Elliptic Curve 25519, 256 bit)', 'curve25519'], '32' => ['32 (Elliptic Curve 448, 448 bit)', 'curve448'],
	];

	/** authentication method => [label, offered for mobile only] */
	public const array AUTH_METHODS = [
		'hybrid_cert_server' => ['Hybrid Certificate + Xauth', true],
		'xauth_cert_server' => ['Mutual Certificate + Xauth', true],
		'xauth_psk_server' => ['Mutual PSK + Xauth', true],
		'eap-tls' => ['EAP-TLS', true],
		'eap-radius' => ['EAP-RADIUS', true],
		'eap-mschapv2' => ['EAP-MSChapv2', true],
		'cert' => ['Mutual Certificate', false],
		'pkcs11' => ['Mutual Certificate (PKCS#11)', false],
		'pre_shared_key' => ['Mutual PSK', false],
	];

	public const array MY_ID = [
		'myaddress' => 'My IP address', 'address' => 'IP address', 'fqdn' => 'Fully qualified domain name',
		'user_fqdn' => 'User fully qualified domain name / E-mail', 'asn1dn' => 'ASN.1 distinguished Name',
		'keyid tag' => 'KeyID tag', 'dyn_dns' => 'Dynamic DNS', 'auto' => 'Automatic based on content',
	];

	public const array PEER_ID = [
		'any' => 'Any', 'peeraddress' => 'Peer IP address', 'address' => 'IP address', 'fqdn' => 'Fully qualified domain name',
		'user_fqdn' => 'User fully qualified domain name / E-mail', 'asn1dn' => 'ASN.1 distinguished Name',
		'keyid tag' => 'KeyID tag', 'auto' => 'Automatic based on content',
	];

	/** Pre-shared key identifier types (Pre-Shared Keys tab) */
	public const array KEY_ID = [
		'none' => 'Automatic based on content', 'email' => 'E-mail address', 'fqdn' => 'Fully qualified domain name',
		'userfqdn' => 'User fully qualified domain name', 'keyid' => 'KeyID tag', 'asn1dn' => 'ASN.1 distinguished Name',
	];

	public const array KEY_TYPES = ['PSK' => 'PSK', 'EAP' => 'EAP'];
	public const array IKE_TYPES = ['ikev1' => 'IKEv1', 'ikev2' => 'IKEv2', 'auto' => 'Auto'];
	public const array NEGOTIATION = ['main' => 'Main', 'aggressive' => 'Aggressive'];
	public const array PROTOCOLS = ['inet' => 'IPv4', 'inet6' => 'IPv6', 'both' => 'Both (Dual Stack)'];
	public const array NAT_TRAVERSAL = ['on' => 'Auto', 'force' => 'Force'];
	public const array MOBIKE = ['on' => 'Enable', 'off' => 'Disable'];
	public const array START_ACTIONS = ['' => 'Default', 'none' => 'None (Responder Only)', 'start' => 'Initiate at start (VTI or Tunnel Mode)',
		'trap' => 'Initiate on demand (Tunnel mode only)'];
	public const array CLOSE_ACTIONS = ['' => 'Default', 'none' => 'Close connection and clear SA', 'start' => 'Restart/Reconnect',
		'trap' => 'Close connection and reconnect on demand'];
	public const array P2_MODES = ['tunnel' => 'Tunnel IPv4', 'tunnel6' => 'Tunnel IPv6', 'transport' => 'Transport', 'vti' => 'Routed (VTI)'];
	public const array P2_PROTOCOLS = ['esp' => 'ESP', 'ah' => 'AH'];
	public const array UNIQUE_IDS = ['replace' => 'Yes (Replace)', 'no' => 'No', 'never' => 'Never', 'keep' => 'Keep'];
	public const array FILTER_MODES = [
		'enc' => 'Filter IPsec Tunnel, Transport, and VTI on IPsec tab (enc0)',
		'if_ipsec' => 'Filter IPsec VTI and Transport on assigned interfaces, block all tunnel mode traffic',
	];
	/** sysctl values per filter mode (globals.inc $ipsec_filter_sysctl) */
	public const array FILTER_SYSCTLS = [
		'enc' => ['net.inet.ipsec.filtertunnel' => '0x0000', 'net.inet6.ipsec6.filtertunnel' => '0x0000', 'net.enc.out.ipsec_bpf_mask' => '0x0001',
			'net.enc.out.ipsec_filter_mask' => '0x0001', 'net.enc.in.ipsec_bpf_mask' => '0x0002', 'net.enc.in.ipsec_filter_mask' => '0x0002'],
		'if_ipsec' => ['net.inet.ipsec.filtertunnel' => '0x0001', 'net.inet6.ipsec6.filtertunnel' => '0x0001', 'net.enc.out.ipsec_bpf_mask' => '0x0000',
			'net.enc.out.ipsec_filter_mask' => '0x0000', 'net.enc.in.ipsec_bpf_mask' => '0x0000', 'net.enc.in.ipsec_filter_mask' => '0x0000'],
	];
	public const array LOG_CATEGORIES = [
		'dmn' => 'Daemon', 'mgr' => 'SA Manager', 'ike' => 'IKE SA', 'chd' => 'IKE Child SA', 'job' => 'Job Processing',
		'cfg' => 'Configuration backend', 'knl' => 'Kernel Interface', 'net' => 'Networking', 'asn' => 'ASN encoding',
		'enc' => 'Message encoding', 'imc' => 'Integrity checker', 'imv' => 'Integrity Verifier', 'pts' => 'Platform Trust Service',
		'tls' => 'TLS handler', 'esp' => 'IPsec traffic', 'lib' => 'StrongSwan Lib',
	];
	public const array LOG_LEVELS = ['-1' => 'Silent', '0' => 'Audit', '1' => 'Control', '2' => 'Diag', '3' => 'Raw', '4' => 'Highest'];

	/** Reqids of VTI children are offset so that charon's own dynamic reqids never collide (ipsec.inc $ipsec_reqid_base). */
	public const int REQID_BASE = 5000;

	/** @return array<string,string> PFS groups of phase 2 and the mobile client tab ('0' = off) */
	public static function pfsGroups(): array {
		return ['0' => 'off'] + array_map(static fn(array $group): string => $group[0], self::DH_GROUPS);
	}

	/** @return array<string,string> */
	public static function dhGroups(): array {
		return array_map(static fn(array $group): string => $group[0], self::DH_GROUPS);
	}

	public static function modp(string $group): string {
		return self::DH_GROUPS[$group][1] ?? '';
	}

	/** @return array<string,string> methods offered for a mobile or a site-to-site phase 1 */
	public static function authMethods(bool $mobile, bool $pkcs11): array {
		$list = [];
		foreach (self::AUTH_METHODS as $method => [$label, $mobileOnly]) {
			if ((!$mobile && $mobileOnly) || ($method === 'pkcs11' && !$pkcs11)) {
				continue;
			}
			$list[$method] = $label;
		}
		return $list;
	}

	/** @return list<string> */
	public static function keyLengths(string $algorithm): array {
		return self::ENCRYPTION[$algorithm][1] ?? [];
	}

	/** True for AEAD ciphers, which carry no separate integrity algorithm. */
	public static function aead(string $algorithm): bool {
		return str_contains($algorithm, 'gcm') || $algorithm === 'chacha20poly1305';
	}
}
