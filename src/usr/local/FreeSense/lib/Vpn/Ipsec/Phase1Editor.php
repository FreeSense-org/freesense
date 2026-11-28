<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use DOMElement;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/**
 * Validate and store a phase 1 entry (VPN > IPsec > Tunnels > Edit Phase 1), following the pinned ipsec_p1_save():
 * the same checks in the same order, the same stored element names and order. Differences: a check reports the field it
 * belongs to; an empty pre-shared key or PKCS#11 PIN on an existing entry keeps the stored secret (secrets are never sent
 * to the browser); interface choices are the assigned interfaces (VIPs and gateway groups are not in 2.0 yet).
 */
final readonly class Phase1Editor {
	public const array MANAGED = ['ikeid', 'iketype', 'mode', 'disabled', 'interface', 'mobile', 'remote-gateway', 'ikeport', 'nattport', 'protocol',
		'myid_type', 'myid_data', 'peerid_type', 'peerid_data', 'encryption', 'lifetime', 'rekey_time', 'reauth_time', 'rand_time', 'pre-shared-key',
		'private-key', 'certref', 'pkcs11certref', 'pkcs11pin', 'caref', 'authentication_method', 'descr', 'nat_traversal', 'mobike', 'gw_duplicates',
		'startaction', 'closeaction', 'prfselect_enable', 'dpd_delay', 'dpd_maxfail', 'splitconn', 'tfc_enable', 'tfc_bytes'];
	public const int MAX_PROPOSALS = 32;

	/** @param array<string,string> $interfaces interface choices (role => label) */
	public function __construct(private array $interfaces) {}

	/**
	 * @param array<string,mixed> $v submitted values (schema-checked types)
	 * @return string the saved ikeid
	 */
	public function save(DOMDocument $document, ?string $ikeid, array $v): string {
		$section = IpsecDom::section($document);
		$ipsec = new IpsecSection($document);
		$old = $ikeid === null ? null : $ipsec->phase1ById($ikeid);
		if ($ikeid !== null && $old === null) {
			throw new InvalidField('ikeid', 'The phase 1 entry no longer exists.');
		}
		$mobile = $old !== null ? IpsecSection::flag($old, 'mobile') : (bool)($v['mobile'] ?? false);
		if ($mobile && $old === null) {
			foreach ($ipsec->phase1() as $p1) {
				if (IpsecSection::flag($p1, 'mobile')) {
					throw new InvalidField('mobile', 'A mobile phase 1 entry already exists.');
				}
			}
		}
		$s = static fn(string $k): string => is_string($v[$k] ?? null) ? trim($v[$k]) : '';
		$b = static fn(string $k): bool => ($v[$k] ?? false) === true;
		$method = $s('authentication_method');
		$iketype = $s('iketype');
		$disabled = $b('disabled');

		if (!array_key_exists($s('interface'), $this->interfaces)) {
			throw new InvalidField('interface', 'Invalid interface.');
		}
		if (!array_key_exists($method, Catalog::authMethods($mobile, $ipsec->has('pkcs11support')))) {
			throw new InvalidField('authentication_method', 'A valid authentication method must be selected.');
		}
		if (!array_key_exists($iketype, Catalog::IKE_TYPES)) {
			throw new InvalidField('iketype', 'Valid arguments for IKE type are v1, v2 or auto');
		}
		if (in_array($method, ['eap-mschapv2', 'eap-tls', 'eap-radius'], true) && $iketype !== 'ikev2') {
			throw new InvalidField('authentication_method', Catalog::AUTH_METHODS[$method][0] . ' can only be used with IKEv2 type VPNs.');
		}
		$certref = in_array($method, ['pre_shared_key', 'xauth_psk_server'], true) ? '' : $s('certref');
		$pkcs11cert = in_array($method, ['pre_shared_key', 'xauth_psk_server'], true) ? '' : $s('pkcs11certref');
		$caref = in_array($method, ['cert', 'eap-tls', 'xauth_cert_server', 'pkcs11'], true) ? $s('caref') : '';
		$psk = $s('pskey');
		if ($psk === '' && $old !== null) {
			$psk = IpsecSection::str($old, 'pre-shared-key');
		}
		$pin = $s('pkcs11pin');
		if ($pin === '' && $old !== null) {
			$pin = IpsecSection::str($old, 'pkcs11pin');
		}
		$needsPsk = $method === 'xauth_psk_server' || ($method === 'pre_shared_key' && !$mobile);
		if ($needsPsk && $psk === '') {
			throw new InvalidField('pskey', 'The field Pre-Shared Key is required.');
		}
		if (in_array($method, ['xauth_cert_server', 'cert', 'pkcs11'], true) && $caref === '') {
			throw new InvalidField('caref', 'The field Certificate Authority is required.');
		}
		if (in_array($method, ['xauth_cert_server', 'cert'], true) && $certref === '') {
			throw new InvalidField('certref', 'The field Certificate is required.');
		}
		if ($method === 'pkcs11' && ($pkcs11cert === '' || $pin === '')) {
			throw new InvalidField($pkcs11cert === '' ? 'pkcs11certref' : 'pkcs11pin', $pkcs11cert === '' ? 'The field Token Certificate is required.' : 'The field Token PIN is required.');
		}
		$remotegw = $mobile ? '' : $s('remotegw');
		if (!$mobile && $remotegw === '') {
			throw new InvalidField('remotegw', 'The field Remote gateway is required.');
		}
		if ($needsPsk && preg_match('/\A[\x00-\x7f]*\z/', $psk) !== 1) {
			throw new InvalidField('pskey', 'Pre-Shared Key contains invalid characters.');
		}
		$protocol = $s('protocol');
		if (!array_key_exists($protocol, Catalog::PROTOCOLS)) {
			throw new InvalidField('protocol', 'A valid Internet Protocol must be selected.');
		}
		$mode = $s('mode');
		if ($iketype !== 'ikev2' && !array_key_exists($mode, Catalog::NEGOTIATION)) {
			throw new InvalidField('mode', 'A valid negotiation mode must be selected.');
		}
		$myType = $s('myid_type');
		$peerType = $s('peerid_type');
		if (!array_key_exists($myType, Catalog::MY_ID)) {
			throw new InvalidField('myid_type', "A valid type must be selected for 'My identifier'.");
		}
		if (!array_key_exists($peerType, Catalog::PEER_ID)) {
			throw new InvalidField('peerid_type', "A valid type must be selected for 'Peer identifier'.");
		}
		if (!array_key_exists($s('nat_traversal'), Catalog::NAT_TRAVERSAL)) {
			throw new InvalidField('nat_traversal', 'A valid NAT Traversal option must be selected.');
		}
		if (!array_key_exists($s('mobike'), Catalog::MOBIKE)) {
			throw new InvalidField('mobike', 'A valid MOBIKE option must be selected.');
		}
		$items = $this->proposals($v['encryption'] ?? [], $iketype);
		$lifetime = $s('lifetime');
		$rekey = $s('rekey_time');
		$reauth = $s('reauth_time');
		$rand = $s('rand_time');
		foreach (['lifetime' => [$lifetime, 'Life Time'], 'rekey_time' => [$rekey, 'Rekey Time'], 'reauth_time' => [$reauth, 'Reauth Time'],
			'rand_time' => [$rand, 'Rand Time']] as $field => [$value, $label]) {
			if ($value !== '' && !ctype_digit($value)) {
				throw new InvalidField($field, $label . ' must be an integer.');
			}
		}
		if ($lifetime !== '' && $lifetime !== '0') {
			if (($rekey !== '' && $rekey !== '0' && $lifetime === $rekey) || ($reauth !== '' && $reauth !== '0' && $lifetime === $reauth)) {
				throw new InvalidField('lifetime', 'Life Time cannot be set to the same value as Rekey Time or Reauth Time.');
			}
			if (max((int)$rekey, (int)$reauth) > (int)$lifetime) {
				throw new InvalidField('lifetime', 'Life Time must be larger than Rekey Time and Reauth Time.');
			}
		}
		$start = $s('startaction');
		if (!array_key_exists($start, Catalog::START_ACTIONS)) {
			throw new InvalidField('startaction', 'Invalid Child SA Start Action.');
		}
		if ($mobile && $start !== '') {
			throw new InvalidField('startaction', 'Child SA Start Action cannot be set for Mobile Phase 1 entries.');
		}
		if (!array_key_exists($s('closeaction'), Catalog::CLOSE_ACTIONS)) {
			throw new InvalidField('closeaction', 'Invalid Child SA Close Action.');
		}
		if ($remotegw !== '') {
			$isIp = filter_var($remotegw, FILTER_VALIDATE_IP) !== false;
			if (!$isIp && !TextFormat::DnsDomain->accepts($remotegw)) {
				throw new InvalidField('remotegw', 'A valid remote gateway address or host name must be specified.');
			}
			$v6 = $isIp && str_contains($remotegw, ':');
			if ($isIp && !$v6 && $protocol === 'inet6') {
				throw new InvalidField('remotegw', 'A valid remote gateway IPv4 address must be specified or protocol needs to be changed to IPv6');
			}
			if ($v6 && $protocol === 'inet') {
				throw new InvalidField('remotegw', 'A valid remote gateway IPv6 address must be specified or protocol needs to be changed to IPv4');
			}
		}
		$ikeport = $mobile ? '' : $s('ikeport');
		$nattport = $mobile ? '' : $s('nattport');
		foreach (['ikeport' => [$ikeport, 'The IKE port number is invalid.'], 'nattport' => [$nattport, 'The NAT-T port number is invalid.']] as $field => [$port, $message]) {
			if ($port !== '' && (!ctype_digit($port) || (int)$port < 1 || (int)$port > 65535)) {
				throw new InvalidField($field, $message);
			}
		}
		if ($ikeport !== '' && $ikeport === $nattport) {
			throw new InvalidField('nattport', 'IKE and NAT-T port numbers must be different.');
		}
		$dup = $b('gw_duplicates');
		if ($remotegw !== '' && !$disabled) {
			foreach ($ipsec->phase1() as $other) {
				$otherGw = IpsecSection::str($other, 'remote-gateway');
				if (IpsecSection::str($other, 'ikeid') !== (string)$ikeid && $otherGw === $remotegw && !in_array($otherGw, ['0.0.0.0', '::'], true)
					&& !IpsecSection::flag($other, 'disabled') && (!$dup || !IpsecSection::flag($other, 'gw_duplicates') || filter_var($remotegw, FILTER_VALIDATE_IP) === false)) {
					throw new InvalidField('remotegw', sprintf('The remote gateway "%s" is already used by phase1 "%s".', $remotegw, IpsecSection::str($other, 'descr')));
				}
			}
		}
		if (in_array($remotegw, ['0.0.0.0', '::'], true)) {
			if ($start !== 'none') {
				throw new InvalidField('startaction', 'The remote gateway "0.0.0.0" or "::" address can only be used with a Child SA Start Action of "None (Responder Only)".');
			}
			if ($peerType === 'peeraddress') {
				throw new InvalidField('peerid_type', 'The remote gateway "0.0.0.0" or "::" address can not be used with IP address peer identifier.');
			}
		}
		$myData = $myType === 'myaddress' ? '' : $s('myid_data');
		$this->identity('myid_data', "'My identifier'", $myType, $myData, true);
		$peerData = $peerType === 'peeraddress' ? '' : $s('peerid_data');
		if (!($method === 'pre_shared_key' && $mobile)) {
			$this->identity('peerid_data', "'Peer identifier'", $peerType, $peerData, false);
		}
		$dpd = $b('dpd_enable');
		$dpdDelay = $s('dpd_delay');
		$dpdMax = $s('dpd_maxfail');
		if ($dpd && !ctype_digit($dpdDelay)) {
			throw new InvalidField('dpd_delay', 'A numeric value must be specified for DPD delay.');
		}
		if ($dpd && !ctype_digit($dpdMax)) {
			throw new InvalidField('dpd_maxfail', 'A numeric value must be specified for DPD retries.');
		}
		$tfcBytes = $s('tfc_bytes');
		if ($tfcBytes !== '' && !ctype_digit($tfcBytes)) {
			throw new InvalidField('tfc_bytes', 'A numeric value must be specified for TFC bytes.');
		}
		if ($method === 'eap-radius' && $mobile) {
			foreach (array_filter(explode(',', IpsecSection::str($ipsec->client(), 'user_source'))) as $source) {
				if ((StrongswanConfWriter::authServer($document, $source)['type'] ?? '') !== 'radius') {
					throw new InvalidField('authentication_method',
						'A valid RADIUS server must be selected for user authentication on the Mobile Clients tab in order to set EAP-RADIUS as the authentication method.');
				}
			}
		}
		if ($old !== null) {
			foreach ($ipsec->phase2Of((string)$ikeid) as $p2) {
				if (IpsecSection::str($p2, 'mode') !== 'vti') {
					continue;
				}
				if ($disabled && TunnelCatalog::vtiAssigned($document, $ipsec, $p2)) {
					throw new InvalidField('disabled', 'Cannot disable a Phase 1 with a child Phase 2 while the interface is assigned. Remove the interface assignment before disabling this P2.');
				}
				if (in_array($remotegw, ['0.0.0.0', '::'], true)) {
					throw new InvalidField('remotegw', 'A remote gateway address of "0.0.0.0" or "::" is not compatible with a child Phase 2 in VTI mode.');
				}
			}
		}
		if ($certref !== '') {
			$cert = Pki::record($document, 'cert', $certref);
			if ($cert === null) {
				throw new InvalidField('certref', 'The selected certificate does not exist.');
			}
			$pem = (string)base64_decode($cert['crt'] ?? '', true);
			$sans = self::subjectAltNames($pem);
			if ($sans !== [] && count(array_filter($sans, static fn(string $san): bool => str_contains($san, '*'))) === count($sans)) {
				throw new InvalidField('certref',
					'The selected certificate only contains wildcard SAN entries, which are not supported. The certificate must contain at least one non-wildcard SAN.');
			}
			if ($mobile && !self::serverCertificate($pem)) {
				throw new InvalidField('certref', 'The selected certificate must be a Server Certificate for Mobile IPsec mode.');
			}
		}
		if ($caref !== '' && Pki::record($document, 'ca', $caref) === null) {
			throw new InvalidField('caref', 'The selected certificate authority does not exist.');
		}

		$record = $old === null ? IpsecDom::insert($section, 'phase1') : TunnelCatalog::phase1Element($document, (string)$ikeid);
		$newId = $ikeid ?? self::nextIkeid($ipsec);
		$encryption = [];
		foreach ($items as $item) {
			$encryption[] = ['item', [['encryption-algorithm', [['name', $item['algorithm']], ['keylen', $item['keylen']]]],
				['hash-algorithm', $item['hash']], ['prf-algorithm', $item['prf']], ['dhgroup', $item['dhgroup']]]];
		}
		$pairs = [
			['ikeid', $newId], ['iketype', $iketype], ['mode', $iketype === 'ikev2' ? null : $mode], ['disabled', $disabled],
			['interface', $s('interface')], ['mobile', $mobile], ['remote-gateway', $mobile ? null : $remotegw],
			['ikeport', $ikeport !== '' ? $ikeport : null], ['nattport', $nattport !== '' ? $nattport : null], ['protocol', $protocol],
			['myid_type', $myType], ['myid_data', $myData], ['peerid_type', $peerType], ['peerid_data', $peerData],
			['encryption', $encryption], ['lifetime', $lifetime], ['rekey_time', $rekey], ['reauth_time', $reauth], ['rand_time', $rand],
			['pre-shared-key', in_array($method, ['pre_shared_key', 'xauth_psk_server'], true) ? $psk : ''],
			['private-key', $old !== null && IpsecSection::flag($old, 'private-key') ? IpsecSection::str($old, 'private-key') : ''],
			['certref', $certref], ['pkcs11certref', $pkcs11cert], ['pkcs11pin', $method === 'pkcs11' ? $pin : ''], ['caref', $caref],
			['authentication_method', $method], ['descr', $s('descr')], ['nat_traversal', $s('nat_traversal')], ['mobike', $s('mobike')],
			['gw_duplicates', $dup], ['startaction', $start], ['closeaction', $s('closeaction')],
			['prfselect_enable', $b('prfselect_enable') ? 'yes' : null],
			['dpd_delay', $dpd ? $dpdDelay : null], ['dpd_maxfail', $dpd ? $dpdMax : null],
			['splitconn', $b('splitconn')], ['tfc_enable', $b('tfc_enable')], ['tfc_bytes', $tfcBytes],
		];
		IpsecDom::rebuild($record, $pairs, self::MANAGED);
		return $newId;
	}

	/** @return list<array{algorithm:string,keylen:string,hash:string,prf:string,dhgroup:string}> */
	private function proposals(mixed $list, string $iketype): array {
		if (!is_array($list) || $list === []) {
			throw new InvalidField('encryption', 'At least one encryption algorithm must be selected.');
		}
		if (count($list) > self::MAX_PROPOSALS) {
			throw new InvalidField('encryption', 'Too many encryption algorithms.');
		}
		$items = [];
		foreach ($list as $row) {
			$row = is_array($row) ? $row : [];
			$algo = is_string($row['algorithm'] ?? null) ? $row['algorithm'] : '';
			if (!array_key_exists($algo, Catalog::ENCRYPTION)) {
				throw new InvalidField('encryption', 'A valid encryption algorithm must be selected.');
			}
			$keylen = is_string($row['keylen'] ?? null) ? $row['keylen'] : '';
			$lengths = Catalog::keyLengths($algo);
			if ($lengths !== [] && !in_array($keylen, $lengths, true)) {
				throw new InvalidField('encryption', sprintf('A valid key length must be selected for encryption algorithm %s.', Catalog::ENCRYPTION[$algo][0]));
			}
			$hash = is_string($row['hash'] ?? null) ? $row['hash'] : '';
			$prf = is_string($row['prf'] ?? null) ? $row['prf'] : '';
			if (!array_key_exists($hash, Catalog::P1_HASH) || !array_key_exists($prf, Catalog::P1_HASH)) {
				throw new InvalidField('encryption', 'A valid hash and PRF algorithm must be selected.');
			}
			$dh = is_string($row['dhgroup'] ?? null) ? $row['dhgroup'] : '';
			if (!array_key_exists($dh, Catalog::DH_GROUPS)) {
				throw new InvalidField('encryption', 'A valid DH group must be selected.');
			}
			if (preg_match('/aes\d+gcm/', $algo) === 1 && $iketype !== 'ikev2') {
				throw new InvalidField('encryption', 'Encryption Algorithm AES-GCM can only be used with IKEv2');
			}
			$items[] = ['algorithm' => $algo, 'keylen' => $lengths === [] ? '' : $keylen, 'hash' => $hash, 'prf' => $prf, 'dhgroup' => $dh];
		}
		return $items;
	}

	private function identity(string $field, string $label, string $type, string $data, bool $local): void {
		$required = ['address' => 'an address', 'keyid tag' => 'a keyid tag', 'fqdn' => 'a fully qualified domain name',
			'user_fqdn' => 'a user and fully qualified domain name'] + ($local ? ['dyn_dns' => 'a dynamic domain name'] : []);
		if (isset($required[$type]) && $data === '') {
			throw new InvalidField($field, 'Please enter ' . $required[$type] . ' for ' . $label);
		}
		if ($type === 'address' && filter_var($data, FILTER_VALIDATE_IP) === false) {
			throw new InvalidField($field, 'A valid IP address for ' . $label . ' must be specified.');
		}
		if (in_array($type, ['fqdn', 'dyn_dns'], true) && !TextFormat::DnsDomain->accepts($data)) {
			throw new InvalidField($field, 'A valid domain name for ' . $label . ' must be specified.');
		}
		if ($type === 'user_fqdn' && !TextFormat::DnsDomain->accepts(explode('@', $data, 2)[1] ?? '')) {
			throw new InvalidField($field, 'A valid User FQDN in the form of user@my.domain.com for ' . $label . ' must be specified.');
		}
		if (preg_match('/[\x00-\x1f\x7f{}"\\\\]/', $data) === 1) {
			throw new InvalidField($field, 'The identifier must be one line without braces, quotes or backslashes.');
		}
	}

	/** The next free ikeid (ipsec_ikeid_next()). */
	public static function nextIkeid(IpsecSection $ipsec): string {
		$used = array_flip(array_map(static fn(array $p1): string => IpsecSection::str($p1, 'ikeid'), $ipsec->phase1()));
		for ($i = 1; $i < 16000; ++$i) {
			if (!isset($used[(string)$i])) {
				return (string)$i;
			}
		}
		throw new InvalidField('ikeid', 'No free IKE ID is left.');
	}

	/** @return list<string> */
	private static function subjectAltNames(string $pem): array {
		$info = @openssl_x509_parse($pem);
		$text = is_array($info) ? (string)($info['extensions']['subjectAltName'] ?? '') : '';
		return $text === '' ? [] : array_map(static fn(string $p): string => trim((string)preg_replace('/\A[^:]+:/', '', trim($p))), explode(',', $text));
	}

	private static function serverCertificate(string $pem): bool {
		$info = @openssl_x509_parse($pem);
		if (!is_array($info)) {
			return false;
		}
		$eku = (string)($info['extensions']['extendedKeyUsage'] ?? '');
		return $eku === '' || str_contains($eku, 'TLS Web Server Authentication');
	}
}
