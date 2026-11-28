<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use DOMDocument;
use FreeSense\Validation\InvalidField;

/**
 * Validate and store a phase 2 entry (VPN > IPsec > Tunnels > Edit Phase 2), following the pinned ipsec_p2_save():
 * same checks, same stored element names (`localid`, `natlocalid`, `remoteid`, `encryption-algorithm-option`,
 * `hash-algorithm-option`, ...) and order, new reqid from the lowest free number, new uniqid like PHP uniqid().
 */
final readonly class Phase2Editor {
	public const array MANAGED = ['ikeid', 'uniqid', 'mode', 'disabled', 'reqid', 'natlocalid', 'localid', 'remoteid', 'protocol',
		'encryption-algorithm-option', 'hash-algorithm-option', 'pfsgroup', 'lifetime', 'rekey_time', 'rand_time', 'pinghost', 'keepalive', 'descr', 'mobile'];

	/** @param array<string,string> $interfaces interface roles offered as "<name> subnet" local networks */
	public function __construct(private array $interfaces, private IpsecHost $host) {}

	/** @return array<string,string> local network choices: value => label */
	public function localTypes(): array {
		$list = ['address' => 'Address', 'network' => 'Network'];
		foreach ($this->interfaces as $role => $label) {
			$list[$role] = $label . ' subnet';
		}
		return $list;
	}

	/** @param array<string,mixed> $v @return string the saved uniqid */
	public function save(DOMDocument $document, ?string $uniqid, array $v): string {
		$ipsec = new IpsecSection($document);
		$old = null;
		if ($uniqid !== null) {
			$node = TunnelCatalog::phase2Element($document, $uniqid);
			$old = IpsecSection::element($node);
			$old = is_array($old) ? $old : [];
		}
		$s = static fn(string $k): string => is_string($v[$k] ?? null) ? trim($v[$k]) : '';
		$b = static fn(string $k): bool => ($v[$k] ?? false) === true;
		$ikeid = $old !== null ? IpsecSection::str($old, 'ikeid') : $s('ikeid');
		$p1 = $ipsec->phase1ById($ikeid);
		if ($p1 === null) {
			throw new InvalidField('ikeid', 'A valid ikeid must be specified.');
		}
		$mobile = $old !== null ? IpsecSection::flag($old, 'mobile') : IpsecSection::flag($p1, 'mobile');
		$mode = $s('mode');
		$proto = $s('proto');
		$disabled = $b('disabled');
		$vtiSwitched = $old !== null && IpsecSection::str($old, 'mode') === 'vti' && $mode !== 'vti';
		if (!array_key_exists($mode, Catalog::P2_MODES)) {
			throw new InvalidField('mode', 'A valid mode must be selected.');
		}
		if (!array_key_exists($proto, Catalog::P2_PROTOCOLS)) {
			throw new InvalidField('proto', 'A valid protocol must be selected.');
		}
		$tunnel = in_array($mode, ['tunnel', 'tunnel6', 'vti'], true);
		$local = ['type' => $s('localid_type'), 'address' => $s('localid_address'), 'netbits' => $s('localid_netbits')];
		$nat = ['type' => $s('natlocalid_type'), 'address' => $s('natlocalid_address'), 'netbits' => $s('natlocalid_netbits')];
		$remote = $mobile ? ['type' => 'mobile', 'address' => '', 'netbits' => '']
			: ['type' => $s('remoteid_type'), 'address' => $s('remoteid_address'), 'netbits' => $s('remoteid_netbits')];
		if ($tunnel) {
			if ($local['type'] === '' || !array_key_exists($local['type'], $this->localTypes())) {
				throw new InvalidField('localid_type', 'A valid local network type must be selected.');
			}
			if ($nat['address'] !== '' && !in_array($nat['type'], ['none', 'address', 'network'], true)) {
				throw new InvalidField('natlocalid_type', 'A valid NAT/BINAT translation type must be selected.');
			}
			if (!$mobile && !in_array($remote['type'], ['address', 'network'], true)) {
				throw new InvalidField('remoteid_type', 'A valid remote network type must be selected.');
			}
		}
		$ealgos = [];
		foreach (is_array($v['ealgos'] ?? null) ? $v['ealgos'] : [] as $row) {
			$name = is_array($row) && is_string($row['algorithm'] ?? null) ? $row['algorithm'] : '';
			if (!array_key_exists($name, Catalog::ENCRYPTION)) {
				throw new InvalidField('ealgos', 'A valid encryption algorithm must be selected.');
			}
			$lengths = Catalog::keyLengths($name);
			$keylen = is_string($row['keylen'] ?? null) ? $row['keylen'] : '';
			if ($lengths !== [] && !in_array($keylen, ['auto', ...$lengths], true)) {
				throw new InvalidField('ealgos', sprintf('A valid key length must be selected for encryption algorithm %s.', Catalog::ENCRYPTION[$name][0]));
			}
			$ealgos[$name] = $lengths === [] ? null : $keylen;
		}
		$halgos = [];
		foreach (is_array($v['halgos'] ?? null) ? $v['halgos'] : [] as $hash) {
			if (!is_string($hash) || !array_key_exists($hash, Catalog::P2_HASH)) {
				throw new InvalidField('halgos', 'A valid hash algorithm must be selected.');
			}
			$halgos[] = $hash;
		}
		$pfs = $s('pfsgroup');
		if ($pfs !== '' && !array_key_exists($pfs, Catalog::pfsGroups())) {
			throw new InvalidField('pfsgroup', 'A valid PFS key group must be selected.');
		}
		if ($tunnel) {
			$this->network('localid', 'local', $local, $mode, true);
			if ($nat['address'] !== '') {
				$this->natNetwork($nat, $local, $mode);
			}
			if (!$mobile) {
				$this->network('remoteid', 'remote', $remote, $mode, false);
			}
		}
		$localCidr = Selectors::cidr($local, false, $mode, $this->host);
		$remoteCidr = Selectors::cidr($remote, false, $mode, $this->host);
		$uniq = $old !== null ? IpsecSection::str($old, 'uniqid') : self::newUniqid();
		if ($mobile) {
			if ($mode === 'vti') {
				throw new InvalidField('mode', 'VTI is not compatible with mobile IPsec.');
			}
			foreach ($ipsec->phase2() as $other) {
				if (IpsecSection::flag($other, 'mobile') && IpsecSection::str($other, 'uniqid') !== $uniq
					&& Selectors::cidr(is_array($other['localid'] ?? null) ? $other['localid'] : [], false, IpsecSection::str($other, 'mode'), $this->host) === $localCidr) {
					throw new InvalidField('localid_type', 'Phase2 with this Local Network is already defined for mobile clients.');
				}
			}
		} else {
			foreach ($ipsec->phase2Of($ikeid) as $other) {
				if (!IpsecSection::flag($other, 'mobile') && IpsecSection::str($other, 'uniqid') !== $uniq
					&& Selectors::cidr(is_array($other['localid'] ?? null) ? $other['localid'] : [], false, IpsecSection::str($other, 'mode'), $this->host) === $localCidr
					&& Selectors::cidr(is_array($other['remoteid'] ?? null) ? $other['remoteid'] : [], false, IpsecSection::str($other, 'mode'), $this->host) === $remoteCidr) {
					throw new InvalidField('remoteid_address', 'Phase2 with this Local/Remote networks combination is already defined for this Phase1.');
				}
			}
			if ($vtiSwitched && TunnelCatalog::vtiAssigned($document, $ipsec, $old)) {
				throw new InvalidField('mode', 'Cannot switch away from VTI while the interface is assigned. Remove the interface assignment before switching away from VTI.');
			}
			$gateway = IpsecSection::str($p1, 'remote-gateway');
			if (filter_var($gateway, FILTER_VALIDATE_IP) !== false) {
				$family = IpsecSection::str($p1, 'protocol') === 'inet6' ? 'inet6' : 'inet';
				$outside = $this->host->address(IpsecSection::str($p1, 'interface') ?: 'wan', $family);
				if (in_array($mode, ['tunnel', 'tunnel6'], true) && $outside !== '' && self::covers($localCidr, $outside) && self::covers($remoteCidr, $gateway)) {
					throw new InvalidField('localid_type',
						'The local and remote networks of a phase 2 entry cannot overlap the outside of the tunnel (interface and remote gateway) configured in its phase 1.');
				}
				if ($mode === 'vti' && in_array($gateway, ['0.0.0.0', '::'], true)) {
					throw new InvalidField('mode', 'A remote gateway address of "0.0.0.0" or "::" is not compatible with a child Phase 2 in VTI mode.');
				}
			}
		}
		if ($proto === 'esp') {
			if ($ealgos === []) {
				throw new InvalidField('ealgos', 'At least one encryption algorithm must be selected.');
			}
			foreach (array_keys($ealgos) as $name) {
				if ($halgos === [] && !Catalog::aead($name)) {
					throw new InvalidField('halgos', 'At least one hashing algorithm needs to be selected.');
				}
			}
		}
		$lifetime = $s('lifetime');
		$rekey = $s('rekey_time');
		$rand = $s('rand_time');
		foreach (['lifetime' => [$lifetime, 'Life Time'], 'rekey_time' => [$rekey, 'Rekey Time'], 'rand_time' => [$rand, 'Rand Time']] as $field => [$value, $label]) {
			if ($value !== '' && !ctype_digit($value)) {
				throw new InvalidField($field, $label . ' must be an integer.');
			}
		}
		if ($lifetime !== '' && $lifetime !== '0') {
			if ($rekey !== '' && $rekey !== '0' && $rekey === $lifetime) {
				throw new InvalidField('lifetime', 'Life Time cannot be set to the same value as Rekey Time.');
			}
			if ((int)$rekey > (int)$lifetime) {
				throw new InvalidField('lifetime', 'Life Time must be larger than Rekey Time.');
			}
		}
		$ping = $s('pinghost');
		if ($ping !== '' && filter_var($ping, FILTER_VALIDATE_IP) === false) {
			throw new InvalidField('pinghost', 'Automatically ping host must be an IP address.');
		}
		if ($mode === 'vti' && $disabled) {
			throw new InvalidField('disabled', 'Cannot disable a VTI Phase 2 while the interface is assigned. Remove the interface assignment before disabling this P2.');
		}
		$idPairs = static function (array $id): array {
			return match ($id['type']) {
				'address' => [['type', 'address'], ['address', $id['address']]],
				'network' => [['type', 'network'], ['address', $id['address']], ['netbits', $id['netbits']]],
				default => [['type', $id['type']]],
			};
		};
		$algoPairs = [];
		foreach (Catalog::ENCRYPTION as $name => $unused) {
			if (array_key_exists($name, $ealgos)) {
				$algoPairs[] = ['encryption-algorithm-option', $ealgos[$name] === null ? [['name', $name]] : [['name', $name], ['keylen', $ealgos[$name]]]];
			}
		}
		$reqid = $old !== null && IpsecSection::str($old, 'reqid') !== '' ? IpsecSection::str($old, 'reqid') : self::newReqid($ipsec);
		$pairs = [['ikeid', $ikeid], ['uniqid', $uniq], ['mode', $mode], ['disabled', $disabled], ['reqid', $reqid]];
		if ($tunnel) {
			if ($nat['address'] !== '') {
				$pairs[] = ['natlocalid', $idPairs($nat)];
			}
			$pairs[] = ['localid', $idPairs($local)];
			$pairs[] = ['remoteid', $idPairs($remote)];
		}
		$pairs[] = ['protocol', $proto];
		array_push($pairs, ...$algoPairs);
		foreach ($halgos as $hash) {
			$pairs[] = ['hash-algorithm-option', $hash];
		}
		array_push($pairs, ['pfsgroup', $pfs], ['lifetime', $lifetime], ['rekey_time', $rekey], ['rand_time', $rand], ['pinghost', $ping],
			['keepalive', $b('keepalive') ? 'enabled' : 'disabled'], ['descr', $s('descr')], ['mobile', $mobile]);
		$record = $old !== null ? TunnelCatalog::phase2Element($document, $uniq) : IpsecDom::insert(IpsecDom::section($document), 'phase2');
		IpsecDom::rebuild($record, $pairs, self::MANAGED);
		return $uniq;
	}

	/** @param array{type:string,address:string,netbits:string} $id */
	private function network(string $prefix, string $side, array $id, string $mode, bool $local): void {
		$max = str_contains($id['address'], ':') ? 128 : 32;
		switch ($id['type']) {
			case 'network':
				if (!ctype_digit($id['netbits']) || (int)$id['netbits'] > $max) {
					throw new InvalidField($prefix . '_netbits', "A valid $side network bit count must be specified.");
				}
				// no break: a network also needs a valid address
			case 'address':
				if (filter_var($id['address'], FILTER_VALIDATE_IP) === false) {
					throw new InvalidField($prefix . '_address', "A valid $side network IP address must be specified.");
				}
				$v6 = str_contains($id['address'], ':');
				if ($mode !== 'vti' && !$v6 && $mode !== 'tunnel') {
					throw new InvalidField($prefix . '_address', 'An IPv4 ' . $side . ($local ? ' address' : ' network') . ' was specified but the mode is not set to tunnel');
				}
				if ($mode !== 'vti' && $v6 && $mode !== 'tunnel6') {
					throw new InvalidField($prefix . '_address', 'An IPv6 ' . $side . ($local ? ' address' : ' network') . ' was specified but the mode is not set to tunnel6');
				}
				break;
			default:
				if ($mode === 'vti') {
					throw new InvalidField($prefix . '_type',
						'VTI requires a valid local network or IP address for its endpoint address, it cannot use a network macro for a different interface (e.g. LAN).');
				}
				if ($local && Selectors::cidr($id, false, $mode, $this->host) === '') {
					throw new InvalidField($prefix . '_type', 'Invalid Local Network. ' . strtoupper($id['type']) . ' has no subnet.');
				}
		}
	}

	/** @param array{type:string,address:string,netbits:string} $nat @param array{type:string,address:string,netbits:string} $local */
	private function natNetwork(array $nat, array $local, string $mode): void {
		if ($nat['type'] === 'network') {
			if (!ctype_digit($nat['netbits'])) {
				throw new InvalidField('natlocalid_netbits', 'A valid NAT local network bit count must be specified.');
			}
			if ($local['type'] === 'address') {
				throw new InvalidField('natlocalid_type', 'A network type address cannot be configured for NAT while only an address type is selected for local source.');
			}
			$localBits = $local['type'] === 'network' ? $local['netbits'] : (explode('/', Selectors::cidr($local, false, $mode, $this->host))[1] ?? '');
			$single = ($mode === 'tunnel' && $nat['netbits'] === '32') || ($mode === 'tunnel6' && $nat['netbits'] === '128');
			if (!$single && $localBits !== '' && $nat['netbits'] !== $localBits) {
				throw new InvalidField('natlocalid_netbits', 'Local network subnet size and NAT local network subnet size cannot be different.');
			}
		}
		if (in_array($nat['type'], ['network', 'address'], true)) {
			if (filter_var($nat['address'], FILTER_VALIDATE_IP) === false) {
				throw new InvalidField('natlocalid_address', 'A valid NAT local network IP address must be specified.');
			}
			$v6 = str_contains($nat['address'], ':');
			if (!$v6 && $mode !== 'tunnel') {
				throw new InvalidField('natlocalid_address', 'A valid NAT local network IPv4 address must be specified or Mode needs to be changed to IPv6');
			}
			if ($v6 && $mode !== 'tunnel6') {
				throw new InvalidField('natlocalid_address', 'A valid NAT local network IPv6 address must be specified or Mode needs to be changed to IPv4');
			}
		}
	}

	/** Whether a selector (address or network) contains the host. */
	private static function covers(string $selector, string $host): bool {
		if ($selector === '') {
			return false;
		}
		return str_contains($selector, '/') ? Selectors::contains($selector, $host) : $selector === $host;
	}

	/** The lowest free reqid (ipsec_new_reqid()). */
	public static function newReqid(IpsecSection $ipsec): string {
		$used = array_flip(array_map(static fn(array $p2): string => IpsecSection::str($p2, 'reqid'), $ipsec->phase2()));
		for ($i = 1; $i < 16000; ++$i) {
			if (!isset($used[(string)$i])) {
				return (string)$i;
			}
		}
		throw new InvalidField('reqid', 'No free reqid is left.');
	}

	/** A 13-hex-digit identifier from uniqid(), as 1.2 stored it. */
	public static function newUniqid(): string {
		return uniqid();
	}
}
