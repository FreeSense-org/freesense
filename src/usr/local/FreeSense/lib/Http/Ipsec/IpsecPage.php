<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Ipsec;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Vpn\Ipsec\AdvancedSettingsEditor;
use FreeSense\Vpn\Ipsec\Catalog;
use FreeSense\Vpn\Ipsec\IpsecApply;
use FreeSense\Vpn\Ipsec\IpsecSection;
use FreeSense\Vpn\Ipsec\MobileClientsEditor;
use FreeSense\Vpn\Ipsec\NativeIpsecHost;
use FreeSense\Vpn\Ipsec\Phase1Editor;
use FreeSense\Vpn\Ipsec\Phase2Editor;
use FreeSense\Vpn\Ipsec\PreSharedKeys;
use FreeSense\Vpn\Ipsec\TunnelCatalog;

/**
 * Read operations of VPN > IPsec: the tunnel list with nested phase 2 rows and the editors' values (secrets are never
 * returned: a stored key is reported as set), Mobile Clients, Pre-Shared Keys and Advanced Settings. Every answer carries
 * the section revision and whether saved changes still need Apply.
 */
final readonly class IpsecPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$base = IpsecTunnelForm::PATH;
		$common = ['revision' => TunnelCatalog::revision($document), 'pending' => PHP_OS === 'FreeBSD' && IpsecApply::pending($document),
			'installed' => \FreeSense\Vpn\Ipsec\IpsecService::installed(), 'labels' => IpsecFields::labels($document)];
		$host = new NativeIpsecHost($document, IpsecTunnelForm::snapshot());
		$ipsec = new IpsecSection($document);
		if ($path === $base) {
			return new ManagementResponse(200, ['data' => TunnelCatalog::snapshot($document, $host) + $common]);
		}
		if ($path === $base . '/mobile') {
			return new ManagementResponse(200, ['data' => ['values' => MobileClientsEditor::values($document),
				'sources' => MobileClientsEditor::userSources($document), 'groups' => MobileClientsEditor::authGroups($document),
				'hasMobilePhase1' => count(array_filter($ipsec->phase1(), static fn(array $p1): bool => IpsecSection::flag($p1, 'mobile'))) > 0] + $common]);
		}
		if ($path === $base . '/keys') {
			return new ManagementResponse(200, ['data' => PreSharedKeys::snapshot($document) + $common]);
		}
		if (str_starts_with($path, $base . '/keys/edit')) {
			$id = substr($path, strlen($base . '/keys/edit/'));
			$row = $id === '' || $id === false ? null : PreSharedKeys::editor($document, $id);
			if ($id !== '' && $id !== false && $row === null) {
				return ManagementResponse::error(404, 'not_found', 'The selected pre-shared key is unavailable.');
			}
			return new ManagementResponse(200, ['data' => ['row' => $row] + $common]);
		}
		if ($path === $base . '/advanced') {
			return new ManagementResponse(200, ['data' => ['values' => AdvancedSettingsEditor::values($document)] + $common]);
		}
		if (str_starts_with($path, $base . '/phase1/edit')) {
			$id = (string)substr($path, strlen($base . '/phase1/edit/'));
			$dup = ($query['dup'] ?? '') !== '' ? (string)$query['dup'] : '';
			$p1 = $ipsec->phase1ById($id !== '' ? $id : $dup);
			if (($id !== '' || $dup !== '') && $p1 === null) {
				return ManagementResponse::error(404, 'not_found', 'The selected phase 1 entry is unavailable.');
			}
			return new ManagementResponse(200, ['data' => ['values' => self::phase1Values($p1, $dup !== '', ($query['mobile'] ?? '') === '1'),
				'ikeid' => $id, 'mobile' => $p1 !== null ? IpsecSection::flag($p1, 'mobile') : ($query['mobile'] ?? '') === '1',
				'pskSet' => $p1 !== null && IpsecSection::str($p1, 'pre-shared-key') !== '',
				'authMethods' => Catalog::authMethods($p1 !== null ? IpsecSection::flag($p1, 'mobile') : ($query['mobile'] ?? '') === '1', $ipsec->has('pkcs11support')),
				'interfaces' => IpsecFields::endpoints($document)] + $common]);
		}
		if (str_starts_with($path, $base . '/phase2/edit')) {
			$uniqid = (string)substr($path, strlen($base . '/phase2/edit/'));
			$p2 = null;
			foreach ($ipsec->phase2() as $entry) {
				if (IpsecSection::str($entry, 'uniqid') === $uniqid) {
					$p2 = $entry;
				}
			}
			if ($uniqid !== '' && $p2 === null) {
				return ManagementResponse::error(404, 'not_found', 'The selected phase 2 entry is unavailable.');
			}
			$ikeid = $p2 !== null ? IpsecSection::str($p2, 'ikeid') : (string)($query['ikeid'] ?? '');
			$p1 = $ipsec->phase1ById($ikeid);
			if ($p1 === null) {
				return ManagementResponse::error(404, 'not_found', 'The phase 1 entry of this phase 2 is unavailable.');
			}
			return new ManagementResponse(200, ['data' => ['values' => self::phase2Values($p2), 'uniqid' => $uniqid, 'ikeid' => $ikeid,
				'mobile' => IpsecSection::flag($p1, 'mobile'), 'phase1' => IpsecSection::str($p1, 'descr'),
				'localTypes' => (new Phase2Editor(IpsecFields::interfaces($document), $host))->localTypes()] + $common]);
		}
		return ManagementResponse::error(404, 'not_found', 'Unknown IPsec page.');
	}

	/** @param array<string,mixed>|null $p1 @return array<string,mixed> the editor values (pinned ipsec_p1_form() defaults for a new entry) */
	public static function phase1Values(?array $p1, bool $dup, bool $mobile): array {
		if ($p1 === null) {
			return ['descr' => '', 'disabled' => false, 'iketype' => 'ikev2', 'mode' => $mobile ? 'aggressive' : 'main', 'protocol' => 'inet', 'interface' => 'wan',
				'remotegw' => '', 'authentication_method' => $mobile ? 'xauth_psk_server' : 'pre_shared_key', 'pskey' => '', 'certref' => '', 'pkcs11certref' => '',
				'pkcs11pin' => '', 'caref' => '', 'myid_type' => 'myaddress', 'myid_data' => '', 'peerid_type' => $mobile ? 'any' : 'peeraddress', 'peerid_data' => '',
				'encryption' => [['algorithm' => 'aes', 'keylen' => '128', 'hash' => 'sha256', 'prf' => 'sha256', 'dhgroup' => '14']], 'prfselect_enable' => false,
				'lifetime' => '28800', 'rekey_time' => '', 'reauth_time' => '', 'rand_time' => '', 'startaction' => '', 'closeaction' => '',
				'dpd_enable' => true, 'dpd_delay' => '10', 'dpd_maxfail' => '5', 'nat_traversal' => 'on', 'mobike' => 'off', 'ikeport' => '', 'nattport' => '',
				'gw_duplicates' => false, 'splitconn' => false, 'tfc_enable' => false, 'tfc_bytes' => ''];
		}
		$s = static fn(string $k): string => IpsecSection::str($p1, $k);
		$items = [];
		foreach (is_array($p1['encryption']['item'] ?? null) ? $p1['encryption']['item'] : [] as $item) {
			if (is_array($item)) {
				$algo = is_array($item['encryption-algorithm'] ?? null) ? $item['encryption-algorithm'] : [];
				$items[] = ['algorithm' => IpsecSection::str($algo, 'name'), 'keylen' => IpsecSection::str($algo, 'keylen'), 'hash' => IpsecSection::str($item, 'hash-algorithm'),
					'prf' => IpsecSection::str($item, 'prf-algorithm') ?: IpsecSection::str($item, 'hash-algorithm'), 'dhgroup' => IpsecSection::str($item, 'dhgroup')];
			}
		}
		$dpd = $s('dpd_delay') !== '' && $s('dpd_maxfail') !== '';
		return ['descr' => $s('descr'), 'disabled' => IpsecSection::flag($p1, 'disabled'), 'iketype' => $s('iketype') ?: 'ikev1', 'mode' => $s('mode') ?: 'main',
			'protocol' => $s('protocol') ?: 'inet', 'interface' => $s('interface') ?: 'wan', 'remotegw' => $s('remote-gateway'),
			'authentication_method' => $s('authentication_method'), 'pskey' => '', 'certref' => $s('certref'), 'pkcs11certref' => $s('pkcs11certref'), 'pkcs11pin' => '',
			'caref' => $s('caref'), 'myid_type' => $s('myid_type') ?: 'myaddress', 'myid_data' => $s('myid_data'), 'peerid_type' => $s('peerid_type') ?: 'peeraddress',
			'peerid_data' => $s('peerid_data'), 'encryption' => $items, 'prfselect_enable' => $s('prfselect_enable') === 'yes'
				|| IpsecSection::flag($p1, 'prfselect_enable') && $s('prfselect_enable') !== '',
			'lifetime' => $s('lifetime'), 'rekey_time' => $s('rekey_time'), 'reauth_time' => $s('reauth_time'), 'rand_time' => $s('rand_time'),
			'startaction' => $s('startaction'), 'closeaction' => $s('closeaction'), 'dpd_enable' => $dpd, 'dpd_delay' => $dpd ? $s('dpd_delay') : '10',
			'dpd_maxfail' => $dpd ? $s('dpd_maxfail') : '5', 'nat_traversal' => $s('nat_traversal') ?: 'on', 'mobike' => $s('mobike') ?: 'off',
			'ikeport' => $s('ikeport'), 'nattport' => $s('nattport'), 'gw_duplicates' => IpsecSection::flag($p1, 'gw_duplicates'),
			'splitconn' => IpsecSection::flag($p1, 'splitconn'), 'tfc_enable' => IpsecSection::flag($p1, 'tfc_enable'), 'tfc_bytes' => $s('tfc_bytes')]
			+ ($dup ? ['descr' => $s('descr'), 'disabled' => false] : []);
	}

	/** @param array<string,mixed>|null $p2 @return array<string,mixed> (pinned ipsec_p2_form() defaults for a new entry) */
	public static function phase2Values(?array $p2): array {
		if ($p2 === null) {
			return ['descr' => '', 'disabled' => false, 'mode' => 'tunnel', 'localid_type' => 'lan', 'localid_address' => '', 'localid_netbits' => '',
				'natlocalid_type' => 'none', 'natlocalid_address' => '', 'natlocalid_netbits' => '', 'remoteid_type' => 'network', 'remoteid_address' => '',
				'remoteid_netbits' => '', 'proto' => 'esp', 'ealgos' => [['algorithm' => 'aes', 'keylen' => '128'], ['algorithm' => 'aes128gcm', 'keylen' => '128']],
				'halgos' => ['hmac_sha256'], 'pfsgroup' => '14', 'lifetime' => '3600', 'rekey_time' => '', 'rand_time' => '', 'pinghost' => '', 'keepalive' => false];
		}
		$id = static fn(string $k): array => is_array($p2[$k] ?? null) ? $p2[$k] : [];
		$ealgos = [];
		foreach (is_array($p2['encryption-algorithm-option'] ?? null) ? $p2['encryption-algorithm-option'] : [] as $algo) {
			if (is_array($algo)) {
				$ealgos[] = ['algorithm' => IpsecSection::str($algo, 'name'), 'keylen' => IpsecSection::str($algo, 'keylen')];
			}
		}
		return ['descr' => IpsecSection::str($p2, 'descr'), 'disabled' => IpsecSection::flag($p2, 'disabled'), 'mode' => IpsecSection::str($p2, 'mode'),
			'localid_type' => IpsecSection::str($id('localid'), 'type'), 'localid_address' => IpsecSection::str($id('localid'), 'address'),
			'localid_netbits' => IpsecSection::str($id('localid'), 'netbits'), 'natlocalid_type' => IpsecSection::str($id('natlocalid'), 'type') ?: 'none',
			'natlocalid_address' => IpsecSection::str($id('natlocalid'), 'address'), 'natlocalid_netbits' => IpsecSection::str($id('natlocalid'), 'netbits'),
			'remoteid_type' => IpsecSection::str($id('remoteid'), 'type'), 'remoteid_address' => IpsecSection::str($id('remoteid'), 'address'),
			'remoteid_netbits' => IpsecSection::str($id('remoteid'), 'netbits'), 'proto' => IpsecSection::str($p2, 'protocol'), 'ealgos' => $ealgos,
			'halgos' => array_values(array_filter(is_array($p2['hash-algorithm-option'] ?? null) ? $p2['hash-algorithm-option'] : [], 'is_string')),
			'pfsgroup' => IpsecSection::str($p2, 'pfsgroup'), 'lifetime' => IpsecSection::str($p2, 'lifetime'), 'rekey_time' => IpsecSection::str($p2, 'rekey_time'),
			'rand_time' => IpsecSection::str($p2, 'rand_time'), 'pinghost' => IpsecSection::str($p2, 'pinghost'), 'keepalive' => IpsecSection::str($p2, 'keepalive') === 'enabled'];
	}
}
