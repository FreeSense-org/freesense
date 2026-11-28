<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Ipsec;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\PrivateServiceState;
use FreeSense\Vpn\Ipsec\IpsecApply;
use FreeSense\Vpn\Ipsec\IpsecSection;
use FreeSense\Vpn\Ipsec\IpsecService;
use FreeSense\Vpn\Ipsec\SetkeyDump;
use FreeSense\Vpn\Ipsec\SwanctlWriter;
use InvalidArgumentException;
use RuntimeException;

/**
 * Status > IPsec connect and disconnect (pinned status_ipsec.php act=connect|disconnect, type=ike|child|all): connect a
 * phase 1, a child SA or a phase 1 with all of its children; disconnect an IKE or child SA by name or unique id. Also the SADs
 * tab's delete (status_ipsec_sad.php act=del).
 */
enum IpsecControlForm: string implements SystemCommand {
	case Control = 'controlIpsec';
	case DeleteSa = 'deleteIpsecSa';

	public const string PAGE = '/status/ipsec';

	public function path(): string {
		return '/api/v1' . self::PAGE . ($this === self::Control ? '/control' : '/sad/delete');
	}

	public function permission(): ApiPermission {
		return $this === self::Control ? ApiPermission::ControlIpsec : ApiPermission::DeleteIpsecSa;
	}

	public function schema(?DOMDocument $document = null): array {
		if ($this === self::DeleteSa) {
			$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path(), 'confirmation' => 'Delete this security association?', 'fields' => [
				'src' => ['type' => 'string', 'required' => true, 'maxBytes' => 54, 'label' => 'Source'],
				'dst' => ['type' => 'string', 'required' => true, 'maxBytes' => 54, 'label' => 'Destination'],
				'proto' => ['type' => 'enum', 'required' => true, 'label' => 'Protocol', 'choices' => ['esp', 'ah', 'ipcomp', 'esp-udp']],
				'spi' => ['type' => 'string', 'required' => true, 'maxBytes' => 10, 'label' => 'SPI'],
			]];
			$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
			return $schema;
		}
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path(), 'fields' => [
			'action' => ['type' => 'enum', 'required' => true, 'label' => 'Action', 'choices' => ['connect', 'disconnect']],
			'type' => ['type' => 'enum', 'required' => true, 'label' => 'Type', 'choices' => ['ike', 'child', 'all']],
			'conid' => ['type' => 'string', 'required' => true, 'maxBytes' => 32, 'label' => 'Connection'],
			'uniqueid' => ['type' => 'string', 'required' => false, 'maxBytes' => 10, 'label' => 'Unique ID'],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		if ($this === self::DeleteSa) {
			return $this->deleteSa($store, $values, $authorize);
		}
		try {
			IpsecService::requireConnection($values['conid']);
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', ['conid' => $error->getMessage()]);
		}
		return $store->withLockedDocument(function (DOMDocument $document) use ($authorize, $values): array {
			$authorize($document);
			if (PHP_OS !== 'FreeBSD') {
				throw new FormError(503, 'service_unavailable', 'Controlling IPsec requires FreeBSD.');
			}
			$service = new IpsecService(new PrivateServiceState(IpsecApply::STATE));
			try {
				if ($values['action'] === 'disconnect') {
					$service->terminate($values['type'] === 'ike' ? 'ike' : 'child', $values['conid'], (string)($values['uniqueid'] ?? ''));
					return ['message' => 'Disconnect requested.'];
				}
				foreach (self::children(new IpsecSection($document), $values['type'], $values['conid']) as [$type, $name]) {
					$service->initiate($type, $name);
				}
				return ['message' => 'Connect requested.'];
			} catch (RuntimeException $error) {
				throw new FormError(503, 'service_unavailable', $error->getMessage());
			}
		});
	}

	/** @param array<string,mixed> $values */
	private function deleteSa(ConfigurationStore $store, array $values, callable $authorize): array {
		$proto = $values['proto'] === 'esp-udp' ? 'esp' : $values['proto'];
		try {
			SetkeyDump::deleteCommand($values['src'], $values['dst'], $proto, $values['spi']);
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', ['spi' => $error->getMessage()]);
		}
		return $store->withLockedDocument(function (DOMDocument $document) use ($authorize, $values, $proto): array {
			$authorize($document);
			if (PHP_OS !== 'FreeBSD') {
				throw new FormError(503, 'service_unavailable', 'Deleting a security association requires FreeBSD.');
			}
			try {
				(new SetkeyDump())->delete($values['src'], $values['dst'], $proto, $values['spi']);
			} catch (RuntimeException $error) {
				throw new FormError(503, 'service_unavailable', $error->getMessage());
			}
			return ['message' => 'Security association deleted.'];
		});
	}

	/** What to initiate (ipsec_initiate_by_conid()): `all` expands to the child names of the phase 1. @return list<array{string,string}> */
	public static function children(IpsecSection $ipsec, string $type, string $conid): array {
		if ($type !== 'all') {
			return [[$type, $conid]];
		}
		$ikeid = $conid === 'con-mobile' ? '' : explode('_', substr($conid, 3))[0];
		$p1 = $ipsec->phase1ById($ikeid);
		if ($p1 === null) {
			return [];
		}
		if (IpsecSection::str($p1, 'iketype') === 'ikev2' && !IpsecSection::flag($p1, 'splitconn')) {
			return [['child', SwanctlWriter::connectionId($p1)]];
		}
		return array_map(static fn(array $p2): array => ['child', SwanctlWriter::connectionId($p1, $p2)],
			array_values(array_filter($ipsec->phase2Of($ikeid), static fn(array $p2): bool => !IpsecSection::flag($p2, 'disabled'))));
	}
}
