<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Ipsec;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Vpn\Ipsec\Catalog;
use FreeSense\Vpn\Ipsec\IpsecApply;
use FreeSense\Vpn\Ipsec\NativeIpsecHost;
use FreeSense\Vpn\Ipsec\Phase1Editor;
use FreeSense\Vpn\Ipsec\Phase2Editor;
use FreeSense\Vpn\Ipsec\TunnelCatalog;
use InvalidArgumentException;

/**
 * VPN > IPsec > Tunnels commands: save a phase 1 or phase 2 entry (the pinned edit pages, here modal editors), the list
 * actions (delete, enable/disable, move) and Apply Changes. Saves stage the change in the configuration like 1.2 marked the
 * "ipsec" subsystem dirty; Apply writes the strongSwan configuration and reloads charon and the firewall.
 */
enum IpsecTunnelForm: string implements SystemCommand {
	case SavePhase1 = 'saveIpsecPhase1';
	case SavePhase2 = 'saveIpsecPhase2';
	case Action = 'ipsecTunnelAction';
	case Apply = 'applyIpsec';

	public const string PAGE = '/vpn/ipsec';
	public const string PATH = '/api/v1' . self::PAGE;
	public const array ACTIONS = ['delete-phase1', 'delete-phase2', 'toggle-phase1', 'toggle-phase2', 'move-up', 'move-down'];

	public function path(): string {
		return self::PATH . match ($this) {
			self::SavePhase1 => '/phase1', self::SavePhase2 => '/phase2', self::Action => '/action', self::Apply => '/apply',
		};
	}

	public function permission(): ApiPermission {
		return match ($this) {
			self::SavePhase1 => ApiPermission::EditIpsecPhase1, self::SavePhase2 => ApiPermission::EditIpsecPhase2, default => ApiPermission::EditIpsec,
		};
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		$labels = IpsecFields::labels($document);
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path()];
		switch ($this) {
			case self::SavePhase1:
				$fields['ikeid'] = ['type' => 'string', 'required' => false, 'maxBytes' => 5, 'label' => 'IKE ID'];
				$fields['mobile'] = ['type' => 'boolean', 'required' => false, 'label' => 'Mobile client'];
				$fields += IpsecFields::phase1($document);
				$schema['choiceLabels'] = array_intersect_key($labels, $fields);
				break;
			case self::SavePhase2:
				$fields['uniqid'] = ['type' => 'string', 'required' => false, 'maxBytes' => 32, 'label' => 'Unique Identifier'];
				$fields['ikeid'] = ['type' => 'string', 'required' => false, 'maxBytes' => 5, 'label' => 'IKE ID'];
				$fields += IpsecFields::phase2($document);
				$schema['choiceLabels'] = ['mode' => Catalog::P2_MODES] + array_intersect_key($labels, array_diff_key($fields, ['mode' => true]));
				break;
			case self::Action:
				$fields['action'] = ['type' => 'enum', 'required' => true, 'label' => 'Action', 'choices' => self::ACTIONS];
				$fields['target'] = ['type' => 'string', 'required' => true, 'maxBytes' => 32, 'label' => 'Entry'];
				break;
			case self::Apply:
				break;
		}
		$schema['fields'] = $fields;
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		if ($this === self::Apply) {
			try {
				return IpsecApply::run($store, $authorize);
			} catch (\RuntimeException $error) {
				throw new FormError(503, 'service_unavailable', $error->getMessage());
			}
		}
		try {
			return $store->editDocument(function (DOMDocument $document) use ($authorize, $values): array {
				$authorize($document);
				TunnelCatalog::requireRevision($document, $values['revision']);
				$id = static fn(string $key): ?string => is_string($values[$key] ?? null) && $values[$key] !== '' ? $values[$key] : null;
				switch ($this) {
					case self::SavePhase1:
						$ikeid = (new Phase1Editor(IpsecFields::endpoints($document)))->save($document, $id('ikeid'), $values);
						return ['ikeid' => $ikeid, 'message' => 'Phase 1 saved. Apply the changes to activate them.'];
					case self::SavePhase2:
						$host = new NativeIpsecHost($document, self::snapshot());
						$uniqid = (new Phase2Editor(IpsecFields::interfaces($document), $host))->save($document, $id('uniqid'), $values);
						return ['uniqid' => $uniqid, 'message' => 'Phase 2 saved. Apply the changes to activate them.'];
					default:
						$target = (string)$values['target'];
						try {
							match ($values['action']) {
								'delete-phase1' => TunnelCatalog::deletePhase1($document, $target),
								'delete-phase2' => TunnelCatalog::deletePhase2($document, $target),
								'toggle-phase1' => TunnelCatalog::togglePhase1($document, $target),
								'toggle-phase2' => TunnelCatalog::togglePhase2($document, $target),
								'move-up' => TunnelCatalog::movePhase1($document, $target, 'up'),
								'move-down' => TunnelCatalog::movePhase1($document, $target, 'down'),
							};
						} catch (\FreeSense\Validation\InvalidField $error) {
							throw new \FreeSense\Validation\InvalidField('target', $error->getMessage());
						}
						return ['message' => 'Saved configuration changes for IPsec tunnels. Apply the changes to activate them.'];
				}
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the IPsec settings.');
		}
	}

	/** The kernel interface snapshot, or an empty one off FreeBSD (tests and portable checks). */
	public static function snapshot(): \FreeSense\Network\Interfaces\InterfaceSnapshot {
		return PHP_OS === 'FreeBSD' ? (new SnapshotCollector())->collect() : \FreeSense\Network\Interfaces\InterfaceSnapshot::fromRows([]);
	}
}
