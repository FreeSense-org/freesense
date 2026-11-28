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
use FreeSense\Vpn\Ipsec\AdvancedSettingsEditor;
use FreeSense\Vpn\Ipsec\Catalog;
use FreeSense\Vpn\Ipsec\IpsecApply;
use FreeSense\Vpn\Ipsec\MobileClientsEditor;
use FreeSense\Vpn\Ipsec\PreSharedKeys;
use FreeSense\Vpn\Ipsec\TunnelCatalog;
use InvalidArgumentException;

/**
 * VPN > IPsec settings tabs: Mobile Clients (staged until Apply, like 1.2), Pre-Shared Keys (add, edit, delete; staged) and
 * Advanced Settings (applied at once, like the pinned page, restarting charon when a changed option needs it).
 */
enum IpsecSettingsForm: string implements SystemCommand {
	case SaveMobile = 'saveIpsecMobile';
	case SaveKey = 'saveIpsecKey';
	case RemoveKey = 'removeIpsecKey';
	case SaveAdvanced = 'saveIpsecSettings';

	public const string MOBILE = '/vpn/ipsec/mobile';
	public const string KEYS = '/vpn/ipsec/keys';
	public const string ADVANCED = '/vpn/ipsec/advanced';

	public function path(): string {
		return '/api/v1' . match ($this) {
			self::SaveMobile => self::MOBILE, self::SaveKey => self::KEYS . '/save', self::RemoveKey => self::KEYS . '/remove', self::SaveAdvanced => self::ADVANCED,
		};
	}

	public function permission(): ApiPermission {
		return match ($this) {
			self::SaveMobile => ApiPermission::EditIpsecMobile, self::SaveKey => ApiPermission::EditIpsecKey,
			self::RemoveKey => ApiPermission::RemoveIpsecKey, self::SaveAdvanced => ApiPermission::EditIpsecSettings,
		};
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		$labels = IpsecFields::labels($document);
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path()];
		switch ($this) {
			case self::SaveMobile:
				$fields += IpsecFields::mobile($document);
				$schema['choiceLabels'] = ['pfs_group' => $labels['pfs_group']];
				break;
			case self::SaveKey:
				$fields['id'] = ['type' => 'string', 'required' => false, 'maxBytes' => 5, 'label' => 'Entry'];
				$fields += IpsecFields::key();
				$schema['choiceLabels'] = ['type' => $labels['type'], 'ident_type' => $labels['ident_type']];
				break;
			case self::RemoveKey:
				$fields['id'] = ['type' => 'string', 'required' => true, 'maxBytes' => 5, 'label' => 'Entry'];
				$schema['confirmation'] = 'Delete this pre-shared key?';
				break;
			case self::SaveAdvanced:
				$fields += IpsecFields::advanced();
				$schema['choiceLabels'] = ['uniqueids' => Catalog::UNIQUE_IDS, 'filtermode' => Catalog::FILTER_MODES];
				break;
		}
		$schema['fields'] = $fields;
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			$restart = $store->editDocument(function (DOMDocument $document) use ($authorize, $values): bool {
				$authorize($document);
				TunnelCatalog::requireRevision($document, $values['revision']);
				$id = is_string($values['id'] ?? null) && $values['id'] !== '' ? $values['id'] : null;
				return match ($this) {
					self::SaveMobile => (static function () use ($document, $values): bool { MobileClientsEditor::save($document, $values); return false; })(),
					self::SaveKey => (static function () use ($document, $id, $values): bool { PreSharedKeys::save($document, $id, $values); return false; })(),
					self::RemoveKey => (static function () use ($document, $id): bool { PreSharedKeys::delete($document, (string)$id); return false; })(),
					self::SaveAdvanced => AdvancedSettingsEditor::save($document, $values),
				};
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the IPsec settings.');
		}
		if ($this !== self::SaveAdvanced) {
			return ['message' => match ($this) {
				self::SaveMobile => 'Saved IPsec Mobile Clients configuration. Apply the changes to activate them.',
				self::RemoveKey => 'Deleted IPsec Pre-Shared Key. Apply the changes to activate it.',
				default => 'Saved IPsec Pre-Shared Key. Apply the changes to activate it.',
			}];
		}
		if (PHP_OS !== 'FreeBSD') {
			return ['message' => 'Saved IPsec advanced settings.', 'applied' => false];
		}
		try {
			$report = IpsecApply::run($store, static fn() => null, $restart);
		} catch (\RuntimeException $error) {
			return ['message' => 'Saved IPsec advanced settings. Applying them failed: ' . $error->getMessage(), 'applied' => false];
		}
		return ['message' => 'Saved IPsec advanced settings and applied them.', 'applied' => true, 'firewall' => $report['firewall']];
	}
}
