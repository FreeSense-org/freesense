<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\OpenVpn;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Vpn\OpenVpn\EditorOptions;
use FreeSense\Vpn\OpenVpn\OpenVpnSection;
use FreeSense\Vpn\OpenVpn\ClientEditor;

/** VPN > OpenVPN > Clients: save one client (new or by vpnid) and delete one. Each change reconciles that instance. */
enum OpenVpnClientForm: string implements SystemCommand {
	case Save = 'saveOpenVpnClient';
	case Remove = 'removeOpenVpnClient';

	public const string PAGE = '/vpn/openvpn/clients';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . ($this === self::Save ? '' : '/remove');
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditOpenVpnClients;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = $this === self::Save ? OpenVpnFields::client()
			: ['revision' => ['type' => 'revision', 'required' => true], 'vpnid' => ['type' => 'string', 'maxBytes' => 5, 'required' => true, 'label' => 'Instance']];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($this === self::Remove) {
			$schema['confirmation'] = 'Delete this OpenVPN client?';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$vpnid = (int)($values['vpnid'] ?? 0);
		if ($this === self::Remove) {
			return OpenVpnFields::save($store, $authorize, static function (DOMDocument $document, EditorOptions $options, bool $advanced) use ($values, $vpnid): array {
				$section = new OpenVpnSection($document);
				$section->requireRevision($values['revision']);
				$current = $section->find('client', $vpnid) ?? throw new DomainException('The selected OpenVPN client is unavailable.');
				if (!$advanced && $current->value('custom_options') !== '') {
					throw new FormError(403, 'forbidden', 'This user does not have sufficient privileges to delete an instance with Advanced options set.');
				}
				if ($section->assigned('client', $vpnid)) {
					throw new FormError(409, 'in_use', 'Cannot delete an OpenVPN instance while the interface is assigned. Remove the interface assignment first.');
				}
				$section->deleteInstance('client', $vpnid);
				return ['revision' => $section->revision(), 'instance' => 'client' . $vpnid, 'message' => 'Client successfully deleted.'];
			}, ApiPermission::OpenVpnClientAdvanced, 'client' . $vpnid);
		}
		return OpenVpnFields::save($store, $authorize, static function (DOMDocument $document, EditorOptions $options, bool $advanced) use ($values, $vpnid): array {
			$section = new OpenVpnSection($document);
			$section->requireRevision($values['revision']);
			$current = $vpnid > 0 ? $section->find('client', $vpnid) : null;
			if ($vpnid > 0 && $current === null) {
				throw new DomainException('The selected OpenVPN client is unavailable.');
			}
			$record = (new ClientEditor(OpenVpnFields::keygen()))->record($document, $options, $current, $values, $advanced, OpenVpnFields::aliasNames($document));
			$section->saveInstance('client', $record);
			return ['revision' => $section->revision(), 'vpnid' => (int)$record['vpnid'], 'instance' => 'client' . $record['vpnid'],
				'message' => $current === null ? 'OpenVPN client added.' : 'OpenVPN client updated.'];
		}, ApiPermission::OpenVpnClientAdvanced, null);
	}
}
