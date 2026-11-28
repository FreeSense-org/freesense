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
use FreeSense\Vpn\OpenVpn\ServerEditor;

/** VPN > OpenVPN > Servers: save one server (new or by vpnid) and delete one. Each change reconciles that instance. */
enum OpenVpnServerForm: string implements SystemCommand {
	case Save = 'saveOpenVpnServer';
	case Remove = 'removeOpenVpnServer';

	public const string PAGE = '/vpn/openvpn/servers';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . ($this === self::Save ? '' : '/remove');
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditOpenVpnServers;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = $this === self::Save ? OpenVpnFields::server()
			: ['revision' => ['type' => 'revision', 'required' => true], 'vpnid' => ['type' => 'string', 'maxBytes' => 5, 'required' => true, 'label' => 'Instance']];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($this === self::Remove) {
			$schema['confirmation'] = 'Delete this OpenVPN server?';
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
				$current = $section->find('server', $vpnid) ?? throw new DomainException('The selected OpenVPN server is unavailable.');
				if (!$advanced && $current->value('custom_options') !== '') {
					throw new FormError(403, 'forbidden', 'This user does not have sufficient privileges to delete an instance with Advanced options set.');
				}
				if ($section->assigned('server', $vpnid)) {
					throw new FormError(409, 'in_use', 'Cannot delete an OpenVPN instance while the interface is assigned. Remove the interface assignment first.');
				}
				$section->deleteInstance('server', $vpnid);
				return ['revision' => $section->revision(), 'instance' => 'server' . $vpnid, 'message' => 'Server successfully deleted.'];
			}, ApiPermission::OpenVpnServerAdvanced, 'server' . $vpnid);
		}
		return OpenVpnFields::save($store, $authorize, static function (DOMDocument $document, EditorOptions $options, bool $advanced) use ($values, $vpnid): array {
			$section = new OpenVpnSection($document);
			$section->requireRevision($values['revision']);
			$current = $vpnid > 0 ? $section->find('server', $vpnid) : null;
			if ($vpnid > 0 && $current === null) {
				throw new DomainException('The selected OpenVPN server is unavailable.');
			}
			$record = (new ServerEditor(OpenVpnFields::keygen()))->record($document, $options, $current, $values, $advanced, OpenVpnFields::aliasNames($document));
			$section->saveInstance('server', $record);
			return ['revision' => $section->revision(), 'vpnid' => (int)$record['vpnid'], 'instance' => 'server' . $record['vpnid'],
				'message' => $current === null ? 'OpenVPN server added.' : 'OpenVPN server updated.'];
		}, ApiPermission::OpenVpnServerAdvanced, null);
	}
}
