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
use FreeSense\Vpn\OpenVpn\OverrideEditor;

/** VPN > OpenVPN > Client Specific Overrides: save one override (new or by position) and delete one; the csc files are rewritten. */
enum OpenVpnOverrideForm: string implements SystemCommand {
	case Save = 'saveOpenVpnOverride';
	case Remove = 'removeOpenVpnOverride';

	public const string PAGE = '/vpn/openvpn/csc';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . ($this === self::Save ? '' : '/remove');
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditOpenVpnOverrides;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = $this === self::Save ? OpenVpnFields::override()
			: ['revision' => ['type' => 'revision', 'required' => true], 'id' => ['type' => 'string', 'maxBytes' => 6, 'required' => true, 'label' => 'Override']];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($this === self::Remove) {
			$schema['confirmation'] = 'Delete this client specific override?';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$id = ($values['id'] ?? '') === '' ? null : (int)$values['id'];
		if (($values['id'] ?? '') !== '' && preg_match('/\A[0-9]{1,5}\z/', $values['id']) !== 1) {
			throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', ['id' => 'Select an existing override.']);
		}
		return OpenVpnFields::save($store, $authorize, function (DOMDocument $document, EditorOptions $options, bool $advanced) use ($values, $id): array {
			$section = new OpenVpnSection($document);
			$section->requireRevision($values['revision']);
			$current = $id === null ? null : ($section->entries('csc')[$id] ?? throw new DomainException('The selected client specific override is unavailable.'));
			if ($this === self::Remove) {
				if ($current === null) {
					throw new DomainException('The selected client specific override is unavailable.');
				}
				if (!$advanced && $current->value('custom_options') !== '') {
					throw new FormError(403, 'forbidden', 'This user does not have sufficient privileges to delete an instance with Advanced options set.');
				}
				$section->deleteOverride($id);
				return ['revision' => $section->revision(), 'message' => 'Client specific override deleted.'];
			}
			$record = (new OverrideEditor())->record($options, $current, $values, $advanced, OpenVpnFields::aliasNames($document));
			$position = $section->saveOverride($id, $record);
			return ['revision' => $section->revision(), 'id' => $position, 'message' => $current === null ? 'Client specific override added.' : 'Client specific override updated.'];
		}, ApiPermission::OpenVpnOverrideAdvanced, null);
	}
}
