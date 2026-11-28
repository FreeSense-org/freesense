<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\OpenVpn;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Vpn\OpenVpn\ClientEditor;
use FreeSense\Vpn\OpenVpn\EditorOptions;
use FreeSense\Vpn\OpenVpn\FieldRules;
use FreeSense\Vpn\OpenVpn\OpenVpnSection;
use FreeSense\Vpn\OpenVpn\OverrideEditor;
use FreeSense\Vpn\OpenVpn\ServerEditor;

/**
 * Read operation of the three VPN > OpenVPN tabs: the stored entries as editor values (static keys, the client password
 * and the proxy password are never included), the choices of the editors and the defaults of a new entry.
 */
final readonly class OpenVpnPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$section = new OpenVpnSection($document);
		$options = new EditorOptions($document);
		$labels = ['modes' => ServerEditor::MODES, 'clientModes' => ClientEditor::MODES, 'protocols' => ServerEditor::PROTOCOLS,
			'devModes' => ServerEditor::DEV_MODES, 'topologies' => ServerEditor::TOPOLOGIES, 'tlsModes' => ServerEditor::TLS_MODES,
			'keyDirections' => ServerEditor::KEY_DIRECTIONS, 'dhLengths' => ServerEditor::DH_LENGTHS, 'certDepths' => ServerEditor::CERT_DEPTHS,
			'allowCompression' => ServerEditor::ALLOW_COMPRESSION, 'compression' => ServerEditor::COMPRESSION, 'pingMethods' => ServerEditor::PING_METHODS,
			'pingActions' => FieldRules::PING_ACTIONS, 'serverExitNotify' => ServerEditor::EXIT_NOTIFY, 'clientExitNotify' => ClientEditor::EXIT_NOTIFY,
			'verbosity' => ServerEditor::VERBOSITY, 'createGw' => ServerEditor::CREATE_GW, 'buffers' => ServerEditor::BUFFERS,
			'netbiosTypes' => FieldRules::NETBIOS_TYPES, 'proxyAuth' => ClientEditor::PROXY_AUTH, 'resetOptions' => OverrideEditor::RESET,
			'removeOptions' => OverrideEditor::REMOVE, 'overridePingActions' => OverrideEditor::PING_ACTIONS];
		$data = ['revision' => $section->revision(), 'options' => $options->toArray(), 'labels' => $labels];
		$assigned = static fn(string $kind, int $vpnid): bool => $section->assigned($kind, $vpnid);
		if ($path === OpenVpnClientForm::PATH) {
			$data['rows'] = array_map(static fn($entry): array => ['vpnid' => $entry->vpnid(), 'assigned' => $assigned('client', $entry->vpnid()),
				'values' => ClientEditor::values($entry)], $section->entries('client'));
			$data['defaults'] = ClientEditor::defaults();
		} elseif ($path === OpenVpnOverrideForm::PATH) {
			$data['rows'] = array_map(static fn($entry, int $index): array => ['id' => $index, 'values' => OverrideEditor::values($entry)],
				$section->entries('csc'), array_keys($section->entries('csc')));
			$data['defaults'] = ['override_options' => 'default', 'ping_action' => 'default', 'netbios_ntype' => '0'];
		} else {
			$data['rows'] = array_map(static fn($entry): array => ['vpnid' => $entry->vpnid(), 'assigned' => $assigned('server', $entry->vpnid()),
				'values' => ServerEditor::values($entry)], $section->entries('server'));
			$data['defaults'] = ServerEditor::defaults($section);
		}
		return new ManagementResponse(200, ['data' => $data]);
	}
}
