<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\OpenVpn;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\System\Certificates\KeySpec;
use FreeSense\Vpn\OpenVpn\EditorOptions;
use FreeSense\Vpn\OpenVpn\FieldRules;
use FreeSense\Vpn\OpenVpn\OpenVpnSection;
use FreeSense\Vpn\OpenVpn\ServerEditor;
use FreeSense\Vpn\OpenVpn\ServerWizard;

/** Read operation of VPN > OpenVPN > Wizards: the choices and the defaults of a new server, as the Servers tab offers them. */
final readonly class OpenVpnWizardPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$section = new OpenVpnSection($document);
		$options = new EditorOptions($document);
		$labels = ['authTypes' => OpenVpnWizardForm::AUTH_TYPES, 'choices' => OpenVpnWizardForm::CHOICES, 'protocols' => ServerEditor::PROTOCOLS,
			'topologies' => ServerEditor::TOPOLOGIES, 'dhLengths' => ServerEditor::DH_LENGTHS, 'allowCompression' => ServerEditor::ALLOW_COMPRESSION,
			'compression' => ServerEditor::COMPRESSION, 'netbiosTypes' => FieldRules::NETBIOS_TYPES, 'keyTypes' => KeySpec::TYPES, 'keyLengths' => KeySpec::RSA_BITS,
			'curves' => KeySpec::CURVES, 'digests' => KeySpec::DIGESTS];
		$authServers = $options->authServers;
		unset($authServers[AuthServers::LOCAL]);
		$servers = new AuthServers(new ConfiguredCaRefids());
		// The pinned wizard lists only the servers of the chosen type; a new server needs the peer authority choices.
		$types = [];
		foreach ($servers->all($document) as $server) {
			$types[$server->name()] = $server->type();
		}
		return new ManagementResponse(200, ['data' => ['revision' => $section->revision(),
			'options' => $options->toArray() + ['backends' => $authServers, 'backendTypes' => (object)$types, 'peerAuthorities' => $servers->caChoices($document),
				'transports' => array_keys(AuthServers::URL_TYPES), 'scopes' => AuthServers::SCOPES, 'protocolVersions' => AuthServers::PROTOCOL_VERSIONS],
			'labels' => $labels, 'defaults' => ServerEditor::defaults($section) + ['ca_lifetime' => 3650, 'cert_lifetime' => 398],
			'descriptionBytes' => ServerWizard::DESCRIPTION_BYTES]]);
	}
}
