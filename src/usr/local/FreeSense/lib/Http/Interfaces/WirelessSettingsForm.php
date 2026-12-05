<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Network\Devices\DeviceActivation;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Devices\WirelessKind;
use FreeSense\Network\Wireless\RegulatoryCatalog;
use FreeSense\Network\Wireless\WirelessInterfaceView;
use FreeSense\Network\Wireless\WirelessService;
use FreeSense\Network\Wireless\WirelessSettings;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/**
 * The wireless panels of the per-interface page: Common Wireless, Regulatory Settings, Network-Specific Wireless, WPA and 802.1x
 * RADIUS Options of one interface on a wireless clone. The settings are saved with the interface and put on the clone at once
 * (a changed mode rebuilds the clone first, since the kernel fixes the mode when the clone is created). An empty secret keeps
 * the stored one.
 */
enum WirelessSettingsForm: string implements SystemCommand {
	case Save = 'saveWireless';

	public const string PATH = '/api/v1/interfaces/settings/wireless';

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditWanSettings;
	}

	public function schema(?DOMDocument $document = null): array {
		$text = static fn(string $label, int $max): array => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => $max, 'label' => $label];
		$secret = static fn(string $label): array => $text($label, 128) + ['sensitive' => true];
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$choice = static fn(string $label, array $choices): array => ['type' => 'enum', 'required' => true, 'choices' => array_map('strval', $choices), 'label' => $label];
		$fields = [
			'revision' => ['type' => 'revision', 'required' => true],
			'role' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'assignedRole', 'label' => 'Interface'],
			'persistcommonwireless' => $flag('Persist common wireless configuration through interface deletions'),
			'standard' => $choice('Standard', WirelessSettings::STANDARDS),
			'mode' => $choice('Mode', array_keys(WirelessSettings::MODES)),
			'ssid' => $text('SSID', 32),
			'channel' => $text('Channel', 3),
			'channel_width' => $text('Channel Width', 16),
			'protmode' => $choice('802.11g OFDM Protection Mode', array_keys(WirelessSettings::PROTECTION)),
			'distance' => $text('Distance setting', 6),
			'diversity' => $choice('Diversity', array_keys(WirelessSettings::DIVERSITY)),
			'txantenna' => $choice('Transmit antenna', array_keys(WirelessSettings::ANTENNA)),
			'rxantenna' => $choice('Receive antenna', array_keys(WirelessSettings::ANTENNA)),
			'regdomain' => $text('Regulatory domain', 32),
			'regcountry' => $text('Country (listed with the country code)', 8),
			'reglocation' => $choice('Location', array_keys(WirelessSettings::LOCATIONS)),
			'puremode' => $choice('Minimum wireless standard', array_keys(WirelessSettings::PURE)),
			'apbridge_enable' => $flag('Allow intra-BSS communication'),
			'wme_enable' => $flag('Enable WME'),
			'hidessid_enable' => $flag('Hide SSID'),
			'wpa_enable' => $flag('Enable WPA'),
			'passphrase' => $secret('WPA Pre-Shared Key'),
			'wpa_mode' => $choice('WPA Mode', array_keys(WirelessSettings::WPA_MODES)),
			'wpa_key_mgmt' => $choice('WPA Key Management Mode', array_keys(WirelessSettings::KEY_MANAGEMENT)),
			'wpa_pairwise' => $choice('WPA Pairwise', array_keys(WirelessSettings::PAIRWISE)),
			'wpa_group_rekey' => $text('Key Rotation', 4),
			'wpa_gmk_rekey' => $text('Master Key Regeneration', 4),
			'wpa_strict_rekey' => $flag('Strict Key Regeneration'),
			'rsn_preauth' => $flag('Enable preauthentication'),
			'ieee8021x' => $flag('Enable 802.1X Authentication'),
			'wpa_eap_client_mode' => $choice('EAP Client Mode', array_keys(WirelessSettings::EAP_MODES)),
			'wpa_eap_inner_auth' => $choice('Inner Authentication Method', array_keys(WirelessSettings::INNER_AUTH)),
			'wpa_eap_inner_id' => $text('Inner Authentication Identity', 128),
			'wpa_eap_inner_password' => $secret('Inner Authentication Passphrase'),
			'wpa_eap_cert' => $text('Client Certificate', 64),
			'wpa_eap_ca' => $text('Certificate Authority', 64),
			'auth_server_addr' => $text('802.1X Authentication Server IP Address', 255),
			'auth_server_port' => $text('802.1X Authentication Server Port', 5),
			'auth_server_shared_secret' => $secret('802.1X Authentication Server Shared Secret'),
			'auth_server_addr2' => $text('Secondary 802.1X Authentication Server IP Address', 255),
			'auth_server_port2' => $text('Secondary 802.1X Authentication Server Port', 5),
			'auth_server_shared_secret2' => $secret('Secondary 802.1X Authentication Server Shared Secret'),
		];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?DeviceActivation $activation = null,
		?WirelessService $service = null, ?WirelessInterfaceView $view = null, ?string $regulatoryFile = null): array {
		$view ??= new WirelessInterfaceView();
		$native = PHP_OS === 'FreeBSD' || $activation !== null || $service !== null;
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($values, $authorize, $view, $regulatoryFile): array {
				$authorize($doc);
				$interface = self::interface($doc, (string)$values['role']);
				if (!hash_equals(WirelessInterfaceView::revision($doc, $interface), (string)$values['revision'])) {
					throw new DomainException('The wireless settings changed. Refresh before saving.');
				}
				$device = WirelessSettings::deviceOf($interface);
				$capabilities = $view->capabilities($device, WirelessSettings::radioOf($device));
				$clean = WirelessSettings::validate($doc, array_diff_key($values, ['revision' => 1, 'role' => 1]), WirelessSettings::effective($doc, $interface),
					$capabilities['present'] ? $capabilities : null, RegulatoryCatalog::read($regulatoryFile ?? RegulatoryCatalog::FILE));
				$mode = self::syncMode($doc, $device, $clean['mode']);
				WirelessSettings::write($doc, $interface, $clean);
				return ['revision' => WirelessInterfaceView::revision($doc, $interface), 'device' => $device, 'rebuild' => $mode];
			}, static function (DOMDocument $doc, array $receipt) use ($native, $activation, $service): array {
				$device = (string)$receipt['device'];
				unset($receipt['device']);
				$rebuild = $receipt['rebuild'] === true;
				unset($receipt['rebuild']);
				if (!$native) {
					return $receipt;
				}
				try {
					if ($rebuild) {
						$result = ($activation ?? new DeviceActivation(wireless: $service))->apply($doc);
						$pending = implode(' ', array_map(static fn(string $name, string $why): string => "$name: $why", array_keys($result['pending']), $result['pending']));
						$notes = implode(' ', $result['notes']);
						$message = trim($pending . ' ' . $notes);
						return $receipt + ['native' => $pending === '' ? 'current' : 'pending', 'message' => $message];
					}
					$result = ($service ?? new WirelessService())->apply($doc, [$device], true);
					$problems = implode(' ', [...$result['notes'], ...array_values($result['failed'])]);
					return $receipt + ['native' => $problems === '' ? 'current' : 'pending', 'message' => $problems];
				} catch (RuntimeException | InvalidArgumentException | DomainException $error) {
					// The settings are saved; the next start or save applies them.
					return $receipt + ['native' => 'pending', 'message' => $error->getMessage()];
				}
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], $error->getMessage());
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
	}

	private static function interface(DOMDocument $doc, string $role): DOMElement {
		if (preg_match('~\A' . InterfaceSettingsForm::ID_PATTERN . '\z~', $role) !== 1) {
			throw new InvalidField('role', 'This interface is not wireless.');
		}
		$interface = $doc->getElementsByTagName('interfaces')->item(0)?->getElementsByTagName($role)->item(0);
		if (!$interface instanceof DOMElement || !WirelessSettings::isWireless($doc, $interface)) {
			throw new InvalidField('role', 'This interface is not wireless.');
		}
		return $interface;
	}

	/** The mode belongs to the clone: a different one is stored there and needs the clone rebuilt. */
	private static function syncMode(DOMDocument $doc, string $device, string $mode): bool {
		$kind = new WirelessKind();
		foreach (DeviceCatalog::records($doc, $kind) as $index => $clone) {
			if (($clone['cloneif'] ?? '') === $device && ($clone['mode'] ?? '') !== $mode) {
				DeviceCatalog::put($doc, $kind, $index, ['mode' => $mode] + $clone);
				return true;
			}
		}
		return false;
	}
}
