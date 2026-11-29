<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\Dhcp6Fields;
use FreeSense\Dhcp\Dhcp6GlobalSettings;
use InvalidArgumentException;

/** Services > DHCPv6 Server > Settings: registration defaults, log level and the global custom Kea JSON. */
enum Dhcp6SettingsForm: string implements SystemCommand {
	case Save = 'saveDhcp6Settings';

	public const string PAGE = '/services/dhcpv6/settings';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditDhcp6Settings;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json', 'fields' => [
			'revision' => ['type' => 'revision', 'required' => true],
			'dnsRegistration' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable DNS registration'],
			'earlyDnsRegistration' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable early DNS registration'],
			'logLevel' => ['type' => 'enum', 'choices' => Dhcp6GlobalSettings::LOG_LEVELS, 'required' => true, 'label' => 'Log Level'],
			'customKeaConfig' => ['type' => 'string', 'required' => true, 'maxBytes' => Dhcp6Fields::MAX_CUSTOM, 'label' => 'JSON Configuration'],
		] + self::haFields(), 'choiceLabels' => ['ha_role' => ['primary' => 'Primary', 'standby' => 'Standby'],
			'logLevel' => ['FATAL' => 'Fatal', 'ERROR' => 'Error', 'WARN' => 'Warning', 'INFO' => 'Info', 'DEBUG' => 'Debug']]];
		if ($document !== null) {
			// Certificates with a key offered for the High Availability TLS transport (pinned ha_scertref/ha_ccertref selects).
			$certs = [];
			foreach ((new \FreeSense\System\Certificates\PkiSection($document, 'cert'))->all() as $cert) {
				if (is_string($cert['refid'] ?? null) && ($cert['prv'] ?? '') !== '') {
					$certs[$cert['refid']] = (string)($cert['descr'] ?? $cert['refid']);
				}
			}
			$schema['suggestions'] = ['ha_scertref' => $certs, 'ha_ccertref' => $certs];
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** The pinned High Availability section (optional: a client without it keeps the saved values). */
	private static function haFields(): array {
		$text = static fn(string $label, int $max = 64): array => ['type' => 'string', 'required' => false, 'maxBytes' => $max, 'label' => $label];
		return [
			'ha_enable' => ['type' => 'boolean', 'required' => false, 'label' => 'Enable high availability'],
			'ha_role' => ['type' => 'enum', 'required' => false, 'choices' => \FreeSense\Dhcp\KeaHighAvailability::ROLES, 'label' => 'Node Role'],
			'ha_localname' => $text('Local Name'), 'ha_localip' => $text('Local Address', 45), 'ha_localport' => $text('Local Port', 5),
			'ha_remotename' => $text('Remote Name'), 'ha_remoteip' => $text('Remote Address', 45), 'ha_remoteport' => $text('Remote Port', 5),
			'ha_heartbeatdelay' => $text('Heartbeat Delay', 10), 'ha_maxresponsedelay' => $text('Max Response Delay', 10),
			'ha_maxackdelay' => $text('Max Ack Delay', 10), 'ha_maxunackedclients' => $text('Max Unacked Clients', 10),
			'ha_maxrejectedleaseupdates' => $text('Max Rejected Updates', 10),
			'ha_tls' => ['type' => 'boolean', 'required' => false, 'label' => 'Enable TLS transport'],
			'ha_scertref' => $text('Server Certificate'),
			'ha_mutualtls' => ['type' => 'boolean', 'required' => false, 'label' => 'Mutual TLS'],
			'ha_ccertref' => $text('Client Certificate'),
		];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($values, $authorize): array {
				$may = DhcpServerForm::mayEditCustom($authorize($doc));
				if (!$may && \FreeSense\Dhcp\ScopeOptions::changesCustom(Dhcp6GlobalSettings::read($doc), $values)) {
					throw new \FreeSense\Validation\InvalidField('customKeaConfig', 'Changing the custom Kea configuration requires the DHCP custom configuration privilege.');
				}
				return Dhcp6GlobalSettings::replace($doc, $values);
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the DHCPv6 settings.');
		}
	}
}
