<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Language\Catalogues;
use FreeSense\System\DnsGatewayCatalog;
use FreeSense\System\DnsServerEntry;
use FreeSense\System\GeneralSettings;
use FreeSense\System\GeneralSetupService;
use FreeSense\System\LoginPage;
use FreeSense\System\TimeServers;
use FreeSense\System\TimezoneCatalog;
use InvalidArgumentException;

/** System > General Setup: save the settings, then apply the saved settings to the running system. */
enum GeneralSetupForm: string implements SystemCommand {
	case Save = 'saveGeneralSetup';
	case Apply = 'applyGeneralSetup';

	public const string PAGE = '/system/general';
	public const string PATH = '/api/v1' . self::PAGE;

	/** Labels of the switches, in page order. */
	private const array SWITCHES = [
		'dns_allow_override' => 'DNS Server Override',
		'interfaces_sort' => 'Interfaces Sort',
		'require_state_filter' => 'Require State Filter',
		'require_firewall_interface' => 'Require Firewall Interface',
		'row_order_dragging' => 'Disable dragging',
		'login_show_host' => 'Login hostname',
		'login_hide_version' => 'Login version',
	];

	public function path(): string {
		return $this === self::Save ? self::PATH : self::PATH . '/apply';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditGeneralSetup;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($this === self::Save) {
			$languages = (new Catalogues())->choices();
			$zones = array_values(array_unique([...(new TimezoneCatalog())->names(), GeneralSettings::DEFAULT_TIMEZONE]));
			sort($zones, SORT_STRING);
			// The gateway is checked against the saved routing configuration when saving. The page offers the configured names.
			$gateways = $document === null ? new DnsGatewayCatalog() : DnsGatewayCatalog::fromDocument($document);
			$fields += [
				'hostname' => ['type' => 'string', 'required' => true, 'maxBytes' => 63, 'format' => 'dnsLabel', 'label' => 'Hostname'],
				'domain' => ['type' => 'string', 'required' => true, 'maxBytes' => 253, 'format' => 'dnsDomain', 'label' => 'Domain'],
				'dns_servers' => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => GeneralSettings::MAX_DNS_SERVERS, 'label' => 'DNS Servers',
					'items' => ['type' => 'record', 'fields' => [
						'address' => ['type' => 'string', 'required' => true, 'maxBytes' => 45, 'format' => 'ip', 'label' => 'DNS Server'],
						'hostname' => ['type' => 'string', 'required' => false, 'maxBytes' => 253, 'format' => 'hostname', 'label' => 'DNS Hostname'],
						'gateway' => ['type' => 'string', 'required' => true, 'maxBytes' => 64, 'label' => 'Gateway'],
					]]],
				'dns_allow_override' => ['type' => 'boolean', 'required' => true, 'label' => self::SWITCHES['dns_allow_override']],
				'dns_resolution' => ['type' => 'enum', 'required' => true, 'choices' => array_keys(GeneralSettings::DNS_RESOLUTION), 'label' => 'DNS Resolution Behavior'],
				'timezone' => ['type' => 'enum', 'required' => true, 'choices' => $zones, 'label' => 'Timezone'],
				'timeservers' => ['type' => 'list', 'required' => true, 'minItems' => 1, 'maxItems' => TimeServers::MAX_SERVERS, 'unique' => true,
					'label' => 'Timeservers', 'items' => ['type' => 'string', 'maxBytes' => 253, 'format' => 'networkHost']],
				'language' => ['type' => 'enum', 'required' => true, 'choices' => array_keys($languages), 'label' => 'Language'],
			];
			foreach (array_slice(self::SWITCHES, 1) as $name => $label) {
				$fields[$name] = ['type' => 'boolean', 'required' => true, 'label' => $label];
			}
			$fields['login_message'] = ['type' => 'string', 'required' => true, 'maxBytes' => LoginPage::MAX_MESSAGE_BYTES, 'label' => 'Login Message'];
			$schema['fields'] = $fields;
			$schema['choiceLabels'] = ['timezone' => array_combine($zones, array_map(TimezoneCatalog::label(...), $zones)),
				'language' => $languages, 'dns_resolution' => GeneralSettings::DNS_RESOLUTION, 'gateway' => [DnsServerEntry::NO_GATEWAY => 'none'] + $gateways->labels()];
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$service = GeneralSetupService::forStore($store);
		try {
			if ($this === self::Apply) {
				$result = $service->apply($values['revision'], $authorize);
				if (!$result['ok']) {
					$failed = array_filter($result['steps'], static fn(array $step): bool => !$step['ok']);
					throw new FormError(502, 'apply_failed', 'The saved settings could not be applied completely: '
						. implode(' ', array_map(static fn(array $step): string => ucfirst($step['step']) . ': ' . $step['detail'], $failed)));
				}
				return $result;
			}
			$revision = $values['revision'];
			unset($values['revision']);
			return $service->save($revision, $values, $authorize);
		} catch (FormError $error) {
			throw $error;
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the General Setup settings.');
		}
	}
}
