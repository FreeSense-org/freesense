<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\GlobalSettings;
use FreeSense\Dns\DhcpRegistration;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use InvalidArgumentException;

/**
 * Services > DHCP Server > Settings: DNS and early DNS registration defaults, log level, High Availability and the global
 * custom Kea JSON, saved together by the page's one Save. The fields are those of the DHCPv6 Settings page; Early DNS
 * Registration is checked and stored by its owner (Dns\DhcpRegistration), whose own command remains for API callers.
 */
final readonly class DhcpSettingsForm implements SystemCommand {
	public const string OPERATION = 'saveDhcpSettings';

	public function path(): string {
		return DhcpServerForm::API . '/server-settings';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditDhcpRegistration;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = Dhcp6SettingsForm::Save->schema($document);
		$schema['fields']['earlyDnsRegistration']['required'] = false;
		// The custom configuration comes last: the page builds its panels in field order.
		$custom = ['required' => false] + $schema['fields']['customKeaConfig'];
		unset($schema['fields']['customKeaConfig']);
		$schema['fields']['customKeaConfig'] = $custom;
		$schema['path'] = $this->path();
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($values, $authorize): array {
				$may = DhcpServerForm::mayEditCustom($authorize($doc));
				$saved = GlobalSettings::replace($doc, $values, $may);
				if (!array_key_exists('earlyDnsRegistration', $values)) {
					return $saved;
				}
				DhcpRegistration::replace($doc, DhcpRegistration::global($doc)['revision'], $values['earlyDnsRegistration']);
				return GlobalSettings::read($doc);
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the DHCP server settings.');
		}
	}
}
