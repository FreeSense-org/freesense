<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dns;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\ResolverSettings;

final readonly class ResolverServiceForm implements SystemCommand {
	public function path(): string {
		return '/api/v1/services/dns/settings';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditResolver;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => [
			'revision' => ['type' => 'revision', 'required' => true],
			'enabled' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable DNS Resolver'],
			'dnssec' => ['type' => 'boolean', 'required' => false, 'label' => 'Enable DNSSEC Support'],
			'listenLan' => ['type' => 'boolean', 'required' => true, 'label' => 'Listen on the assigned LAN'],
			'regdhcp' => ['type' => 'boolean', 'required' => false, 'label' => 'Register DHCP leases in the DNS Resolver'],
			'regdhcpstatic' => ['type' => 'boolean', 'required' => false, 'label' => 'Register DHCP static mappings in the DNS Resolver'],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($values, $authorize): array {
				$authorize($doc);
				return ResolverSettings::replaceService($doc, $values['revision'], $values['enabled'], $values['listenLan'], $values['dnssec'] ?? null,
					$values['regdhcp'] ?? null, $values['regdhcpstatic'] ?? null);
			});
		} catch (\DomainException) {
			throw new FormError(409, 'revision_conflict', 'The saved resolver settings changed. Refresh before saving.');
		} catch (\InvalidArgumentException $error) {
			$field = $error instanceof \FreeSense\Validation\InvalidField
				&& $error->getMessage() === 'DHCP Server must be enabled for DHCP Registration to work in DNS Resolver.' ? 'regdhcp' : 'listenLan';
			throw new FormError(422, 'invalid_fields', 'Check the resolver configuration.', [$field => $error->getMessage()]);
		}
	}
}
