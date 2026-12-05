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
use FreeSense\Network\LocalAddresses;

final readonly class DnsForwarderForm implements SystemCommand {
	public function path(): string {
		return '/api/v1/services/dns/forwarders';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditResolver;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => [
			'revision' => ['type' => 'revision', 'required' => true],
			'system' => ['type' => 'boolean', 'required' => false, 'label' => 'Enable Forwarding Mode'],
			'tls' => ['type' => 'boolean', 'required' => false, 'label' => 'Use DNS over TLS'],
			'forwarders' => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => ResolverSettings::MAX_FORWARDERS,
				'unique' => true, 'label' => 'Upstream DNS addresses', 'items' => ['type' => 'string', 'format' => 'dnsEndpoint', 'maxBytes' => 300]],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($values, $authorize): array {
				$authorize($doc);
				$local = $values['forwarders'] === [] ? [] : LocalAddresses::observed();
				return ResolverSettings::replaceForwarders($doc, $values['revision'], $values['forwarders'], $local, $values['tls'] ?? null, $values['system'] ?? null);
			});
		} catch (\DomainException) {
			throw new FormError(409, 'revision_conflict', 'The saved DNS forwarders changed. Refresh before saving.');
		} catch (\InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', 'Check the DNS forwarders.', ['forwarders' => $error->getMessage()]);
		}
	}
}
