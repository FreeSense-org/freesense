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
use FreeSense\Dns\ResolverInterfaces;
use FreeSense\Dns\ResolverListener;
use FreeSense\Dns\ResolverSettings;

final readonly class ResolverServiceForm implements SystemCommand {
	public function path(): string {
		return '/api/v1/services/dns/settings';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditResolver;
	}

	/** @return array<string,string> the offered entries, with saved entries that are no longer available kept selectable */
	private static function choices(?DOMDocument $document): array {
		if ($document === null) {
			return [];
		}
		try {
			$choices = ResolverInterfaces::choices($document);
			$saved = ResolverSettings::fromDocument($document);
		} catch (\InvalidArgumentException) {
			return [];
		}
		foreach ([...$saved->listen, ...$saved->outgoing] as $entry) {
			$choices[$entry] ??= "$entry (unavailable)";
		}
		return $choices;
	}

	public function schema(?DOMDocument $document = null): array {
		$choices = self::choices($document);
		$item = $choices === [] ? ['type' => 'string', 'maxBytes' => 64] : ['type' => 'enum', 'choices' => array_keys($choices)];
		$list = ['type' => 'list', 'items' => $item, 'unique' => true, 'minItems' => 1, 'maxItems' => $choices === [] ? 256 : count($choices)];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => [
			'revision' => ['type' => 'revision', 'required' => true],
			'enabled' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable DNS Resolver'],
			'interfaces' => $list + ['required' => true, 'label' => 'Network Interfaces'],
			'outgoing' => $list + ['required' => false, 'label' => 'Outgoing Network Interfaces'],
			'strictout' => ['type' => 'boolean', 'required' => false, 'label' => 'Strict Outgoing Network Interface Binding'],
			'dnssec' => ['type' => 'boolean', 'required' => false, 'label' => 'Enable DNSSEC Support'],
			'regdhcp' => ['type' => 'boolean', 'required' => false, 'label' => 'Register DHCP leases in the DNS Resolver'],
			'regdhcpstatic' => ['type' => 'boolean', 'required' => false, 'label' => 'Register DHCP static mappings in the DNS Resolver'],
			'regovpnclients' => ['type' => 'boolean', 'required' => false, 'label' => 'Register connected OpenVPN clients in the DNS Resolver'],
			'port' => ['type' => 'string', 'required' => false, 'maxBytes' => 5, 'label' => 'Listen Port'],
			'tls' => ['type' => 'boolean', 'required' => false, 'label' => 'Enable SSL/TLS Service'],
			'certificate' => ['type' => 'string', 'required' => false, 'maxBytes' => 64, 'label' => 'SSL/TLS Certificate'],
			'tlsPort' => ['type' => 'string', 'required' => false, 'maxBytes' => 5, 'label' => 'SSL/TLS Listen Port'],
			'zoneType' => ['type' => 'enum', 'choices' => array_keys(ResolverListener::ZONE_TYPES), 'required' => false, 'label' => 'System Domain Local Zone Type'],
		]];
		$schema['choiceLabels'] = ['zoneType' => ResolverListener::ZONE_TYPES];
		if ($choices !== []) {
			$schema['choiceLabels'] += ['interfaces' => $choices, 'outgoing' => $choices];
		}
		if ($document !== null) {
			// Server certificates with a key.
			$certificates = [];
			foreach ((new \FreeSense\System\Certificates\PkiSection($document, 'cert'))->all() as $cert) {
				if (is_string($cert['refid'] ?? null) && ($cert['prv'] ?? '') !== '') {
					$certificates[$cert['refid']] = (string)($cert['descr'] ?? $cert['refid']);
				}
			}
			$schema['suggestions'] = ['certificate' => $certificates];
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($values, $authorize): array {
				$authorize($doc);
				$saved = ResolverSettings::replaceService($doc, $values['revision'], $values['enabled'], $values['interfaces'], $values['dnssec'] ?? null,
					$values['regdhcp'] ?? null, $values['regdhcpstatic'] ?? null, $values['outgoing'] ?? null, $values['strictout'] ?? null, $values);
				\FreeSense\Dns\Forwarder\ForwarderSettings::requireFreePort($doc);
				return $saved;
			});
		} catch (\DomainException) {
			throw new FormError(409, 'revision_conflict', 'The saved resolver settings changed. Refresh before saving.');
		} catch (\InvalidArgumentException $error) {
			$field = $error instanceof \FreeSense\Validation\InvalidField ? $error->field : 'interfaces';
			throw new FormError(422, 'invalid_fields', 'Check the resolver configuration.', [$field => $error->getMessage()]);
		}
	}
}
