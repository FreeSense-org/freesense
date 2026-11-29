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
use FreeSense\Dns\ResolverOptions;

final readonly class ResolverOptionsForm implements SystemCommand {
	public const string PAGE = '/services/dns/advanced';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditDnsAdvanced;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		foreach (['hideidentity' => 'Hide identity', 'hideversion' => 'Hide version',
			'prefetch' => 'Prefetch frequently queried records', 'dnsrecordcache' => 'Serve expired cache records'] as $key => $label) {
			$fields[$key] = ['type' => 'boolean', 'required' => true, 'label' => $label];
		}
		foreach (['prefetchkey' => 'Prefetch DNS Key Support', 'dnssecstripped' => 'Harden DNSSEC Data', 'aggressivensec' => 'Aggressive NSEC'] as $key => $label) {
			$fields[$key] = ['type' => 'boolean', 'required' => false, 'label' => $label];
		}
		if ($document !== null) {
			$settings = \FreeSense\Dns\ResolverSettings::fromDocument($document);
			if (!$settings->dnssec && !isset($settings->options['dnssecstripped'])) {
				$fields['dnssecstripped']['trueUnavailable'] = ResolverOptions::HARDEN_REQUIRES_DNSSEC;
			}
		}
		foreach (['qname-minimisation' => 'Query Name Minimization', 'qname-minimisation-strict' => 'Strict Query Name Minimization',
			ResolverOptions::MANUAL_ACCESS => 'Disable auto-added access control', ResolverOptions::NO_HOST_ENTRIES => 'Disable Auto-added Host Entries',
			'use_caps' => 'Experimental Bit 0x20 Support', 'dns64_enable' => 'DNS64 Support', 'allow_dns64_for_localhost' => 'DNS64 for Localhost'] as $key => $label) {
			$fields[$key] = ['type' => 'boolean', 'required' => false, 'label' => $label];
		}
		$fields['dns64_prefix'] = ['type' => 'string', 'required' => false, 'maxBytes' => 49, 'label' => 'DNS64 Prefix'];
		foreach (ResolverOptions::TUNING as $key => [$label, , $choices]) {
			$field = $choices === null ? ['type' => 'integer', 'min' => 0, 'max' => 2147483647] : ['type' => 'enum', 'choices' => $choices];
			$fields[$key] = $field + ['required' => false, 'label' => $label];
		}
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json', 'fields' => $fields,
			'choiceLabels' => ['log_verbosity' => ResolverOptions::LOG_LEVELS, 'edns_buffer_size' => ResolverOptions::EDNS_SIZES,
				'infra_keep_probing' => ['enabled' => 'Enabled', 'disabled' => 'Disabled']],
			'checks' => [['kind' => 'ordered', 'field' => 'cache_max_ttl', 'other' => 'cache_min_ttl']]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values): array {
				$authorize($doc);
				return ResolverOptions::replace($doc, $values);
			});
		} catch (\FreeSense\Validation\InvalidField $error) {
			throw new FormError(422, 'invalid_fields', 'Check the resolver options.', [$error->field => $error->getMessage()]);
		} catch (\InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', 'Check the resolver options.', ['cache_max_ttl' => $error->getMessage()]);
		} catch (\DomainException) {
			throw new FormError(409, 'revision_conflict', 'The advanced resolver settings changed. Refresh before saving.');
		}
	}
}
