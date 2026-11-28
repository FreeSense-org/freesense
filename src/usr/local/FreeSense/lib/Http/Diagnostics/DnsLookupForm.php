<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\{LookupDiagnostic,LookupName};
use FreeSense\Validation\InvalidField;

final readonly class DnsLookupForm implements SystemCommand {
	public const string PAGE = '/diagnostics/dns-lookup';
	public const string PATH = '/api/v1'.self::PAGE;
	public const string OPERATION = 'lookupDns';

	public function __construct(private LookupDiagnostic $diagnostic = new LookupDiagnostic()) {}

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::DnsLookup; }

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method'=>'PUT','path'=>self::PATH,'encoding'=>'json','fields'=>array_map(static fn(array $field): array => $field + ['required'=>false],LookupDiagnostic::FIELDS),
			'idn'=>LookupName::supportsIdn()];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			$servers = $store->withLockedDocument(function (DOMDocument $document) use ($authorize): array {
				$authorize($document);
				return LookupDiagnostic::servers($document);
			});
			return $this->diagnostic->run($values['hostname'],$values['type'] ?? null,$servers);
		} catch (InvalidField $error) {
			throw FormError::validation($error,LookupDiagnostic::FIELDS,'Check the DNS lookup settings.');
		}
	}
}
