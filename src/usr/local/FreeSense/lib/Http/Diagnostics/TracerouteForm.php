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
use FreeSense\Network\Diagnostics\{DiagnosticSources, TracerouteDiagnostic, SnapshotCollector};
use FreeSense\Validation\InvalidField;

final readonly class TracerouteForm implements SystemCommand {
	public const string PAGE = '/diagnostics/traceroute';
	public const string PATH = '/api/v1'.self::PAGE;
	public const string OPERATION = 'runTraceroute';

	public function __construct(private SnapshotCollector $collector = new SnapshotCollector(),
		private TracerouteDiagnostic $diagnostic = new TracerouteDiagnostic()) {}

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::RunTraceroute; }

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method'=>'PUT','path'=>self::PATH,'encoding'=>'json',
			'checks'=>[['kind'=>'hostSelectedFamily','field'=>'host','other'=>'family']],
			'fields'=>TracerouteDiagnostic::FIELDS + ['source'=>DiagnosticSources::FIELD]];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	public function draft(DOMDocument $document): array {
		return ['values'=>TracerouteDiagnostic::DEFAULTS,'sources'=>(new DiagnosticSources($this->collector))->choices($document)];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			$source = $values['source'] ?? 'auto';
			$sources = $store->withLockedDocument(function (DOMDocument $document) use ($source,$authorize): array {
				$authorize($document);
				return $source !== 'auto' ? (new DiagnosticSources($this->collector))->bindings($document) : [];
			});
			return $this->diagnostic->run($values['host'],$values['family'],$values['hops'],$values['resolve'],$values['icmp'],$source === 'auto' ? null : $source,$sources);
		} catch (InvalidField $error) {
			throw FormError::validation($error,$this->schema()['fields'],'Check the traceroute settings.');
		}
	}
}
