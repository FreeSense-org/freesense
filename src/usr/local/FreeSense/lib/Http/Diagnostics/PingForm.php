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
use FreeSense\Network\Diagnostics\{DiagnosticSources, PingDiagnostic, SnapshotCollector};
use FreeSense\Validation\InvalidField;

final readonly class PingForm implements SystemCommand {
	public const string PAGE = '/diagnostics/ping';
	public const string PATH = '/api/v1'.self::PAGE;
	public const string OPERATION = 'runPing';

	public function __construct(private SnapshotCollector $collector = new SnapshotCollector(),
		private PingDiagnostic $diagnostic = new PingDiagnostic()) {}

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::RunPing; }

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method'=>'PUT','path'=>self::PATH,'encoding'=>'json',
			'checks'=>[['kind'=>'hostSelectedFamily','field'=>'host','other'=>'family']],
			'fields'=>PingDiagnostic::FIELDS + ['source'=>DiagnosticSources::FIELD]];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	public function draft(DOMDocument $document): array {
		return ['values'=>PingDiagnostic::DEFAULTS,'sources'=>(new DiagnosticSources($this->collector))->choices($document)];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			$source = $values['source'] ?? 'auto';
			$sources = $store->withLockedDocument(function (DOMDocument $document) use ($source,$authorize): array {
				$authorize($document);
				return $source !== 'auto' ? (new DiagnosticSources($this->collector))->bindings($document) : [];
			});
			return $this->diagnostic->run($values['host'],$values['family'],$values['count'],$values['interval'],$source === 'auto' ? null : $source,$sources);
		} catch (InvalidField $error) {
			throw FormError::validation($error,$this->schema()['fields'],'Check the ping settings.');
		}
	}
}
