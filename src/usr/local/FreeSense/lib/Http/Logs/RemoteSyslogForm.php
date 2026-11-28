<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Logs;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Diagnostics\DiagnosticSources;
use FreeSense\System\{RemoteSyslog,SyslogTarget};
use InvalidArgumentException;

final readonly class RemoteSyslogForm implements SystemCommand {
	public const string PAGE = '/status/logs/settings/remote';
	public const string PATH = '/api/v1/logs/settings/remote';
	public const string OPERATION = 'saveRemoteSyslog';

	public function __construct(private DiagnosticSources $sources = new DiagnosticSources()) {}

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::EditLogDisplay; }

	public function schema(?DOMDocument $document = null): array {
		$fields = [
			'revision'=>['type'=>'revision','required'=>true],
			'enable'=>['type'=>'boolean','required'=>true,'label'=>'Send log messages to remote syslog servers'],
			'servers'=>['type'=>'list','required'=>true,'label'=>'Remote log servers','minItems'=>0,'maxItems'=>3,'unique'=>true,
				'items'=>['type'=>'string','format'=>'syslogTarget','maxBytes'=>SyslogTarget::MAX_BYTES]],
			'sourceip'=>DiagnosticSources::FIELD,
			'ipproto'=>['type'=>'enum','required'=>true,'choices'=>['ipv4','ipv6'],'label'=>'Preferred IP protocol'],
			'contents'=>['type'=>'list','required'=>true,'label'=>'Remote syslog contents','minItems'=>0,'maxItems'=>count(RemoteSyslog::CATEGORIES),
				'unique'=>true,'items'=>['type'=>'enum','choices'=>['all',...RemoteSyslog::CATEGORIES]]],
		];
		$schema = ['method'=>'PUT','path'=>self::PATH,'encoding'=>'json','fields'=>$fields];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	public function draft(DOMDocument $document): array {
		return ['values'=>RemoteSyslog::draft($document),'sources'=>(object)RemoteSyslog::sourceChoices($this->sources->bindings($document, true))];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $document) use ($authorize,$values): array {
				$authorize($document);
				$fields = $values + ['sourceip'=>''];
				unset($fields['revision']);
				$bindings = $fields['enable'] && $fields['sourceip'] !== '' ? $this->sources->bindings($document, true) : [];
				return RemoteSyslog::replace($document,$values['revision'],$fields,$bindings);
			});
		} catch (DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error,$this->schema()['fields'],'Check the remote logging settings.');
		}
	}
}
