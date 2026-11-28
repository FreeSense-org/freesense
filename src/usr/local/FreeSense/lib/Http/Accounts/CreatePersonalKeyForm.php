<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\{ApiIdentity,ApiPermission,PersonalKeyIssuer};
use FreeSense\Config\ConfigurationStore;
use FreeSense\Validation\InvalidField;

final class CreatePersonalKeyForm implements SystemCommand {
	public const string COMMAND = 'createMyApiKey';
	public const string ADMIN = 'createSystemApiKey';
	public const string RECIPIENTS = ApiKeyForm::ALL_PATH.'/recipients';
	public function __construct(private readonly bool $administrative = false) {}
	public function path(): string { return ($this->administrative ? ApiKeyForm::ALL_PATH : ApiKeyForm::MY_PATH).'/create'; }
	public function permission(): ApiPermission { return $this->administrative ? ApiPermission::CreateAdminApiKey : ApiPermission::CreateOwnApiKey; }

	public function schema(?DOMDocument $document = null, ?ApiIdentity $actor = null,?array $draft=null): array {
		$choices = $draft['choices'] ?? PersonalKeyIssuer::choices($actor);
		$modes = $actor?->isScopeLimited() ? ['limited'] : ($choices ? ['full','limited'] : ['full']);
		$items = $choices ? ['type'=>'enum','choices'=>$choices] : ['type'=>'string','maxBytes'=>1];
		$schema = ['encoding'=>'json','method'=>'PUT','path'=>$this->path(),'fields'=>[
			'revision'=>['type'=>'revision','required'=>true],
			'description'=>['type'=>'string','format'=>'apiKeyDescription','minBytes'=>1,'maxBytes'=>120,'required'=>true],
			'readonly'=>['type'=>'boolean','required'=>true],
			'scopeMode'=>['type'=>'enum','choices'=>$modes,'required'=>true],
			'scopes'=>['type'=>'list','unique'=>true,'minItems'=>0,'maxItems'=>max(1,count($choices)),'items'=>$items,'required'=>true],
			'expiresDays'=>['type'=>'integer','min'=>1,'max'=>PersonalKeyIssuer::MAX_DAYS,'required'=>false],
		],'checks'=>[]];
		if ($choices) $schema['checks'][] = ['kind'=>'countWhen','field'=>'scopes','other'=>'scopeMode','equals'=>'limited','min'=>1,'max'=>count($choices)];
		if ($this->administrative) {
			$schema['fields']['recipientUid'] = ['type'=>'integer','min'=>0,'max'=>4294967294,'required'=>true];
			$schema['recipientPath'] = self::RECIPIENTS;
		}
		$expires = $draft['expires'] ?? $actor?->expires;
		if ($expires !== null) {
			$remaining = intdiv(max(0,$expires-time()),86400);
			if ($remaining === 0) unset($schema['fields']['expiresDays']);
			else $schema['fields']['expiresDays']['max'] = min($remaining,PersonalKeyIssuer::MAX_DAYS);
		}
		if (in_array('full',$schema['fields']['scopeMode']['choices'],true)) {
			$schema['checks'][] = ['kind'=>'countWhen','field'=>'scopes','other'=>'scopeMode','equals'=>'full','min'=>0,'max'=>0];
		}
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store,array $values,callable $authorize): array {
		try {
			return $store->editDocument(function(DOMDocument $doc) use ($authorize,$values): array {
				$actor = $authorize($doc);
				$issuer = new PersonalKeyIssuer($doc,$actor,$this->administrative ? $values['recipientUid'] : null);
				return $issuer->issue($values,time());
			});
		} catch (DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		} catch (InvalidField $error) {
			throw FormError::validation($error,$this->schema()['fields'],'Check the personal API key settings.');
		}
	}
}
