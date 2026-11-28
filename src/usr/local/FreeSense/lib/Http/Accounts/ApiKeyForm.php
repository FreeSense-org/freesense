<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\{ApiKeyInventory,ApiPermission};
use FreeSense\Config\ConfigurationStore;
use FreeSense\Validation\TextFormat;

final readonly class ApiKeyForm implements SystemCommand {
	public const string ALL_PAGE = '/system/rest-api/keys';
	public const string MY_PAGE = '/system/rest-api/my-keys';
	public const string ALL_PATH = '/api/v1'.self::ALL_PAGE;
	public const string MY_PATH = '/api/v1'.self::MY_PAGE;

	public function __construct(private bool $all) {}
	public function path(): string { return ($this->all ? self::ALL_PATH : self::MY_PATH).'/revoke'; }
	public function permission(): ApiPermission { return $this->all ? ApiPermission::RevokeApiKey : ApiPermission::RevokeOwnApiKeys; }
	public function schema(?DOMDocument $document = null): array {
		$schema = ['encoding'=>'json','method'=>'PUT','path'=>$this->path(),'fields'=>[
			'id'=>['type'=>'string','format'=>TextFormat::ApiKeyId->value,'maxBytes'=>12,'required'=>true],
			'revision'=>['type'=>'revision','required'=>true],
			'confirmation'=>['type'=>'enum','choices'=>['revoke'],'required'=>true],
		]];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function(DOMDocument $doc) use ($authorize,$values): array {
				$actor = $authorize($doc);
				if (($values['confirmation'] ?? null) !== 'revoke') throw new FormError(422,'confirmation','Confirm revocation of this API key.');
				return (new ApiKeyInventory($doc,$actor,$this->all))->revoke($values['id'],$values['revision'],time());
			});
		} catch (DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		}
	}
}
