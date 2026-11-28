<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\{ApiPermission,PersonalApiKeys};
use FreeSense\Config\ConfigurationStore;

final class PersonalApiKeysForm implements SystemCommand {
	public const string PATH = '/api/v1/me/api-keys';
	public const string OPERATION = 'revokeOwnApiKeys';
	public function path(): string { return self::PATH.'/revoke'; }
	public function permission(): ApiPermission { return ApiPermission::RevokeOwnApiKeys; }
	public function schema(?DOMDocument $document = null): array {
		$schema = ['encoding'=>'json','method'=>'PUT','path'=>$this->path(),'fields'=>[
			'revision'=>['type'=>'revision','required'=>true],
			'confirmation'=>['type'=>'enum','choices'=>['revoke-all'],'required'=>true],
		]];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}
	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function(DOMDocument $doc) use ($values,$authorize): array {
				$owner = $authorize($doc);
				if (($values['confirmation'] ?? null) !== 'revoke-all') throw new FormError(422,'confirmation','Confirm revocation of your personal API keys.');
				return (new PersonalApiKeys($doc,$owner))->revoke($values['revision']);
			});
		} catch (DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		}
	}
}
