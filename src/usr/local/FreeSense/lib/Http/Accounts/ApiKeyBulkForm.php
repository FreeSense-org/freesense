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

/**
 * Revoke or delete several API keys in one step (the pinned bulk actions; a row's own button sends one key). Each key is sent as `id:revision`, the
 * revision its row was listed with, and every key is checked before any is changed. Deleting needs the same grant as revoking.
 */
final readonly class ApiKeyBulkForm implements SystemCommand {
	public const string REVOKE = 'revoke';
	public const string DELETE = 'delete';

	public function __construct(private bool $all, private string $action) {}

	public function path(): string {
		return ($this->all ? ApiKeyForm::ALL_PATH : ApiKeyForm::MY_PATH).'/bulk-'.$this->action;
	}

	public function permission(): ApiPermission {
		return $this->all ? ApiPermission::RevokeApiKey : ApiPermission::RevokeOwnApiKeys;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['encoding'=>'json','method'=>'PUT','path'=>$this->path(),'fields'=>[
			'keys'=>['type'=>'list','required'=>true,'label'=>'Keys','minItems'=>1,'maxItems'=>ApiKeyInventory::MAX_BULK,'unique'=>true,
				'items'=>['type'=>'string','minBytes'=>77,'maxBytes'=>77]],
			'confirmation'=>['type'=>'enum','choices'=>[$this->action],'required'=>true],
		]];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function(DOMDocument $doc) use ($authorize,$values): array {
				$actor = $authorize($doc);
				if (($values['confirmation'] ?? null) !== $this->action) throw new FormError(422,'confirmation','Confirm the '.$this->action.' action.');
				$inventory = new ApiKeyInventory($doc,$actor,$this->all);
				$items = array_map(static function(string $key): array {
					if (!preg_match('/\A([0-9a-fA-F]{12}):([0-9a-f]{64})\z/',$key,$match)) throw new FormError(422,'invalid_fields',
						'Select keys from the list.',['keys'=>'Select keys from the list.']);
					return ['id'=>$match[1],'revision'=>$match[2]];
				},$values['keys']);
				return $this->action === self::DELETE ? $inventory->deleteMany($items) : $inventory->revokeMany($items,time());
			});
		} catch (DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		}
	}
}
