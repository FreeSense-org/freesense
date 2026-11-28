<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\{ApiIdentity,ApiPermission};
use FreeSense\Config\ConfigurationStore;
use FreeSense\Web\AccountAppearance;

final class AppearanceForm implements SystemCommand {
	public const string OPERATION = 'saveAccountAppearance';
	public const string PATH = '/api/v1/me/preferences';

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::EditOwnAppearance; }

	public function schema(?DOMDocument $document = null, ?ApiIdentity $identity = null): array {
		$fields = ['revision'=>['type'=>'revision','required'=>true]] + AccountAppearance::fields($identity);
		$schema = ['method'=>'PUT','path'=>self::PATH,'encoding'=>'json','fields'=>$fields,'choiceLabels'=>AccountAppearance::choices($identity)];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->withLockedDocument(static function(DOMDocument $doc) use ($store,$values,$authorize): array {
				$appearance = new AccountAppearance($store->directory,$authorize($doc));
				$revision = $values['revision'];
				unset($values['revision']);
				return $appearance->change($revision,$values);
			});
		} catch (\DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		} catch (\InvalidArgumentException $error) {
			throw FormError::validation($error,AccountAppearance::fields(),'Check the highlighted appearance settings.');
		}
	}
}

