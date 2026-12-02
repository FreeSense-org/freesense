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
use FreeSense\Language\Catalogues;
use FreeSense\Web\AccountAppearance;

final class AppearanceForm implements SystemCommand {
	public const string OPERATION = 'saveAccountAppearance';
	public const string PATH = '/api/v1/me/preferences';

	public function __construct(private ?Catalogues $catalogues = null) {}

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::EditOwnAppearance; }

	public function schema(?DOMDocument $document = null, ?ApiIdentity $identity = null): array {
		$fields = ['revision'=>['type'=>'revision','required'=>true]] + AccountAppearance::fields($identity,$this->catalogues());
		$schema = ['method'=>'PUT','path'=>self::PATH,'encoding'=>'json','fields'=>$fields,'choiceLabels'=>AccountAppearance::choices($identity,$this->catalogues())];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	private function catalogues(): Catalogues {
		return $this->catalogues ??= new Catalogues();
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->withLockedDocument(function(DOMDocument $doc) use ($store,$values,$authorize): array {
				$appearance = new AccountAppearance($store->directory,$authorize($doc),$this->catalogues());
				$revision = $values['revision'];
				unset($values['revision']);
				return $appearance->change($revision,$values);
			});
		} catch (\DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		} catch (\InvalidArgumentException $error) {
			throw FormError::validation($error,AccountAppearance::fields(null,$this->catalogues()),'Check the highlighted appearance settings.');
		}
	}
}

