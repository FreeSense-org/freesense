<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Web\AccountProfile;

final class ProfileForm implements SystemCommand {
	public const string PATH = '/api/v1/me/profile';
	public const string OPERATION = 'saveAccountProfile';
	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::EditOwnProfile; }
	public function schema(?DOMDocument $document = null): array {
		$schema = ['encoding'=>'json','method'=>'PUT','path'=>self::PATH,'fields'=>['revision'=>['type'=>'revision','required'=>true]] + AccountProfile::FIELDS];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}
	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($values,$authorize): array {
				$identity = $authorize($doc);
				if (!$identity->localAccount) throw new FormError(409,'remote_user','The profile of a user from an authentication server is managed on that server.');
				$revision = $values['revision'];
				unset($values['revision']);
				return (new AccountProfile($doc,$identity))->change($revision,$values);
			});
		} catch (\DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		} catch (\InvalidArgumentException $error) {
			throw FormError::validation($error,AccountProfile::FIELDS,'Check the highlighted profile fields.');
		}
	}
}
