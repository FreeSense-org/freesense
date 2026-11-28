<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Logs;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;

final class DefaultRuleLogForm implements SystemCommand {
	public const string PATH = LogDisplayForm::PATH . '/firewall';
	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::EditLogDisplay; }

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method'=>'PUT','path'=>self::PATH,'encoding'=>'json','fields'=>[
			'revision'=>['type'=>'revision','required'=>true],
			'logdefaultblock'=>['type'=>'boolean','required'=>true,'label'=>'Packets blocked by the default block rule'],
			'logdefaultpass'=>['type'=>'boolean','required'=>true,'label'=>'Packets passed by the default pass rules'],
		]];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($authorize,$values): array {
				$authorize($doc);
				return DefaultRuleLogging::save($doc,$values);
			});
		} catch (\DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		}
	}
}
