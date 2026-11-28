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
use FreeSense\Web\LogDisplay;

final class LogDisplayForm implements SystemCommand {
	public const string PAGE = '/status/logs/settings';
	public const string PATH = '/api/v1/logs/settings';
	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::EditLogDisplay; }

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision'=>['type'=>'revision','required'=>true],
			'nentries'=>['type'=>'integer','required'=>true,'min'=>LogDisplay::MIN_ENTRIES,'max'=>LogDisplay::MAX_ENTRIES,'label'=>'GUI log entries'],
			'reverse'=>['type'=>'boolean','required'=>true,'label'=>'Show newest entries first'],
			'rawfilter'=>['type'=>'boolean','required'=>true,'label'=>'Show logs as written, without formatting'],
			'filterdescriptions'=>['type'=>'enum','required'=>true,'choices'=>array_keys(LogDisplay::DESCRIPTIONS),'label'=>'Rule descriptions']];
		$schema = ['method'=>'PUT','path'=>self::PATH,'encoding'=>'json','fields'=>$fields,'choiceLabels'=>['filterdescriptions'=>LogDisplay::DESCRIPTIONS]];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($values,$authorize): array {
				$authorize($doc);
				return LogDisplay::save($doc,$values);
			});
		} catch (\DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		}
	}
}
