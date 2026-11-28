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
use FreeSense\Firewall\FilterLog\FilterLogRotation;
use FreeSense\Firewall\FilterLog\LogCompression;

final class LogStorageForm implements SystemCommand {
	public const string PATH = LogDisplayForm::PATH . '/storage';
	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::EditLogDisplay; }

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method'=>'PUT','path'=>self::PATH,'encoding'=>'json','fields'=>[
			'revision'=>['type'=>'revision','required'=>true],
			'logfilesize'=>['type'=>'integer','required'=>true,'min'=>FilterLogRotation::MIN_BYTES,'max'=>FilterLogRotation::MAX_BYTES,'label'=>'Log rotation size (bytes)'],
			'logcompressiontype'=>['type'=>'enum','required'=>true,'choices'=>array_column(LogCompression::cases(),'value'),'label'=>'Log compression'],
			'rotatecount'=>['type'=>'integer','required'=>true,'min'=>0,'max'=>FilterLogRotation::MAX_COUNT,'label'=>'Log retention count'],
		]];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($authorize,$values): array {
				$authorize($doc);
				return FilterLogRotation::save($doc,$values);
			}, static function (DOMDocument $doc, array $saved): array {
				try {
					FilterLogRotation::synchronize($doc);
				} catch (\RuntimeException) {
					throw new FormError(503,'rotation_pending','The settings were saved. The rotation rule could not be installed. Refresh and retry.');
				}
				return $saved;
			});
		} catch (\DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		}
	}
}
