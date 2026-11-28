<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Logs;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\RemoteSyslogService;
use RuntimeException;

final class RemoteSyslogActivationForm implements SystemCommand {
	public const string PATH = RemoteSyslogForm::PATH . '/activation';
	public const string OPERATION = 'activateRemoteSyslog';

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::EditLogDisplay; }

	public static function status(ConfigurationStore $store, DOMDocument $document): ManagementResponse {
		try {
			return new ManagementResponse(200,['data'=>RemoteSyslogService::forStore($store)->status($document)]);
		} catch (RuntimeException) {
			return ManagementResponse::error(503,'remote_syslog_unavailable','Remote logging status is unavailable.');
		}
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method'=>'PUT','path'=>self::PATH,'encoding'=>'json','fields'=>[
			'action'=>['type'=>'enum','required'=>true,'choices'=>['apply','rollback']],
			'revision'=>['type'=>'revision','required'=>true],
		]];
		return $schema + ['maxRequestBytes'=>FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->withLockedDocument(static function (DOMDocument $doc) use ($store,$values,$authorize): array {
				$authorize($doc);
				$service = RemoteSyslogService::forStore($store);
				return $values['action'] === 'apply' ? $service->apply($doc,$values['revision']) :
					$service->rollback($doc,$values['revision']);
			});
		} catch (DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		} catch (RuntimeException) {
			throw new FormError(503,'remote_syslog_unavailable','Remote logging could not be activated. Check the service status and try again.');
		}
	}
}
