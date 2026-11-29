<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\RestApi\RestApiRequestLog;

/** Status > REST API "Clear log": as in 1.2 it also needs the System > REST API page. */
enum RestApiLogForm: string implements SystemCommand {
	case Clear = 'clearRestApiLog';

	public const string PATH = '/api/v1' . RestApiStatusPage::PAGE . '/clear';

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditRestApiSettings;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json',
			'fields' => ['confirmation' => ['type' => 'enum', 'required' => true, 'label' => 'Confirmation', 'choices' => ['clear']]]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?RestApiRequestLog $log = null): array {
		$authorize($store->document());
		if (!($log ?? new RestApiRequestLog())->clear()) {
			throw new FormError(409, 'log_unavailable', 'The log could not be cleared.');
		}
		return ['message' => 'The REST API request log was cleared.'];
	}
}
