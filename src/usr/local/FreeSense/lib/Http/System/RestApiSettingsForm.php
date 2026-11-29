<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\RestApi\RestApiRequestLog;
use FreeSense\System\RestApi\RestApiRuntime;
use FreeSense\System\RestApi\RestApiSettings;
use FreeSense\Validation\InvalidField;

/**
 * System > REST API > Settings write, with the pinned fields and order. Saving prunes the log to the new limits and, as in 1.2,
 * stops or starts the listeners and reloads their firewall rules when the switch or the allowed networks change.
 */
enum RestApiSettingsForm: string implements SystemCommand {
	case Save = 'saveRestApiSettings';

	public const string PAGE = '/system/rest-api/settings';
	public const string PATH = '/api/v1' . self::PAGE;
	public const array LEVEL_LABELS = ['off' => 'Nothing', 'failures' => 'Failed requests (4xx and 5xx)', 'changes' => 'Changes and failed requests', 'all' => 'Every request'];
	public const string SAVED = 'REST API settings saved.';

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditRestApiSettings;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json', 'choiceLabels' => ['log_level' => self::LEVEL_LABELS], 'fields' => [
			'revision' => ['type' => 'revision', 'required' => true],
			'enable' => ['type' => 'boolean', 'required' => false, 'label' => 'Enable'],
			'guiapi' => ['type' => 'boolean', 'required' => false, 'label' => 'WebGUI port'],
			'allowednetworks' => ['type' => 'string', 'required' => true, 'label' => 'Allowed networks', 'minBytes' => 0, 'maxBytes' => 2048, 'format' => 'printableLine'],
			'allowhttp' => ['type' => 'boolean', 'required' => false, 'label' => 'Allow HTTP'],
			'log_level' => ['type' => 'enum', 'required' => true, 'label' => 'Log', 'choices' => RestApiSettings::LEVELS],
			'log_days' => ['type' => 'integer', 'required' => true, 'label' => 'Keep for (days)', 'min' => 1, 'max' => RestApiSettings::MAX_DAYS],
			'log_mb' => ['type' => 'integer', 'required' => true, 'label' => 'Size limit (MB)', 'min' => 1, 'max' => RestApiSettings::MAX_MEGABYTES],
		]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?string $client = null, ?RestApiRequestLog $log = null,
		?RestApiRuntime $runtime = null): array {
		$runtime ??= new RestApiRuntime();
		$before = $runtime->before($store);
		try {
			$result = $store->editDocument(static function (DOMDocument $document) use ($authorize, $values, $client): array {
				$user = $authorize($document);
				$fields = $values;
				unset($fields['revision']);
				// The browser's own session is not limited by the list, so only an API key could lock itself out.
				return RestApiSettings::replace($document, $values['revision'], $fields, ($user->session ?? false) ? null : $client);
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
		($log ?? new RestApiRequestLog())->prune(RestApiSettings::read($store->document()), time());
		$warnings = $runtime->apply($store, $before, \Closure::fromCallable($authorize));
		return $result + ['message' => implode(' ', [self::SAVED, ...$warnings]), 'warnings' => $warnings];
	}
}
