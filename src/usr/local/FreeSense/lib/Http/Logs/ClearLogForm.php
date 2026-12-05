<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Logs;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\System\Logs\LogCatalog;
use FreeSense\System\Logs\LogClearer;
use RuntimeException;

/** "Clear log" of one System log, and "Reset log files" of the pinned settings page (every log). It needs the log settings grant, as the pinned page did. */
enum ClearLogForm: string implements SystemCommand {
	case Clear = 'clearLog';
	case Reset = 'resetLogFiles';

	public function path(): string {
		return $this === self::Clear ? SystemLogPage::PATH . '/clear' : SystemLogPage::PATH . '/reset';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditLogDisplay;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = $this === self::Clear ? ['log' => ['type' => 'enum', 'required' => true, 'choices' => (new LogCatalog())->clearableIds(), 'label' => 'Log']] : [];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?LogCatalog $catalog = null): array {
		$catalog ??= new LogCatalog();
		return $store->withLockedDocument(function (DOMDocument $document) use ($authorize, $values, $catalog): array {
			$authorize($document);
			try {
				if ($this === self::Reset) return ['message' => 'The log files have been reset.', 'cleared' => (new LogClearer())->clearAll($catalog)];
				$log = $values['log'] === LogCatalog::FIREWALL ? $catalog->firewall : $catalog->find($values['log']);
				if ($log === null || !$log->clearable) throw new FormError(422, 'invalid_fields', 'This log cannot be cleared.', ['log' => 'This log cannot be cleared.']);
				(new LogClearer())->clear($log);
				return ['message' => 'The log was cleared.', 'cleared' => 1];
			} catch (RuntimeException) {
				throw new FormError(503, 'log_unavailable', 'The log file could not be cleared.');
			}
		});
	}
}
