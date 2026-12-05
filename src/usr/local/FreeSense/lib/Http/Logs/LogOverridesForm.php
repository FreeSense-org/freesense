<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Logs;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\FilterLog\FilterLogRotation;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\System\Logs\LocalLogFiles;
use FreeSense\System\Logs\LogCatalog;
use FreeSense\System\Logs\LogOverrides;
use InvalidArgumentException;
use RuntimeException;

/** The "Log settings" dialog of one log: order, display format, entries shown, rotation size and files kept, overriding the general settings. */
final readonly class LogOverridesForm implements SystemCommand {
	public const string PATH = LogDisplayForm::PATH . '/log';
	public const string OPERATION = 'saveLogSettings';

	public function __construct(private LocalLogFiles $files = new LocalLogFiles(), private LogCatalog $catalog = new LogCatalog()) {}

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::EditLogDisplay; }

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true],
			'log' => ['type' => 'enum', 'required' => true, 'choices' => LogOverrides::targets($this->catalog), 'label' => 'Log'],
			'cronorder' => ['type' => 'enum', 'required' => true, 'choices' => array_keys(LogOverrides::ORDER), 'label' => 'Order'],
			'format' => ['type' => 'enum', 'required' => true, 'choices' => array_keys(LogOverrides::DISPLAY), 'label' => 'Display'],
			'nentries' => ['type' => 'integer', 'required' => false, 'min' => LogOverrides::MIN_ENTRIES, 'max' => LogOverrides::MAX_ENTRIES, 'label' => 'Entries shown'],
			'logfilesize' => ['type' => 'integer', 'required' => false, 'min' => FilterLogRotation::MIN_BYTES, 'max' => FilterLogRotation::MAX_BYTES,
				'label' => 'Rotation size (bytes)'],
			'rotatecount' => ['type' => 'integer', 'required' => false, 'min' => 0, 'max' => FilterLogRotation::MAX_COUNT, 'label' => 'Files kept'],
			'lognginx' => ['type' => 'boolean', 'required' => false, 'label' => 'Log web server errors']];
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json', 'fields' => $fields,
			'choiceLabels' => ['cronorder' => LogOverrides::ORDER, 'format' => LogOverrides::DISPLAY]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$target = LogOverrides::describe($this->catalog, $values['log']);
		if ($target === null) throw new FormError(422, 'invalid_fields', 'Choose one of the listed logs.', ['log' => 'Choose one of the listed logs.']);
		if (isset($values['lognginx']) && $values['log'] !== 'system') {
			throw new FormError(422, 'invalid_fields', 'Only the System log has this setting.', ['lognginx' => 'Only the System log has this setting.']);
		}
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($authorize, $values, $target): array {
				$authorize($doc);
				return LogOverrides::save($doc, $target['settings'], $target['rotates'], $values, $values['lognginx'] ?? null);
			}, function (DOMDocument $doc, array $saved) use ($values): array {
				try {
					$this->files->apply($doc);
					if ($values['log'] === LogOverrides::FIREWALL) FilterLogRotation::synchronize($doc);
				} catch (RuntimeException|DomainException) {
					throw new FormError(503, 'apply_pending', 'The settings were saved. The log rotation rule could not be installed. Refresh and retry.');
				}
				return $saved;
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the log settings.');
		}
	}
}
