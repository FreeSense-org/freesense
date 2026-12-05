<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Logs;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\System\Logs\LocalLogFiles;
use FreeSense\System\Logs\LogPolicy;
use InvalidArgumentException;
use RuntimeException;

/** The "What to log" and "Storage" keys of Status > System Logs > Settings: level, format, local logging and the packet and event switches. */
final readonly class LogPolicyForm implements SystemCommand {
	public const string PATH = LogDisplayForm::PATH . '/policy';
	public const string OPERATION = 'saveLogPolicy';

	public function __construct(private LocalLogFiles $files = new LocalLogFiles()) {}

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::EditLogDisplay; }

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true],
			'default_log_level' => ['type' => 'enum', 'required' => true, 'choices' => array_keys(LogPolicy::LEVELS), 'label' => 'Default log level'],
			'format' => ['type' => 'enum', 'required' => true, 'choices' => array_keys(LogPolicy::FORMATS), 'label' => 'Log message format'],
			'disablelocallogging' => ['type' => 'boolean', 'required' => true, 'label' => 'Disable writing log files to the local disk'],
			'logbogons' => ['type' => 'boolean', 'required' => true, 'label' => 'Packets blocked by "Block bogon networks"'],
			'logprivatenets' => ['type' => 'boolean', 'required' => true, 'label' => 'Packets blocked by "Block private networks and loopback addresses"'],
			'loglinklocal4' => ['type' => 'boolean', 'required' => true, 'label' => 'Packets blocked by the default IPv4 link-local rules'],
			'logipoptions' => ['type' => 'boolean', 'required' => true, 'label' => 'Packets blocked for unmatched IP options in pass rules'],
			'lognginx' => ['type' => 'boolean', 'required' => true, 'label' => 'Web server errors (GUI and Captive Portal)'],
			'logconfigchanges' => ['type' => 'boolean', 'required' => true, 'label' => 'Configuration changes']];
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json', 'fields' => $fields,
			'choiceLabels' => ['default_log_level' => LogPolicy::LEVELS, 'format' => LogPolicy::FORMATS]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(static function (DOMDocument $doc) use ($authorize, $values): array {
				$authorize($doc);
				return LogPolicy::save($doc, $values);
			}, function (DOMDocument $doc, array $saved): array {
				try {
					$this->files->apply($doc);
				} catch (RuntimeException|DomainException) {
					throw new FormError(503, 'apply_pending', 'The settings were saved. The system log service could not apply them. Refresh and retry.');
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
