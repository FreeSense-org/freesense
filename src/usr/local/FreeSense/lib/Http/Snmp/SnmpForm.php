<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Snmp;

use DomainException;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\System\Snmp\SnmpService;
use FreeSense\System\Snmp\SnmpSettings;
use FreeSense\System\Snmp\SnmpSettingsEditor;
use FreeSense\System\StepFailure;
use FreeSense\Validation\InvalidField;
use RuntimeException;
use Throwable;

/**
 * Services > SNMP (pinned services_snmp.php), the base bsnmpd daemon. A save restarts the daemon at once, as in 1.2. The
 * community and trap strings are write only: an empty field keeps the stored value.
 */
enum SnmpForm: string implements SystemCommand {
	case Save = 'saveSnmpSettings';

	public const string PAGE = '/services/snmp';

	public function path(): string {
		return '/api/v1' . self::PAGE;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditSnmp;
	}

	public function schema(?DOMDocument $document = null): array {
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$text = static fn(string $label, int $max): array => ['type' => 'string', 'required' => true, 'label' => $label, 'maxBytes' => $max];
		$bind = $document === null ? ['all' => 'All', 'lan' => 'LAN', 'lo0' => 'Localhost'] : SnmpSettingsEditor::bindChoices($document);
		$fields = ['revision' => ['type' => 'revision', 'required' => true], 'enable' => $flag('Enable the SNMP Daemon and its controls'),
			'pollport' => $text('Polling Port', 5),
			'syslocation' => $text('System Location', 255), 'syscontact' => $text('System Contact', 255),
			'rocommunity' => $text('Read Community String', 255) + ['sensitive' => true],
			'trapenable' => $flag('Enable the SNMP Trap and its controls'),
			'trapserver' => $text('Trap server', 253),
			'trapserverport' => $text('Trap Server Port', 5),
			'trapstring' => $text('SNMP Trap String', 255) + ['sensitive' => true]];
		foreach (SnmpSettings::MODULES as $module => $label) $fields[$module] = $flag($label);
		$fields += [
			'ipprotocol' => ['type' => 'enum', 'required' => true, 'label' => 'Internet Protocol', 'choices' => array_keys(SnmpSettings::PROTOCOLS)],
			'bindip' => ['type' => 'list', 'required' => true, 'label' => 'Bind Interfaces', 'minItems' => 0, 'maxItems' => 128, 'unique' => true,
				'items' => ['type' => 'enum', 'choices' => array_map('strval', array_keys($bind))]],
		];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields,
			'choiceLabels' => ['ipprotocol' => SnmpSettings::PROTOCOLS, 'bindip' => $bind]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?SnmpService $service = null): array {
		$service ??= new SnmpService();
		try {
			return $store->editDocument(static function (DOMDocument $document) use ($values, $authorize): array {
				$authorize($document);
				SnmpSettingsEditor::save($document, $values['revision'], $values);
				return [];
			}, static function (DOMDocument $document) use ($service): array {
				try {
					$message = $service->apply($document);
					$ok = true;
				} catch (Throwable $failure) {
					$message = 'Settings saved. ' . ($failure instanceof StepFailure ? $failure->getMessage() : 'The SNMP daemon could not be reconfigured.');
					$ok = false;
				}
				return self::view($document, $service) + ['applied' => $ok, 'message' => $message];
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema($store->document())['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (RuntimeException) {
			throw new FormError(503, 'save_failed', 'The SNMP settings could not be saved.');
		}
	}

	/** The saved values without the community strings, the edit revision and the daemon state. */
	public static function view(DOMDocument $document, ?SnmpService $service = null): array {
		$service ??= new SnmpService();
		$s = SnmpSettings::fromDocument($document);
		return ['revision' => SnmpSettingsEditor::revision($document), 'installed' => $service->installed(), 'running' => $service->running(),
			'enable' => $s->enabled, 'trapenable' => $s->traps, 'hasCommunity' => $s->texts['rocommunity'] !== '',
			'hasTrapString' => $s->texts['trapstring'] !== '', 'rocommunity' => '', 'trapstring' => '', 'bindip' => $s->bind]
			+ array_intersect_key($s->texts, array_flip(['pollport', 'syslocation', 'syscontact', 'trapserver', 'trapserverport', 'ipprotocol']))
			+ array_intersect_key($s->modules, SnmpSettings::MODULES);
	}
}
