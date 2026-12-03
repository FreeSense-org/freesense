<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Update;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Update\UpdateBehaviour;
use FreeSense\System\Update\UpdateChannel;
use FreeSense\System\Update\UpdateChannelCatalog;
use FreeSense\System\Update\UpdateInterval;
use FreeSense\System\Update\UpdatePolicy;
use FreeSense\System\Update\UpdateRunner;
use FreeSense\System\Update\UpdateRunnerFactory;
use FreeSense\System\Update\UpdateSettings;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/**
 * System > Update > Update Settings writes. Save stores and validates the update policy only and starts nothing. Check now and
 * Install now go through the release updater (`UpdateRunner`), each after the grant is rechecked under the configuration lock;
 * the updater runs without holding it. A restart is the separate `rebootSystem` command of the System Update commands.
 */
enum UpdateSettingsForm: string implements SystemCommand {
	case Save = 'saveUpdateSettings';
	case CheckNow = 'checkUpdateNow';
	case InstallNow = 'installUpdateNow';

	public const string PAGE = '/system/update/settings';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Save => '', self::CheckNow => '/check', self::InstallNow => '/install',
		};
	}

	public function permission(): ApiPermission {
		return $this === self::Save ? ApiPermission::EditUpdateSettings : ApiPermission::EditSystemUpdate;
	}

	/** @return array<string,array<string,string>> the labels of the choices, by field */
	public static function choiceLabels(): array {
		return [
			'check_interval' => array_column(array_map(static fn(UpdateInterval $i): array => [$i->value, $i->label()], UpdateInterval::cases()), 1, 0),
			'behaviour' => array_column(array_map(static fn(UpdateBehaviour $b): array => [$b->value, $b->label()], UpdateBehaviour::cases()), 1, 0),
			'channel' => array_column(array_map(static fn(UpdateChannel $c): array => [$c->value, $c->label()], UpdateChannel::cases()), 1, 0),
		];
	}

	public function schema(?DOMDocument $document = null): array {
		$time = ['type' => 'string', 'format' => 'clockTime', 'maxBytes' => 5, 'required' => true];
		$fields = match ($this) {
			self::Save => [
				'revision' => ['type' => 'revision', 'required' => true],
				'check_interval' => ['type' => 'enum', 'required' => true, 'label' => 'Check for updates', 'choices' => array_column(UpdateInterval::cases(), 'value')],
				'check_day' => ['type' => 'integer', 'required' => true, 'label' => 'Day', 'min' => 0, 'max' => UpdatePolicy::DAY_MAX],
				'check_time' => $time + ['label' => 'Time'],
				'behaviour' => ['type' => 'enum', 'required' => true, 'label' => 'When an update is found', 'choices' => array_column(UpdateBehaviour::cases(), 'value')],
				'security_auto' => ['type' => 'boolean', 'required' => true, 'label' => 'Install security updates automatically'],
				'window_start' => $time + ['label' => 'Window starts'],
				'window_end' => $time + ['label' => 'Window ends'],
				'channel' => ['type' => 'enum', 'required' => true, 'label' => 'Release channel', 'choices' => array_column(UpdateChannel::cases(), 'value')],
			],
			self::CheckNow, self::InstallNow => [],
		};
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($this === self::Save) {
			$schema['choiceLabels'] = self::choiceLabels();
		}
		if ($this === self::InstallNow) {
			$schema['confirmation'] = 'Install the offered update now? The firewall may need a restart afterwards.';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?UpdateRunner $runner = null): array {
		return $this === self::Save
			? $this->run($store, $values, $authorize, UpdateChannelCatalog::standard())
			: $this->runUpdate($store, $authorize, $runner ?? UpdateRunnerFactory::standard($store));
	}

	public function run(ConfigurationStore $store, array $values, callable $authorize, UpdateChannelCatalog $catalog): array {
		try {
			return $store->editDocument(function (DOMDocument $document) use ($authorize, $values, $catalog): array {
				$authorize($document);
				$fields = $values;
				unset($fields['revision']);
				return UpdateSettings::replace($document, $values['revision'], $fields, $catalog);
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the update settings.');
		}
	}

	/** @return array<string,mixed> */
	private function runUpdate(ConfigurationStore $store, callable $authorize, UpdateRunner $runner): array {
		try {
			$store->withLockedDocument(static function (DOMDocument $document) use ($authorize): void {
				$authorize($document);
			});
			return $this === self::CheckNow
				? ['message' => 'The check is finished.', 'status' => $runner->check()->toArray()]
				: ['message' => 'The update is installed.', 'status' => $runner->apply()->toArray()];
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'update_refused', $error->getMessage());
		} catch (RuntimeException $error) {
			throw new FormError(503, 'update_failed', $error->getMessage());
		}
	}
}
