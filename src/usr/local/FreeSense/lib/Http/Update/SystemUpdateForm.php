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
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;
use FreeSense\System\Update\SystemUpdate;
use FreeSense\System\Update\UfsConfirmationRequired;
use FreeSense\System\Update\UpdateSettings;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** System > Update > System Update writes: check for updates (fetch the catalogues), run the update, restart. Each runs after the grant is rechecked. */
enum SystemUpdateForm: string implements SystemCommand {
	case Check = 'checkSystemUpdate';
	case Start = 'startSystemUpdate';
	case Reboot = 'rebootSystem';

	public const string PAGE = '/system/update';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Check => '/check', self::Start => '/start', self::Reboot => '/reboot',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditSystemUpdate;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = match ($this) {
			self::Check, self::Reboot => [],
			self::Start => ['confirmUfs' => ['type' => 'boolean', 'required' => true, 'label' => 'I understand that this system cannot roll the update back.']],
		};
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => $this->path(), 'fields' => $fields];
		if ($this === self::Reboot) {
			$schema['confirmation'] = 'Restart the appliance now? Connections are dropped until it is back.';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?SystemUpdate $update = null): array {
		$update ??= SystemUpdate::standard();
		try {
			// The grant is checked and the settings are read under the lock; pkg then runs without holding it.
			[$settings, $environments] = $store->withLockedDocument(static function (DOMDocument $document) use ($authorize): array {
				$authorize($document);
				return [UpdateSettings::read($document), BootEnvironmentSettings::read($document)];
			});
			return match ($this) {
				self::Check => ['message' => 'Checking for updates.', 'job' => $update->check($settings)],
				self::Start => ['message' => 'The update started.'] + $update->start($settings, $values['confirmUfs'], $environments),
				self::Reboot => $this->restart($update),
			};
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (UfsConfirmationRequired $error) {
			throw new FormError(409, 'ufs_confirmation_required', $error->getMessage());
		} catch (DomainException $error) {
			throw new FormError(409, 'update_refused', $error->getMessage());
		} catch (RuntimeException $error) {
			throw new FormError(503, 'update_failed', $error->getMessage());
		}
	}

	/** @return array<string,mixed> */
	private function restart(SystemUpdate $update): array {
		$update->reboot();
		return ['message' => 'The appliance is restarting.'];
	}
}
