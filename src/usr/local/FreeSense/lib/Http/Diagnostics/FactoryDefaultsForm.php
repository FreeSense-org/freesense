<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\FactoryDefaults;
use FreeSense\Config\FactoryReset;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\System\LocalAdministrator;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Diagnostics > Factory Defaults. 2.0 has no default password, so the operator chooses the one of the reset "admin" account here,
 * and types the confirmation word, so a stray click can never wipe the appliance.
 */
enum FactoryDefaultsForm: string implements SystemCommand {
	case Reset = 'resetFactoryDefaults';

	public const string PAGE = '/diagnostics/factory-defaults';
	public const string PATH = '/api/v1' . self::PAGE . '/run';

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::RunFactoryDefaults;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json',
			'confirmation' => 'Reset the appliance to factory defaults? Every setting, user and optional package is removed and the firewall restarts.',
			'fields' => [
				'password' => ['type' => 'string', 'required' => true, 'label' => 'New password of admin', 'minBytes' => 1, 'maxBytes' => 72, 'sensitive' => true],
				'passwordConfirm' => ['type' => 'string', 'required' => true, 'label' => 'Repeat the password', 'minBytes' => 1, 'maxBytes' => 72, 'sensitive' => true],
				'phrase' => ['type' => 'string', 'required' => true, 'label' => 'Confirmation word', 'minBytes' => 1, 'maxBytes' => 32],
			]];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	/** What the reset would do, for the page: the kept ports and the LAN address; `error` when the ports cannot be chosen. */
	public static function describe(?FactoryDefaults $defaults = null): array {
		try {
			return ($defaults ?? self::standard(new ConfigurationStore('/cf/conf/freesense')))->plan() + ['phrase' => FactoryDefaults::CONFIRM, 'error' => null];
		} catch (Throwable $error) {
			return ['wan' => null, 'lan' => null, 'address' => FactoryReset::LAN_ADDRESS, 'phrase' => FactoryDefaults::CONFIRM,
				'error' => $error instanceof RuntimeException ? $error->getMessage() : 'The network ports could not be read.'];
		}
	}

	public static function standard(ConfigurationStore $store): FactoryDefaults {
		return FactoryDefaults::standard(new FactoryReset($store));
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?FactoryDefaults $defaults = null): array {
		$store->withLockedDocument(static function (DOMDocument $document) use ($authorize): void {
			$authorize($document);
		});
		if (($values['phrase'] ?? '') !== FactoryDefaults::CONFIRM) {
			throw new FormError(422, 'invalid_fields', 'Type the confirmation word exactly.', ['phrase' => 'Type the confirmation word exactly.']);
		}
		if (($values['password'] ?? '') !== ($values['passwordConfirm'] ?? null)) {
			throw new FormError(422, 'invalid_fields', 'The passwords do not match.', ['passwordConfirm' => 'The passwords do not match.']);
		}
		try {
			if ($defaults === null) {
				LocalAdministrator::requireFreeBsd();
			}
			$defaults ??= self::standard($store);
			try {
				$defaults->plan();
			} catch (RuntimeException $error) {
				throw new FormError(409, 'reset_refused', $error->getMessage());
			}
			$result = $defaults->perform((string)$values['password'], $authorize);
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', 'Choose a different password.', ['password' => $error->getMessage()]);
		} catch (Throwable) {
			throw new FormError(503, 'reset_failed', 'The factory reset failed. Nothing was changed.');
		}
		return ['message' => $result['rebooting'] ? 'Factory defaults are saved. The firewall is rebooting.' : 'Factory defaults are saved. Reboot the firewall now.',
			'warnings' => $result['warnings'], 'rebooting' => $result['rebooting']];
	}
}
