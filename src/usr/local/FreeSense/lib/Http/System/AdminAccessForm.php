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
use FreeSense\System\Admin\AdminAccessApplier;
use FreeSense\System\Admin\AdminAccessConfig;
use FreeSense\System\Admin\AntiLockoutGuard;
use FreeSense\System\Admin\ConsoleFacts;
use FreeSense\System\StepFailure;
use FreeSense\System\RestApi\RestApiListeners;
use FreeSense\System\Ssh\SerialConsoleSettings;
use FreeSense\System\Ssh\SshdSettings;
use FreeSense\System\Ssh\SshGuardService;
use FreeSense\System\Ssh\SshGuardSettings;
use FreeSense\System\Ssh\SshTwoFactorService;
use FreeSense\System\ApplyStep;
use FreeSense\Validation\InvalidField;
use FreeSense\Web\AdminAccessSettings;
use RuntimeException;

/**
 * System > Advanced > Admin Access. Save validates every value, applies what changed on the appliance (secure shell with
 * rollback, login protection, serial console) and writes the configuration only when that succeeded.
 */
enum AdminAccessForm: string implements SystemCommand {
	case Save = 'saveAdminAccess';

	public const string PAGE = '/system/advanced/admin';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string { return self::PATH; }
	public function permission(): ApiPermission { return ApiPermission::EditAdminAccess; }

	public function schema(?DOMDocument $document = null): array {
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$count = static fn(string $label): array => ['type' => 'integer', 'required' => true, 'label' => $label, 'min' => 1, 'max' => SshGuardSettings::MAX_VALUE];
		$names = static fn(string $label, int $max, string $format, int $bytes): array => ['type' => 'list', 'required' => true, 'label' => $label,
			'minItems' => 0, 'maxItems' => $max, 'unique' => true, 'items' => ['type' => 'string', 'minBytes' => 1, 'maxBytes' => $bytes, 'format' => $format]];
		$fields = [
			'revision' => ['type' => 'revision', 'required' => true],
			'webgui-hsts' => $flag('Disable HTTP Strict Transport Security'),
			'webgui-login-messages' => $flag('Lower syslog level for successful GUI login events'),
			'noantilockout' => $flag('Disable webConfigurator anti-lockout rule'),
			'nodnsrebindcheck' => $flag('Disable DNS Rebinding Checks'),
			'webguiport' => ['type' => 'integer', 'required' => false, 'label' => 'TCP port', 'min' => 1, 'max' => 65535],
			'ssl-certref' => ['type' => 'string', 'required' => false, 'label' => 'SSL/TLS Certificate', 'minBytes' => 0, 'maxBytes' => 13, 'format' => 'printableLine'],
			'althostnames' => $names('Alternate Hostnames', AdminAccessConfig::MAX_NAMES, 'networkHost', 253),
			'pagenamefirst' => $flag('Display page name first in browser tab'),
			'webgui-api-key-sign-in' => $flag('Allow API key sign-in'),
			'enablesshd' => $flag('Enable Secure Shell'),
			'sshdkeyonly' => ['type' => 'enum', 'required' => true, 'label' => 'SSHd Key Only', 'choices' => SshdSettings::AUTHENTICATION],
			'sshdagentforwarding' => $flag('Allow Agent Forwarding'),
			'sshport' => ['type' => 'integer', 'required' => true, 'label' => 'SSH port', 'min' => 1, 'max' => 65535],
			'sshguard_threshold' => $count('Threshold'),
			'sshguard_blocktime' => $count('Blocktime'),
			'sshguard_detection_time' => $count('Detection time'),
			'sshguard_whitelist' => $names('Pass list', SshGuardSettings::MAX_PASS_LIST, 'ipHostOrNetwork', 64),
			'enableserial' => $flag('Serial Terminal'),
			'serialspeed' => ['type' => 'enum', 'required' => true, 'label' => 'Serial Speed', 'choices' => SerialConsoleSettings::SPEEDS],
			'primaryconsole' => ['type' => 'enum', 'required' => true, 'label' => 'Primary Console', 'choices' => SerialConsoleSettings::PRIMARY],
			'disableconsolemenu' => $flag('Console menu'),
		];
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json', 'fields' => $fields];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?AdminAccessApplier $applier = null,
		?ConsoleFacts $console = null, ?AntiLockoutGuard $guard = null): array {
		$applier ??= AdminAccessApplier::standard();
		$console ??= ConsoleFacts::standard();
		$guard ??= new AntiLockoutGuard();
		try {
			$saved = [];
			$result = $store->editDocument(static function (DOMDocument $document) use ($values, $authorize, $applier, $console, $guard, &$saved): array {
				$identity = $authorize($document);
				$fields = $values;
				unset($fields['revision']);
				$primary = $console->primary();
				[$before, $after] = AdminAccessConfig::replace($document, $values['revision'], $fields, $primary, $guard);
				$steps = array_map(static fn($step): array => $step->record(), $applier->apply($before, $after, $primary));
				$saved = [$before, $after];
				return AdminAccessConfig::view($document, $primary) + ['steps' => $steps,
					'browserTitle' => AdminAccessSettings::title($document, $identity->username)];
			});
			foreach ($applier->applySaved(...$saved, store: $store) as $step) {
				$result['steps'][] = $step->record();
			}
			// The two-factor `Match` blocks depend on the secure shell choices.
			$warning = SshTwoFactorService::standard()?->tryApply($store);
			if ($warning !== null) $result['steps'][] = (new ApplyStep('sshd-two-factor', false, $warning))->record();
			return $result;
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (StepFailure $error) {
			throw new FormError(503, 'apply_failed', $error->getMessage());
		} catch (RuntimeException) {
			throw new FormError(503, 'apply_failed', 'The admin access settings could not be saved or applied.');
		}
	}

	public static function page(DOMDocument $document, ?ConsoleFacts $console = null): array {
		return AdminAccessConfig::view($document, ($console ?? ConsoleFacts::standard())->primary())
			+ ['loginProtection' => SshGuardService::enforcement(), 'certificates' => (object)RestApiListeners::certificates($document)];
	}
}
