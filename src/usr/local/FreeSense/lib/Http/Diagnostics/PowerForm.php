<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Notifications\Dispatcher;
use FreeSense\Notifications\Severity;
use FreeSense\System\LocalAdministrator;
use FreeSense\System\PowerControl;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/** Diagnostics > Reboot and Diagnostics > Halt System: confirmed writes that interrupt every connection. */
enum PowerForm: string implements SystemCommand {
	case Reboot = 'rebootAppliance';
	case Halt = 'haltAppliance';

	public const string REBOOT_PAGE = '/diagnostics/reboot';
	public const string HALT_PAGE = '/diagnostics/halt';

	public function path(): string {
		return '/api/v1' . ($this === self::Reboot ? self::REBOOT_PAGE : self::HALT_PAGE) . '/run';
	}

	public function permission(): ApiPermission {
		return $this === self::Reboot ? ApiPermission::RunReboot : ApiPermission::RunHalt;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json',
			'confirmation' => $this === self::Reboot ? 'Restart the appliance now? Connections are dropped until it is back.'
				: 'Turn the appliance off now? It stays off until someone starts it at the machine.',
			'fields' => ['confirm' => ['type' => 'boolean', 'required' => true, 'label' => 'Confirm']]];
		if ($this === self::Reboot) {
			$schema['fields']['mode'] = ['type' => 'enum', 'required' => true, 'label' => 'Restart mode', 'choices' => PowerControl::MODES];
		}
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?PowerControl $power = null, ?\Closure $announce = null): array {
		if (($values['confirm'] ?? false) !== true) {
			throw new FormError(422, 'invalid_fields', 'Confirm the action before it runs.', ['confirm' => 'Confirm the action before it runs.']);
		}
		$store->withLockedDocument(static function (DOMDocument $document) use ($authorize): void {
			$authorize($document);
		});
		$mode = $this === self::Reboot ? (string)($values['mode'] ?? 'normal') : 'normal';
		try {
			if ($power === null) {
				LocalAdministrator::requireFreeBsd();
			}
			// The notice goes out first: the channels need the network that the restart takes down.
			$this->announce($store, $announce, $mode);
			$power ??= new PowerControl();
			$this === self::Reboot ? $power->reboot($mode) : $power->halt();
		} catch (InvalidArgumentException) {
			throw new FormError(422, 'invalid_fields', 'Select a restart mode.', ['mode' => 'Select a restart mode.']);
		} catch (RuntimeException) {
			throw new FormError(503, 'power_failed', $this === self::Reboot ? 'The restart request failed.' : 'The power off request failed.');
		}
		return ['message' => $this === self::Reboot ? 'The appliance is restarting.' : 'The appliance is shutting down.'];
	}

	/** The pinned "is rebooting now" and "is shutting down now" notices; a failing channel never blocks the action. */
	private function announce(ConfigurationStore $store, ?\Closure $announce, string $mode): void {
		$subject = $this === self::Reboot ? 'The appliance is rebooting now' : 'The appliance is shutting down now';
		try {
			$announce !== null ? $announce($subject)
				: Dispatcher::standard($store)->sendNow(Severity::Info, $subject, $mode === 'reroot' ? 'Restart without the firmware (reroot).' : '', 'power');
		} catch (Throwable) {
			// Notices are best effort here.
		}
	}
}
