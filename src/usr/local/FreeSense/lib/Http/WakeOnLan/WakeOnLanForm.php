<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\WakeOnLan;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Validation\InvalidField;
use FreeSense\WakeOnLan\WakeDevices;
use FreeSense\WakeOnLan\Waker;
use InvalidArgumentException;
use RuntimeException;

/** Services > Wake-on-LAN: save or delete a device, wake one MAC address, or wake every saved device. */
enum WakeOnLanForm: string implements SystemCommand {
	case Save = 'saveWakeDevice';
	case Remove = 'removeWakeDevice';
	case Wake = 'wakeDevice';
	case WakeAll = 'wakeAllDevices';

	public const string PAGE = '/services/wake-on-lan';

	public function path(): string {
		return '/api/v1' . self::PAGE . match ($this) {
			self::Save => '', self::Remove => '/remove', self::Wake => '/wake', self::WakeAll => '/wake-all',
		};
	}

	public function permission(): ApiPermission {
		// As 1.2: adding and editing devices has its own privilege; waking and deleting belong to the page.
		return $this === self::Save ? ApiPermission::EditWakeOnLan : ApiPermission::ManageWakeOnLan;
	}

	public function schema(?DOMDocument $document = null): array {
		$interfaces = [];
		if ($document !== null) {
			try {
				$interfaces = WakeDevices::interfaces($document);
			} catch (InvalidArgumentException) {
				$interfaces = [];
			}
		}
		$interface = $interfaces === []
			? ['type' => 'string', 'required' => true, 'maxBytes' => 32, 'label' => 'Interface']
			: ['type' => 'enum', 'required' => true, 'choices' => array_map('strval', array_keys($interfaces)), 'label' => 'Interface'];
		$mac = ['type' => 'string', 'required' => true, 'maxBytes' => 17, 'label' => 'MAC address'];
		$revision = ['type' => 'revision', 'required' => true];
		$index = ['type' => 'integer', 'required' => true, 'min' => 0, 'max' => WakeDevices::MAXIMUM, 'label' => 'Device'];
		$fields = match ($this) {
			self::Save => ['revision' => $revision, 'index' => ['required' => false] + $index, 'interface' => $interface, 'mac' => $mac,
				'descr' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => 255, 'label' => 'Description']],
			self::Remove => ['revision' => $revision, 'index' => $index],
			self::Wake => ['interface' => $interface, 'mac' => $mac],
			self::WakeAll => ['revision' => $revision],
		};
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($interfaces !== [] && isset($fields['interface'])) {
			$schema['choiceLabels'] = ['interface' => $interfaces];
		}
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?Waker $waker = null): array {
		$waker ??= new Waker();
		try {
			if ($this === self::Save || $this === self::Remove) {
				return $store->editDocument(function (DOMDocument $document) use ($values, $authorize): array {
					$authorize($document);
					if ($this === self::Remove) {
						WakeDevices::remove($document, $values['revision'], $values['index']);
					} else {
						WakeDevices::save($document, $values['revision'], $values['index'] ?? null, $values['interface'], $values['mac'],
							$values['descr']);
					}
					return ['message' => $this === self::Remove ? 'Device deleted.' : 'Device saved.'];
				});
			}
			$document = $store->document();
			$authorize($document);
			if ($this === self::Wake) {
				$interface = WakeDevices::requireInterface($document, $values['interface']);
				$mac = WakeDevices::requireMac($values['mac']);
				$waker->wake($document, $interface, $mac);
				return ['message' => "Sent magic packet to $mac."];
			}
			WakeDevices::requireRevision($document, $values['revision']);
			$result = $waker->wakeAll($document);
			if ($result['failed'] !== []) {
				throw new FormError(409, 'wake_failed', "Sent {$result['sent']} magic packets. Not woken: " . implode('; ', $result['failed']));
			}
			return ['message' => "Sent magic packet to all {$result['sent']} devices."];
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (RuntimeException $error) {
			if ($error instanceof FormError) throw $error;
			throw new FormError(409, 'wake_failed', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', $error->getMessage());
		}
	}
}
