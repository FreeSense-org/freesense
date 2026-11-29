<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Network\Devices\DeviceActivation;
use FreeSense\Network\Devices\VxlanKind;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Devices\DeviceEditor;
use FreeSense\Network\Devices\DeviceKind;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The create, edit and delete commands of one device page. The enum using it declares the cases Create, Edit and Remove,
 * the constant KIND, and its grants. A change is saved and then applied at once, as the pinned pages did.
 */
trait DeviceCommands {
	private function kind(): DeviceKind {
		return DeviceCatalog::kind(self::KIND);
	}

	public function path(): string {
		return self::PATH . match ($this) { self::Create => '', self::Edit => '/edit', self::Remove => '/remove' };
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this !== self::Create) {
			$fields['id'] = ['type' => 'string', 'required' => true, 'maxBytes' => 4, 'format' => 'digitsOrEmpty', 'label' => $this->kind()->titles()[1]];
		}
		if ($this !== self::Remove) {
			$fields += $this->kind()->schemaFields($document);
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?SnapshotCollector $collector = null,
		?DeviceActivation $activation = null): array {
		$kind = $this->kind();
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($values, $authorize, $kind, $collector): array {
				$authorize($doc);
				$revision = $values['revision'];
				$id = $values['id'] ?? null;
				unset($values['revision'], $values['id']);
				$permits = VxlanKind::permits($doc);
				$receipt = $this === self::Remove ? DeviceEditor::remove($doc, $kind, $revision, (string)$id)
					: DeviceEditor::save($doc, $kind, $revision, $id, $values, ($collector ?? new SnapshotCollector())->collect()->devices);
				// The VXLAN pass lives in the firewall policy, which only the operator applies.
				return VxlanKind::permits($doc) === $permits ? $receipt : $receipt + ['firewall' => true];
			}, static function (DOMDocument $doc, array $receipt) use ($activation): array {
				if ($activation === null && PHP_OS !== 'FreeBSD') {
					return $receipt;
				}
				try {
					$result = ($activation ?? new DeviceActivation())->apply($doc);
					$pending = $result['pending'] === [] ? '' : implode(' ', array_map(static fn(string $name, string $why): string => "$name: $why",
						array_keys($result['pending']), $result['pending']));
					return $receipt + ['native' => $pending === '' ? 'current' : 'pending', 'message' => $pending]
						+ ($pending === '' ? [] : ['pending' => $result['pending']]);
				} catch (\RuntimeException | InvalidArgumentException | DomainException $error) {
					// The settings are saved; the next start or save applies them.
					return $receipt + ['native' => 'pending', 'message' => $error->getMessage()];
				}
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'] + ['id' => ['label' => $kind->titles()[1]]], $error->getMessage());
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
	}
}
