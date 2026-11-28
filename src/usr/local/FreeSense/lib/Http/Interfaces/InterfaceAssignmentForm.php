<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceAssignments;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Validation\InvalidField;

/**
 * Interfaces > Assignments writes: add a free port as the next OPT, change the port of assigned interfaces, delete an unused OPT.
 * Each command rechecks the revision, the observed ports and the usage of the interface under the configuration lock.
 */
enum InterfaceAssignmentForm: string implements SystemCommand {
	case Add = 'addOptAssignment';
	case Save = 'saveInterfaceAssignments';
	case Delete = 'deleteInterface';

	public const string PAGE = '/interfaces/assignments';
	public const string PATH = '/api/v1' . self::PAGE;
	public const int MAX_ROWS = 128;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Add => '', self::Save => '/save', self::Delete => '/delete',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditAssignments;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this === self::Add) {
			$fields['device'] = ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 15, 'label' => 'Network port'];
		} elseif ($this === self::Save) {
			$fields['ports'] = ['type' => 'list', 'required' => true, 'minItems' => 1, 'maxItems' => self::MAX_ROWS, 'label' => 'Network ports',
				'items' => ['type' => 'record', 'fields' => [
					'role' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'assignedRole', 'label' => 'Interface'],
					'device' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 15, 'label' => 'Network port'],
				]]];
		} else {
			$fields['role'] = ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'assignedRole', 'label' => 'Interface'];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($this === self::Delete) {
			$schema['confirmation'] = 'Delete this interface? Its settings are removed and the network port becomes available again.';
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** @param string $prefix installation prefix (optional packages decide whether WireGuard can be assigned) */
	public function execute(ConfigurationStore $store, array $values, callable $authorize, string $prefix = '/usr/local',
		?SnapshotCollector $collector = null): array {
		$collector ??= new SnapshotCollector();
		$assignments = new InterfaceAssignments();
		$wireguard = isset(PackageRegistration::installed($prefix)['wireguard']);
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values, $assignments, $collector, $wireguard): array {
				$authorize($doc);
				$devices = $collector->collect()->devices;
				$view = $assignments->view($doc, $devices, $wireguard);
				if (!hash_equals($view['revision'], $values['revision'])) {
					throw new FormError(409, 'revision_conflict', 'The assignments or available ports changed. Refresh before saving.');
				}
				return match ($this) {
					self::Add => $assignments->add($doc, $values['device'], $devices, $wireguard),
					self::Save => ['changed' => $assignments->assignPorts($doc, array_column($values['ports'], 'device', 'role'), $devices, $wireguard)]
						+ ['message' => 'Saved. The new ports take effect at next start.'],
					self::Delete => $assignments->delete($doc, $values['role']),
				};
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], $error->getMessage());
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
	}
}
