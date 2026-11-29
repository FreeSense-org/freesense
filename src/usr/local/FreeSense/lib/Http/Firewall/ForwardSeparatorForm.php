<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Nat\ForwardSeparators;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Add, change, move and delete the separators of the port forward list. */
enum ForwardSeparatorForm: string implements SystemCommand {
	case Create = 'createForwardSeparator';
	case Save = 'saveForwardSeparator';
	case Remove = 'removeForwardSeparator';
	public const string CATALOG = '/api/v1/firewall/nat/port-forwards/separators';

	public function path(): string {
		return self::CATALOG . match ($this) { self::Create => '', self::Save => '/edit', self::Remove => '/remove' };
	}

	public function permission(): ApiPermission {
		return ApiPermission::ManagePortForwards;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this !== self::Create) {
			$fields['id'] = ['type' => 'string', 'format' => 'identifier128', 'maxBytes' => 32, 'required' => true, 'label' => 'Separator ID'];
		}
		$labels = [];
		if ($this !== self::Remove) {
			$fields['text'] = ['type' => 'string', 'format' => 'printableLine', 'maxBytes' => 255, 'required' => true, 'label' => 'Separator'];
			$fields['color'] = ['type' => 'enum', 'choices' => ForwardSeparators::COLORS, 'required' => true, 'label' => 'Color'];
			$fields['position'] = ['type' => 'integer', 'min' => 0, 'max' => PortForwards::MAX_FORWARDS, 'required' => true, 'label' => 'Forwards above'];
			$labels = ['color' => ['info' => 'Blue', 'warning' => 'Yellow', 'danger' => 'Red', 'success' => 'Green']];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields]
			+ ($labels ? ['choiceLabels' => $labels] : []);
		if ($document !== null) {
			$schema['currentRevision'] = ForwardSeparators::draft($document)['revision'];
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $document) use ($values, $authorize): array {
				$authorize($document);
				$rows = ForwardSeparators::draft($document)['separators'];
				$revision = $values['revision'];
				unset($values['revision']);
				$id = $values['id'] ?? null;
				$index = $id === null ? null : array_search($id, array_column($rows, 'id'), true);
				if ($index === false) {
					throw new InvalidField('id', 'The selected separator is unavailable.');
				}
				if ($this === self::Remove) {
					array_splice($rows, $index, 1);
				} elseif ($index === null) {
					$id = bin2hex(random_bytes(16));
					$rows[] = ['id' => $id] + array_diff_key($values, ['id' => true]);
				} else {
					$rows[$index] = ['id' => $id] + array_diff_key($values, ['id' => true]);
				}
				return ['revision' => ForwardSeparators::replace($document, $revision, $rows)['revision'], 'id' => $id];
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'The separators changed. Refresh before saving.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the separator.');
		}
	}
}
