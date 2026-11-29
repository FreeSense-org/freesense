<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\RuleSeparators;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Add, change, move and delete the separators of the firewall rule tabs. */
enum RuleSeparatorForm: string implements SystemCommand {
	case Create = 'createRuleSeparator';
	case Save = 'saveRuleSeparator';
	case Remove = 'removeRuleSeparator';
	private const string CATALOG = '/api/v1/firewall/rules/separators';

	public function path(): string {
		return self::CATALOG . match ($this) { self::Create => '', self::Save => '/edit', self::Remove => '/remove' };
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditRules;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this !== self::Create) {
			$fields['id'] = ['type' => 'string', 'format' => 'identifier128', 'maxBytes' => 32, 'required' => true, 'label' => 'Separator ID'];
		}
		$labels = [];
		if ($this !== self::Remove) {
			$fields['tab'] = ['type' => 'string', 'maxBytes' => 38, 'required' => true, 'label' => 'Rule tab'];
			$fields['text'] = ['type' => 'string', 'format' => 'printableLine', 'maxBytes' => 255, 'required' => true, 'label' => 'Separator'];
			$fields['color'] = ['type' => 'enum', 'choices' => RuleSeparators::COLORS, 'required' => true, 'label' => 'Color'];
			$fields['position'] = ['type' => 'integer', 'min' => 0, 'max' => PolicyPreview::MAX_RULES, 'required' => true, 'label' => 'Rules above'];
			$labels = ['color' => ['info' => 'Blue', 'warning' => 'Yellow', 'danger' => 'Red', 'success' => 'Green']];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields] + ($labels ? ['choiceLabels' => $labels] : []);
		if ($document !== null) {
			$schema['currentRevision'] = RuleSeparators::draft($document)['revision'];
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $document) use ($values, $authorize): array {
				$user = $authorize($document);
				$editable = $user instanceof ApiIdentity ? $user->ruleRoles(true) : null;
				$rows = RuleSeparators::draft($document)['separators'];
				$revision = $values['revision'];
				unset($values['revision']);
				$id = $values['id'] ?? null;
				$index = $id === null ? null : array_search($id, array_column($rows, 'id'), true);
				if ($index === false) {
					throw new InvalidField('id', 'The selected separator is unavailable.');
				}
				// A scoped rule editor changes separators of its own interface tabs only.
				foreach ([$index === null ? null : $rows[$index]['tab'], $values['tab'] ?? null] as $tab) {
					if ($editable !== null && $tab !== null && !in_array($tab, $editable, true)) {
						throw new FormError(403, 'forbidden', 'The credential cannot change these firewall rules.');
					}
				}
				if ($this === self::Remove) {
					array_splice($rows, $index, 1);
				} elseif ($index === null) {
					$id = bin2hex(random_bytes(16));
					$rows[] = ['id' => $id] + array_diff_key($values, ['id' => true]);
				} else {
					$rows[$index] = ['id' => $id] + array_diff_key($values, ['id' => true]);
				}
				return ['revision' => RuleSeparators::replace($document, $revision, $rows)['revision'], 'id' => $id];
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'The separators changed. Refresh before saving.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the separator.');
		}
	}
}
