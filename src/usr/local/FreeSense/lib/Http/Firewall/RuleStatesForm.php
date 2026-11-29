<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use Closure;
use DOMDocument;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\FsFilterRuntime;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\RuleDescription;
use FreeSense\Firewall\RuleSeparators;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use RuntimeException;

/** The 1.2 rule action "Kill states on this interface created by this rule". */
final readonly class RuleStatesForm implements SystemCommand {
	public const string ID = 'killRuleStates';

	/** @param ?Closure(string):int $kill */
	public function __construct(private ?Closure $kill = null) {}

	public function path(): string {
		return '/api/v1/firewall/rules/states';
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditRules;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json',
			'fields' => ['id' => ['type' => 'string', 'format' => 'identifier128', 'maxBytes' => 32, 'required' => true, 'label' => 'Rule']]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$label = $store->withLockedDocument(static function (DOMDocument $document) use ($values, $authorize): string {
			$user = $authorize($document);
			$editable = $user instanceof ApiIdentity ? $user->ruleRoles(true) : null;
			$rules = StoredPolicy::fromDocument($document)['rules'];
			$rule = array_column($rules, null, 'id')[$values['id']] ?? null;
			if ($rule === null || ($editable !== null && !in_array(RuleSeparators::tabOf($rule), $editable, true))) {
				throw new FormError(404, 'not_found', 'The rule is unavailable. Refresh the list.');
			}
			if ($rule['action'] !== 'pass') {
				throw new FormError(409, 'no_states', 'Only a pass rule creates states.');
			}
			// States are ended by the label of their rule, which is made from the description.
			$label = RuleDescription::fromFields($rule, $rule['id'])?->label;
			if ($label === null) {
				throw new FormError(409, 'no_label', 'Give the rule a description and apply the changes to end its states.');
			}
			foreach ($rules as $other) {
				if ($other['id'] !== $rule['id'] && RuleDescription::fromFields($other, $other['id'])?->label === $label) {
					throw new FormError(409, 'ambiguous_label', 'Another rule has the same description. Give this rule its own description and apply the changes.');
				}
			}
			return $label;
		});
		try {
			$killed = ($this->kill ?? FsFilterRuntime::endRuleStates(...))($label);
		} catch (RuntimeException) {
			throw new FormError(503, 'states_unavailable', 'The states could not be ended.');
		}
		return ['message' => 'States ended.', 'killed' => $killed];
	}
}
