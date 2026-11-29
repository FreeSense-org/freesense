<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\BroadcastLinks;
use FreeSense\Firewall\IngressLinks;
use FreeSense\Firewall\MulticastLinks;
use FreeSense\Firewall\Nat\OutboundNat;
use FreeSense\Firewall\Activation\PolicyPreview;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\RuleListJson;
use FreeSense\Firewall\Schedules\Schedules;
use FreeSense\Firewall\Shaper\ShaperReferences;

/* Expose draft edits to authorized clients through the same owners as the local administrator CLI. */
enum FirewallForm: string implements SystemCommand {
	case NatMode = 'natMode';
	case SaveRules = 'saveRules';
	case ImportRules = 'importRules';

	public function path(): string {
		return match ($this) {
			self::NatMode => '/api/v1/firewall/nat/outbound-mode',
			self::SaveRules => '/api/v1/firewall/rules',
			self::ImportRules => '/api/v1/firewall/rules/import',
		};
	}

	public function permission(): ApiPermission {
		return $this === self::NatMode ? ApiPermission::EditNat : ApiPermission::EditRules;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this === self::NatMode) {
			$fields['mode'] = ['type' => 'enum', 'label' => 'NAT mode', 'required' => true, 'choices' => OutboundNat::MODES];
		} else {
			$key = $this === self::ImportRules ? 'file' : 'rules';
			$fields[$key] = ['type' => $key, 'required' => true, 'maxItems' => PolicyPreview::MAX_RULES,
				'maxBytes' => RuleListJson::MAX_BYTES, 'itemFields' => ['id' => ['type' => 'id', 'required' => false],
					'enabled' => ['type' => 'boolean', 'required' => true]] + PolicyRule::fieldSchema()];
			if ($this === self::ImportRules) {
				$fields[$key] += ['label' => 'JSON rules file', 'maxNameBytes' => 255, 'maxFiles' => 1,
					'maxTotalBytes' => RuleListJson::MAX_BYTES, 'allowEmpty' => false];
			}
			if ($document !== null) {
				// Rule writers need the names they can reference. Membership belongs to the aliases page.
				$fields[$key]['aliasNames'] = AliasCatalog::Addresses->names($document);
				$fields[$key]['portAliasNames'] = AliasCatalog::Ports->names($document);
				$fields[$key]['scheduleNames'] = array_map(strval(...), array_keys(Schedules::entries($document)));
				$fields[$key]['queueNames'] = array_map(strval(...), array_keys(ShaperReferences::queueNames($document)));
				$fields[$key]['limiterNames'] = (object)ShaperReferences::limiterKinds($document);
				$fields[$key]['virtualIps'] = array_values(\FreeSense\Network\VirtualIp\VirtualIps::choices($document));
				$choices = MulticastLinks::choices($document);
				$fields[$key]['internalRoles'] = $choices['roles'];
				$fields[$key]['ipv4IngressRoles'] = $choices['ipv4IngressRoles'];
				$fields[$key]['broadcastLinks'] = BroadcastLinks::choices(MulticastLinks::editContext($document));
				$fields[$key] += IngressLinks::choices($document);
			}
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => $this === self::ImportRules ? 'multipart' : 'json',
			'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** Rule writes use the current identity returned by the authorization check under the configuration lock. */
	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$field = match ($this) { self::NatMode => 'mode', self::SaveRules => 'rules', self::ImportRules => 'file' };
		try {
			if ($this === self::NatMode) {
				return OutboundNat::change($store, $values['revision'], $values['mode'], $authorize);
			}
			if ($this === self::ImportRules) {
				$file = $values['file']->open();
				try {
					$rules = RuleListJson::decode(stream_get_contents($file, RuleListJson::MAX_BYTES + 1));
				} finally {
					fclose($file);
				}
			} else {
				$rules = $values['rules'];
			}
			return RuleAccess::save($store, $values['revision'], $rules, $authorize);
		} catch (\InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', [$field => $error->getMessage()]);
		} catch (\DomainException) {
			throw new FormError(409, 'revision_conflict', 'The saved configuration changed. Reload before submitting again.');
		}
	}
}
