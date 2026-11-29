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
use FreeSense\Firewall\Nat\OutboundMapping;
use FreeSense\Firewall\Nat\OutboundMappings;
use FreeSense\Firewall\Nat\OutboundNat;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Gateways\Uplinks;
use InvalidArgumentException;

enum OutboundMappingForm: string implements SystemCommand {
	case Create = 'createOutboundMapping';
	case Edit = 'editOutboundMapping';
	case Manage = 'manageOutboundMapping';
	public const string CATALOG = '/api/v1/firewall/nat/outbound';

	public static function listing(DOMDocument $doc): array {
		$draft = OutboundMappings::draft($doc);
		$draft['automatic_mapping'] = null;
		if (in_array($draft['mode'], ['automatic', 'hybrid'], true)) {
			try {
				$automatic = OutboundNat::resolve($doc, 'automatic', InterfaceBinding::forRole($doc, 'lan'), []);
				// null: no uplink and no other internal network to translate (a WAN without IPv4).
				$draft['automatic_mapping'] = $automatic?->input();
			} catch (InvalidArgumentException) {
				// Keep the draft editable while an interface assignment is being repaired.
			}
		}
		return $draft;
	}

	public function path(): string {
		return self::CATALOG . match ($this) { self::Create => '/create', self::Edit => '/edit', self::Manage => '/manage' };
	}

	public function permission(): ApiPermission {
		return $this === self::Manage ? ApiPermission::EditNat : ApiPermission::EditOutboundMapping;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		$checks = [];
		if ($this !== self::Create) {
			$fields['id'] = ['type' => 'string', 'format' => 'identifier128', 'maxBytes' => 32, 'required' => true, 'label' => 'Mapping ID'];
		}
		if ($this === self::Manage) {
			$fields['operation'] = ['type' => 'enum', 'choices' => OrderedMappingRows::ACTIONS, 'required' => true, 'label' => 'Mapping action'];
		} else {
			$uplinks = $document === null ? ['wan'] : (array_keys(Uplinks::devices($document)) ?: ['wan']);
			$fields += [
				'interface' => ['type' => 'enum', 'choices' => array_values(array_unique(['wan', ...$uplinks])), 'required' => false, 'label' => 'Interface'],
				'enabled' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable mapping'],
				'description' => ['type' => 'string', 'format' => 'printableLine', 'maxBytes' => 64, 'required' => false, 'label' => 'Description'],
				'action' => ['type' => 'enum', 'choices' => OutboundMapping::ACTIONS, 'required' => true, 'label' => 'Translation'],
				'protocol' => ['type' => 'enum', 'choices' => OutboundMapping::PROTOCOLS, 'required' => true, 'label' => 'Protocol'],
			];
			foreach (['source' => 'Source', 'destination' => 'Destination'] as $side => $label) {
				$fields[$side] = ['type' => 'string', 'format' => 'outboundIpv4Match', 'maxBytes' => 32, 'required' => true, 'label' => "$label address"];
				$port = ['type' => 'integer', 'min' => PortRange::MIN, 'max' => PortRange::MAX, 'required' => false];
				$start = $side . '_port';
				$end = $start . '_end';
				$alias = $start . '_alias';
				$fields[$start] = $port + ['label' => "$label first port"];
				$fields[$end] = $port + ['label' => "$label last port"];
				$fields[$alias] = ['type' => 'string', 'format' => 'aliasName', 'maxBytes' => 31, 'required' => false, 'label' => "$label port alias"];
				$checks[] = ['kind' => 'requiredWith', 'field' => $start, 'other' => $end];
				$checks[] = ['kind' => 'ordered', 'field' => $end, 'other' => $start];
				$checks[] = ['kind' => 'atMostOne', 'field' => $alias, 'other' => $start];
				foreach ([$start, $end, $alias] as $name) {
					foreach (['icmp', 'any'] as $protocol) {
						$checks[] = ['kind' => 'forbiddenWhen', 'field' => $name, 'other' => 'protocol', 'equals' => $protocol];
					}
				}
			}
			if ($this === self::Edit) {
				$fields['replace_selectors'] = ['type' => 'boolean', 'required' => false, 'label' => 'Clear omitted port selectors'];
			}
			$fields['static_port'] = ['type' => 'boolean', 'required' => false, 'label' => 'Preserve source port'];
			$checks[] = ['kind' => 'forbiddenWhen', 'field' => 'static_port', 'other' => 'action', 'equals' => 'no_nat'];
			$checks[] = ['kind' => 'forbiddenWhen', 'field' => 'static_port', 'other' => 'protocol', 'equals' => 'icmp'];
		}
		$schema = ['method' => 'PUT', 'encoding' => 'json', 'path' => $this->path(), 'fields' => $fields, 'checks' => $checks];
		if (isset($fields['interface']) && $document !== null) {
			foreach ($fields['interface']['choices'] as $role) {
				$schema['choiceLabels']['interface'][$role] = strtoupper($role);
			}
		}
		if ($document !== null) {
			$schema['currentRevision'] = OutboundMappings::draft($document)['revision'];
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($values, $authorize): array {
				$authorize($doc);
				$draft = OutboundMappings::draft($doc);
				$revision = $values['revision'];
				unset($values['revision']);
				if ($draft['revision'] !== $revision) {
					throw new DomainException('Stale outbound mappings.');
				}
				$rows = $draft['mappings'];
				$id = $values['id'] ?? bin2hex(random_bytes(16));
				if ($this === self::Create) {
					$rows[] = ['id' => $id] + $values;
				} else {
					$index = OrderedMappingRows::index($rows, $id);
					if ($this === self::Edit) {
						$replace = $values['replace_selectors'] ?? false;
						unset($values['replace_selectors']);
						if (!$replace) {
							$values += array_intersect_key($rows[$index], array_flip(['source_port', 'source_port_end', 'source_port_alias',
								'destination_port', 'destination_port_end', 'destination_port_alias']));
						}
						$rows[$index] = $values;
					} else {
						OrderedMappingRows::manage($rows, $index, $values['operation']);
					}
				}
				$saved = OutboundMappings::save($doc, $revision, $draft['mode'], $rows);
				return ['revision' => $saved['revision'], 'id' => $id];
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'Outbound mappings changed. Refresh before saving.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the mapping and its selected aliases.');
		}
	}
}
