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
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\Network\VirtualIp\VirtualIps;
use InvalidArgumentException;

enum OutboundMappingForm: string implements SystemCommand {
	case Create = 'createOutboundMapping';
	case Edit = 'editOutboundMapping';
	case Manage = 'manageOutboundMapping';
	case Bulk = 'bulkOutboundMappings';
	public const string CATALOG = '/api/v1/firewall/nat/outbound';
	/** Settings a client that does not know them keeps when it edits. */
	private const array KEPT = ['source_not', 'destination_not', 'target', 'family', 'pool_options', 'source_hash_key', 'endpoint_independent', 'no_sync'];

	public static function listing(DOMDocument $doc): array {
		$draft = OutboundMappings::draft($doc);
		$draft['automatic_mapping'] = null;
		if (in_array($draft['mode'], ['automatic', 'hybrid'], true)) {
			try {
				$automatic = OutboundNat::resolve($doc, 'automatic', ApplianceTopology::of($doc)->lan($doc), []);
				// null: no uplink and no other internal network to translate (a WAN without IPv4).
				$draft['automatic_mapping'] = $automatic?->input();
			} catch (InvalidArgumentException) {
				// Keep the draft editable while an interface assignment is being repaired.
			}
		}
		return $draft;
	}

	public function path(): string {
		return self::CATALOG . match ($this) { self::Create => '/create', self::Edit => '/edit', self::Manage => '/manage', self::Bulk => '/bulk' };
	}

	public function permission(): ApiPermission {
		return $this === self::Manage || $this === self::Bulk ? ApiPermission::EditNat : ApiPermission::EditOutboundMapping;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		$checks = [];
		$labels = [];
		if ($this === self::Edit || $this === self::Manage) {
			$fields['id'] = ['type' => 'string', 'format' => 'identifier128', 'maxBytes' => 32, 'required' => true, 'label' => 'Mapping ID'];
		}
		if ($this === self::Manage) {
			$fields['operation'] = ['type' => 'enum', 'choices' => OrderedMappingRows::ACTIONS, 'required' => true, 'label' => 'Mapping action'];
		} elseif ($this === self::Bulk) {
			$fields += OrderedMappingRows::bulkFields(OutboundMappings::MAX);
		} else {
			[$roles, $names] = OrderedMappingRows::interfaces($document);
			$flag = ['type' => 'boolean', 'required' => false];
			$port = ['type' => 'integer', 'min' => PortRange::MIN, 'max' => PortRange::MAX, 'required' => false];
			$fields += [
				'enabled' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable mapping'],
				'action' => ['type' => 'enum', 'choices' => OutboundMapping::ACTIONS, 'required' => true, 'label' => 'Translation'],
				'interface' => ['type' => 'enum', 'choices' => $roles, 'required' => false, 'label' => 'Interface'],
				'family' => ['type' => 'enum', 'choices' => OutboundMapping::FAMILIES, 'required' => false, 'label' => 'Address Family'],
				'protocol' => ['type' => 'enum', 'choices' => OutboundMapping::PROTOCOLS, 'required' => true, 'label' => 'Protocol'],
			];
			foreach (['source' => 'Source', 'destination' => 'Destination'] as $side => $label) {
				$fields[$side] = ['type' => 'string', 'format' => 'natSelectorAny', 'maxBytes' => 49, 'required' => true, 'label' => "$label address"];
				$fields[$side . '_not'] = $flag + ['label' => "Invert $side"];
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
			$fields['target'] = ['type' => 'string', 'format' => 'natSelectorAny', 'maxBytes' => 49, 'required' => false, 'label' => 'Translation address'];
			$fields['pool_options'] = ['type' => 'enum', 'choices' => ['default', ...OutboundMapping::POOL_OPTIONS], 'required' => false, 'label' => 'Pool options'];
			$fields['source_hash_key'] = ['type' => 'string', 'format' => 'printableLine', 'maxBytes' => 128, 'required' => false, 'label' => 'Source Hash Key'];
			$fields['nat_port'] = $port + ['label' => 'Translation first port'];
			$fields['nat_port_end'] = $port + ['label' => 'Translation last port'];
			$fields['static_port'] = $flag + ['label' => 'Static Port'];
			$fields['endpoint_independent'] = $flag + ['label' => 'Endpoint-Independent Mapping'];
			$fields['no_sync'] = $flag + ['label' => 'No XMLRPC Sync'];
			$fields['description'] = ['type' => 'string', 'format' => 'printableLine', 'maxBytes' => 255, 'required' => false, 'label' => 'Description'];
			if ($this === self::Edit) {
				$fields['replace_selectors'] = $flag + ['label' => 'Clear omitted port selectors'];
			} else {
				$fields['add_top'] = $flag + ['label' => 'Add mapping to the top'];
			}
			$checks[] = ['kind' => 'requiredWith', 'field' => 'nat_port', 'other' => 'nat_port_end'];
			$checks[] = ['kind' => 'ordered', 'field' => 'nat_port_end', 'other' => 'nat_port'];
			$labels = ['interface' => $names, 'family' => ['inet' => 'IPv4', 'inet6' => 'IPv6', 'inet46' => 'IPv4+IPv6'],
				'action' => ['nat' => 'Translate', 'no_nat' => 'Do not NAT'],
				'pool_options' => ['default' => 'Default', 'round-robin' => 'Round Robin', 'round-robin sticky-address' => 'Round Robin with Sticky Address',
					'random' => 'Random', 'random sticky-address' => 'Random with Sticky Address', 'source-hash' => 'Source hash', 'bitmask' => 'Bit mask'],
				'protocol' => ['any' => 'Any', 'tcp' => 'TCP', 'udp' => 'UDP', 'tcp/udp' => 'TCP/UDP', 'sctp' => 'SCTP', 'icmp' => 'ICMP', 'esp' => 'ESP',
					'ah' => 'AH', 'gre' => 'GRE', 'ipencap' => 'IPIP', 'ipv6' => 'IPV6', 'igmp' => 'IGMP', 'carp' => 'CARP', 'pfsync' => 'PFSYNC']];
		}
		$schema = ['method' => 'PUT', 'encoding' => 'json', 'path' => $this->path(), 'fields' => $fields, 'checks' => $checks]
			+ ($labels ? ['choiceLabels' => $labels] : []);
		if ($document !== null) {
			$schema['currentRevision'] = OutboundMappings::draft($document)['revision'];
			if ($this === self::Create || $this === self::Edit) {
				foreach (VirtualIps::choices($document) as $vip) {
					$schema['suggestions']['target'][$vip['address']] = $vip['description'] ?? 'Virtual IP';
				}
			}
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/**
	 * Submitted values that mean "nothing saved", and the 1.2 source hash key rules: other text is hashed to a key and an empty
	 * key with Source hash gets a random one.
	 */
	private static function stored(array $values): array {
		foreach (['family' => 'inet', 'pool_options' => 'default', 'description' => '', 'target' => '', 'source_hash_key' => '',
			'source_port_alias' => '', 'destination_port_alias' => ''] as $name => $unset) {
			if (($values[$name] ?? null) === $unset) {
				unset($values[$name]);
			}
		}
		foreach (['source_not', 'destination_not', 'static_port', 'endpoint_independent', 'no_sync'] as $name) {
			if (($values[$name] ?? null) === false) {
				unset($values[$name]);
			}
		}
		if (($values['pool_options'] ?? null) === 'source-hash') {
			$key = $values['source_hash_key'] ?? null;
			$values['source_hash_key'] = $key === null ? '0x' . bin2hex(random_bytes(16))
				: (str_starts_with($key, '0x') ? $key : '0x' . md5($key));
		} else {
			unset($values['source_hash_key']);
		}
		return $values;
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
					$top = ($values['add_top'] ?? false) === true;
					unset($values['add_top']);
					$row = ['id' => $id] + self::stored($values);
					$rows = $top ? [$row, ...$rows] : [...$rows, $row];
				} elseif ($this === self::Bulk) {
					$id = $values['ids'][0];
					OrderedMappingRows::bulk($rows, $values['ids'], $values['operation']);
				} else {
					$index = OrderedMappingRows::index($rows, $id);
					if ($this === self::Edit) {
						$replace = $values['replace_selectors'] ?? false;
						unset($values['replace_selectors']);
						// A client that does not know these must not change what the mapping matches or translates to.
						$values += array_intersect_key($rows[$index], array_flip(self::KEPT));
						if (!$replace) {
							$values += array_intersect_key($rows[$index], array_flip(['source_port', 'source_port_end', 'source_port_alias',
								'destination_port', 'destination_port_end', 'destination_port_alias', 'nat_port', 'nat_port_end']));
						}
						$rows[$index] = self::stored($values);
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
