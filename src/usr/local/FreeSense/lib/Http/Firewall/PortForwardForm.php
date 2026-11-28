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
use FreeSense\Firewall\Nat\PortForward;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Apply one authorized change to the ordered port-forward draft. */
enum PortForwardForm: string implements SystemCommand {
	case Create = 'createPortForward';
	case Edit = 'editPortForward';
	case Enable = 'setPortForwardEnabled';
	case Move = 'movePortForward';
	case Remove = 'removePortForward';

	public const string CATALOG = '/api/v1/firewall/nat/port-forwards';
	private const array SOURCE_FIELDS = ['source' => true, 'source_port' => true, 'source_port_end' => true, 'source_port_alias' => true];

	public function path(): string {
		return self::CATALOG . match ($this) {
			self::Create => '', self::Edit => '/edit', self::Enable => '/enabled', self::Move => '/move', self::Remove => '/remove',
		};
	}

	public function permission(): ApiPermission {
		return match ($this) {
			self::Create, self::Edit => ApiPermission::EditPortForward,
			default => ApiPermission::ManagePortForwards,
		};
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		$checks = [];
		if ($this !== self::Create) {
			$fields['id'] = ['type' => 'string', 'format' => 'identifier128', 'maxBytes' => 32, 'required' => true, 'label' => 'Forward ID'];
		}
		if (in_array($this, [self::Create, self::Edit, self::Enable], true)) {
			$fields['enabled'] = ['type' => 'boolean', 'required' => true, 'label' => 'Enable forwarding'];
		}
		if ($this === self::Create || $this === self::Edit) {
			$port = ['type' => 'integer', 'min' => PortRange::MIN, 'max' => PortRange::MAX];
			$alias = ['type' => 'string', 'format' => 'aliasName', 'maxBytes' => 31, 'required' => false];
			$fields += [
				'protocol' => ['type' => 'enum', 'choices' => PortForward::PROTOCOLS, 'required' => true, 'label' => 'Protocol'],
				'source' => ['type' => 'string', 'format' => 'ipv4HostNetworkOrAlias', 'maxBytes' => 32, 'required' => false, 'label' => 'Source address or network'],
				'source_port' => $port + ['required' => false, 'label' => 'First source port'],
				'source_port_end' => $port + ['required' => false, 'label' => 'Last source port'],
				'source_port_alias' => $alias + ['label' => 'Source port alias'],
				'public_vip' => ['type'=>'string', 'maxBytes'=>32, 'required'=>false, 'label'=>'Destination address'],
				'public_port' => $port + ['required' => false, 'label' => 'First WAN port'],
				'public_port_end' => $port + ['required' => false, 'label' => 'Last WAN port'],
				'public_port_alias' => $alias + ['label' => 'WAN port alias'],
				'target' => ['type' => 'string', 'format' => 'ipv4Unicast', 'maxBytes' => 15, 'required' => true, 'label' => 'LAN target address'],
				'target_port' => $port + ['required' => false, 'label' => 'First target port'],
			];
			if ($this === self::Edit) {
				$fields['replace_source'] = ['type' => 'boolean', 'required' => false, 'label' => 'Replace saved source settings'];
			}
			$checks = [['kind' => 'exactlyOne', 'field' => 'public_port', 'other' => 'public_port_alias'],
				['kind' => 'atMostOne', 'field' => 'source_port_alias', 'other' => 'source_port'],
				['kind' => 'requiredWith', 'field' => 'target_port', 'other' => 'public_port'],
				['kind' => 'requiredWith', 'field' => 'public_port', 'other' => 'public_port_end'],
				['kind' => 'requiredWith', 'field' => 'source_port', 'other' => 'source_port_end'],
				['kind' => 'ordered', 'field' => 'source_port_end', 'other' => 'source_port'],
				['kind' => 'ordered', 'field' => 'public_port_end', 'other' => 'public_port'],
				['kind' => 'translatedPortRange', 'field' => 'target_port', 'other' => 'public_port', 'end' => 'public_port_end']];
		}
		if ($this === self::Move) {
			$fields['direction'] = ['type' => 'enum', 'required' => true, 'choices' => ['up', 'down'], 'label' => 'Direction'];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields, 'checks' => $checks];
		if ($document !== null && ($this === self::Create || $this === self::Edit)) {
			$schema['fields']['public_vip']['type'] = 'enum';
			unset($schema['fields']['public_vip']['maxBytes']);
			$schema['fields']['public_vip']['choices'] = ['primary', ...array_keys(VirtualIps::choices($document, 'wan', 4))];
			$schema['choiceLabels']['public_vip'] = ['primary'=>'WAN address'];
			foreach (VirtualIps::choices($document, 'wan', 4) as $id => $vip) {
				$schema['choiceLabels']['public_vip'][$id] = $vip['address'] . (isset($vip['description']) ? ' · ' . $vip['description'] : '');
			}
			$schema['currentRevision'] = PortForwards::draft($document)['revision'];
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $document) use ($values, $authorize): array {
				$authorize($document);
				$draft = PortForwards::draft($document);
				$revision = $values['revision'];
				unset($values['revision']);
				if ($revision !== $draft['revision']) {
					throw new DomainException('Stale draft.');
				}
				$rows = $draft['forwards'];
				if ($this === self::Create) {
					$id = bin2hex(random_bytes(16));
					if (($values['public_vip'] ?? null) === 'primary') unset($values['public_vip']);
					$rows[] = ['id' => $id] + $values;
				} else {
					$id = $values['id'];
					$index = array_search($id, array_column($rows, 'id'), true);
					if ($index === false) {
						throw new InvalidField('id', 'The selected forward is unavailable.');
					}
					switch ($this) {
						case self::Edit:
							$replaceSource = ($values['replace_source'] ?? false) === true;
							unset($values['replace_source']);
							if (!$replaceSource) {
								if (array_intersect_key($values, self::SOURCE_FIELDS) !== []) {
									throw new InvalidField('replace_source', 'Select Replace saved source settings to change the source.');
								}
								$values += array_intersect_key($rows[$index], self::SOURCE_FIELDS);
							}
							if (!array_key_exists('public_vip', $values)) $values += array_intersect_key($rows[$index], ['public_vip'=>true]);
							if (($values['public_vip'] ?? null) === 'primary') unset($values['public_vip']);
							$rows[$index] = $values;
							break;
						case self::Enable:
							$rows[$index]['enabled'] = $values['enabled'];
							break;
						case self::Move:
							$next = $index + ($values['direction'] === 'up' ? -1 : 1);
							if (!isset($rows[$next])) {
								throw new InvalidField('direction', 'The forward is already at this end of the list.');
							}
							[$rows[$index], $rows[$next]] = [$rows[$next], $rows[$index]];
							break;
						case self::Remove:
							array_splice($rows, $index, 1);
							break;
					}
				}
				$saved = PortForwards::replace($document, $revision, $rows);
				return ['revision' => $saved['revision'], 'id' => $id];
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'Port forwards or their interface settings changed. Refresh before saving.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the port forward and its saved LAN and WAN settings.');
		}
	}
}
