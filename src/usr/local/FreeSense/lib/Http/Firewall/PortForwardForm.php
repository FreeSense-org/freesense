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
use FreeSense\Firewall\Nat\AssociatedRule;
use FreeSense\Firewall\Nat\ForwardSeparators;
use FreeSense\Firewall\Nat\NatSelector;
use FreeSense\Firewall\Nat\PortForward;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Firewall\PfOptions\PfOptionsConfig;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Apply one authorized change to the ordered port-forward draft, its associated filter rules and separators. */
enum PortForwardForm: string implements SystemCommand {
	case Create = 'createPortForward';
	case Edit = 'editPortForward';
	case Enable = 'setPortForwardEnabled';
	case Move = 'movePortForward';
	case Remove = 'removePortForward';
	case Bulk = 'bulkPortForwards';

	public const string CATALOG = '/api/v1/firewall/nat/port-forwards';
	/** The 1.2 "Filter rule association": pass, none, add associated, add unassociated. */
	public const array ASSOCIATIONS = ['permit', PortForward::RULES, 'associated', 'unassociated'];
	public const array OPERATIONS = ['enable', 'disable', 'toggle', 'remove'];
	private const array SOURCE_FIELDS = ['source' => true, 'source_port' => true, 'source_port_end' => true, 'source_port_alias' => true, 'source_not' => true];
	private const array MATCH_FIELDS = ['filter' => true, 'interface' => true, 'destination' => true, 'destination_not' => true, 'no_redirect' => true,
		'reflection' => true];
	/** Settings a client that does not know them keeps. */
	private const array KEPT = ['family' => true, 'description' => true, 'no_sync' => true, 'target_port_alias' => true];

	public function path(): string {
		return self::CATALOG . match ($this) {
			self::Create => '', self::Edit => '/edit', self::Enable => '/enabled', self::Move => '/move', self::Remove => '/remove',
			self::Bulk => '/bulk',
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
		if ($this !== self::Create && $this !== self::Bulk) {
			$fields['id'] = ['type' => 'string', 'format' => 'identifier128', 'maxBytes' => 32, 'required' => true, 'label' => 'Forward ID'];
		}
		if (in_array($this, [self::Create, self::Edit, self::Enable], true)) {
			$fields['enabled'] = ['type' => 'boolean', 'required' => true, 'label' => 'Enable forwarding'];
		}
		if ($this === self::Bulk) {
			$fields['ids'] = ['type' => 'list', 'required' => true, 'label' => 'Forwards', 'minItems' => 1, 'maxItems' => PortForwards::MAX_FORWARDS,
				'unique' => true, 'items' => ['type' => 'string', 'format' => 'identifier128', 'maxBytes' => 32]];
			$fields['operation'] = ['type' => 'enum', 'required' => true, 'choices' => self::OPERATIONS, 'label' => 'Action'];
		}
		if ($this === self::Create || $this === self::Edit) {
			$port = ['type' => 'integer', 'min' => PortRange::MIN, 'max' => PortRange::MAX];
			$alias = ['type' => 'string', 'format' => 'aliasName', 'maxBytes' => 31, 'required' => false];
			$selector = ['type' => 'string', 'format' => 'natSelectorAny', 'maxBytes' => 49, 'required' => false];
			$flag = ['type' => 'boolean', 'required' => false];
			$fields += [
				'no_redirect' => $flag + ['label' => 'No redirect (exception)'],
				'interface' => ['type' => 'enum', 'choices' => ['wan'], 'required' => false, 'label' => 'Interface'],
				'family' => ['type' => 'enum', 'choices' => PortForward::FAMILIES, 'required' => false, 'label' => 'Address Family'],
				'protocol' => ['type' => 'enum', 'choices' => PortForward::PROTOCOLS, 'required' => true, 'label' => 'Protocol'],
				'source' => $selector + ['label' => 'Source address or network'],
				'source_not' => $flag + ['label' => 'Invert source'],
				'source_port' => $port + ['required' => false, 'label' => 'First source port'],
				'source_port_end' => $port + ['required' => false, 'label' => 'Last source port'],
				'source_port_alias' => $alias + ['label' => 'Source port alias'],
				'public_vip' => ['type'=>'string', 'maxBytes'=>32, 'required'=>false, 'label'=>'Destination address'],
				'destination' => $selector + ['label' => 'Other destination'],
				'destination_not' => $flag + ['label' => 'Invert destination'],
				'public_port' => $port + ['required' => false, 'label' => 'First WAN port'],
				'public_port_end' => $port + ['required' => false, 'label' => 'Last WAN port'],
				'public_port_alias' => $alias + ['label' => 'WAN port alias'],
				'target' => ['type' => 'string', 'format' => 'natTargetAny', 'maxBytes' => 45, 'required' => false, 'label' => 'Redirect target address'],
				'target_port' => $port + ['required' => false, 'label' => 'First target port'],
				'target_port_alias' => $alias + ['label' => 'Target port alias'],
				'description' => ['type' => 'string', 'format' => 'printableLine', 'maxBytes' => 255, 'required' => false, 'label' => 'Description'],
				'no_sync' => $flag + ['label' => 'No XMLRPC Sync'],
				'reflection' => ['type' => 'enum', 'choices' => ['default', ...PortForward::REFLECTION], 'required' => false, 'label' => 'NAT reflection'],
				'filter' => ['type' => 'enum', 'choices' => self::ASSOCIATIONS, 'required' => false, 'label' => 'Filter rule association'],
			];
			if ($this === self::Create) {
				$fields['add_top'] = $flag + ['label' => 'Add at the top of the list'];
			} else {
				$fields['replace_source'] = $flag + ['label' => 'Replace saved source settings'];
			}
			$checks = [['kind' => 'atMostOne', 'field' => 'public_port', 'other' => 'public_port_alias'],
				['kind' => 'atMostOne', 'field' => 'source_port_alias', 'other' => 'source_port'],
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
		if (isset($fields['filter'])) {
			$schema['choiceLabels'] = [
				'family' => ['inet' => 'IPv4', 'inet6' => 'IPv6'],
				'filter' => ['permit' => 'Pass: the forward permits the traffic', PortForward::RULES => 'None: firewall rules decide',
					'associated' => 'Add associated filter rule', 'unassociated' => 'Add unassociated filter rule'],
				'reflection' => ['default' => 'Use system default', 'purenat' => 'Enable (Pure NAT)', 'proxy' => 'Enable (NAT + Proxy)', 'disable' => 'Disable'],
				'protocol' => ['any' => 'Any', 'tcp' => 'TCP', 'udp' => 'UDP', 'tcp/udp' => 'TCP/UDP', 'sctp' => 'SCTP', 'icmp' => 'ICMP', 'esp' => 'ESP',
					'ah' => 'AH', 'gre' => 'GRE', 'ipencap' => 'IPIP', 'ipv6' => 'IPV6', 'igmp' => 'IGMP', 'pim' => 'PIM', 'ospf' => 'OSPF'],
			];
		}
		if ($document !== null && ($this === self::Create || $this === self::Edit)) {
			$schema['fields']['public_vip']['type'] = 'enum';
			unset($schema['fields']['public_vip']['maxBytes']);
			$vips = VirtualIps::choices($document, 'wan');
			$schema['fields']['public_vip']['choices'] = ['primary', ...array_keys($vips)];
			$schema['choiceLabels']['public_vip'] = ['primary'=>'WAN address'];
			$roles = array_values(array_unique(['wan', ...array_keys(InterfaceBinding::selectableBindings($document))]));
			$schema['fields']['interface']['choices'] = $roles;
			$schema['choiceLabels']['interface'] = array_combine($roles, array_map(strtoupper(...), $roles));
			foreach ($vips as $id => $vip) {
				$schema['choiceLabels']['public_vip'][$id] = $vip['address'] . (isset($vip['description']) ? ' · ' . $vip['description'] : '');
			}
			$schema['reflectionDefault'] = PfOptionsConfig::options($document)->reflection->mode();
			$schema['currentRevision'] = PortForwards::draft($document)['revision'];
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** The submitted choices that mean "nothing saved": empty text, the permitting association, the WAN, IPv4 and the system default. */
	private static function match(array $values): array {
		foreach (['filter' => 'permit', 'interface' => 'wan', 'reflection' => 'default', 'family' => 'inet', 'destination' => '', 'target' => '',
			'source' => '', 'description' => ''] as $name => $unset) {
			if (($values[$name] ?? null) === $unset) {
				unset($values[$name]);
			}
		}
		foreach (['source_not', 'destination_not', 'no_redirect', 'no_sync'] as $name) {
			if (($values[$name] ?? null) === false) {
				unset($values[$name]);
			}
		}
		foreach (['target_port_alias', 'source_port_alias', 'public_port_alias'] as $name) {
			if (($values[$name] ?? null) === '') {
				unset($values[$name]);
			}
		}
		return $values;
	}

	/** 1.2 refuses an IPv6 forward whose effective reflection mode would be NAT + Proxy. */
	private static function requireReflection(DOMDocument $document, PortForward $forward): void {
		if ($forward->family === NatSelector::INET6 && $forward->reflection === null && !$forward->noRedirect
			&& PfOptionsConfig::options($document)->reflection->mode() === 'proxy') {
			throw new InvalidField('reflection', "IPv6 address family doesn't support NAT + Proxy reflection mode. Choose Pure NAT or Disable.");
		}
	}

	/**
	 * Save the association the operator chose for one forward row: `associated` links a rule that follows the forward,
	 * `unassociated` creates one once. Returns the row with its stored `filter` and `rule`.
	 */
	private static function associate(ConfigurationStore $store, DOMDocument $document, array $row, ?string $choice, ?string $linked): array {
		if ($choice === 'associated' || $choice === 'unassociated') {
			$row['filter'] = PortForward::RULES;
			$forward = PortForward::fromFields($row);
			if ($choice === 'associated') {
				$row['rule'] = $linked === null ? AssociatedRule::create($store, $document, $forward)
					: AssociatedRule::update($store, $document, $forward, $linked);
				return $row;
			}
			AssociatedRule::create($store, $document, $forward);
		}
		if ($linked !== null) {
			AssociatedRule::remove($store, $document, [$linked]);
		}
		return $row;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $document) use ($store, $values, $authorize): array {
				$authorize($document);
				$draft = PortForwards::draft($document);
				$revision = $values['revision'];
				unset($values['revision']);
				if ($revision !== $draft['revision']) {
					throw new DomainException('Stale draft.');
				}
				$rows = $draft['forwards'];
				$removed = [];
				$id = $values['id'] ?? bin2hex(random_bytes(16));
				if ($this === self::Create) {
					$top = ($values['add_top'] ?? false) === true;
					unset($values['add_top']);
					if (($values['public_vip'] ?? null) === 'primary') unset($values['public_vip']);
					$choice = $values['filter'] ?? null;
					if ($choice === 'associated' || $choice === 'unassociated') $values['filter'] = PortForward::RULES;
					$row = ['id' => $id] + self::match($values);
					self::requireReflection($document, PortForward::fromFields($row));
					$row = self::associate($store, $document, $row, $choice, null);
					$rows = $top ? [$row, ...$rows] : [...$rows, $row];
				} elseif ($this === self::Bulk) {
					$id = $values['ids'][0];
					foreach ($values['ids'] as $selected) {
						if (!in_array($selected, array_column($draft['forwards'], 'id'), true)) {
							throw new InvalidField('ids', 'A selected forward is unavailable.');
						}
					}
					foreach ($rows as $index => $row) {
						if (!in_array($row['id'], $values['ids'], true)) continue;
						if ($values['operation'] === 'remove') {
							$removed[$index] = $row;
							unset($rows[$index]);
						} else {
							$rows[$index]['enabled'] = match ($values['operation']) { 'enable' => true, 'disable' => false, default => !$row['enabled'] };
							if (isset($row['rule'])) $rows[$index]['rule'] = AssociatedRule::update($store, $document, PortForward::fromFields($rows[$index]), $row['rule']);
						}
					}
					$rows = array_values($rows);
				} else {
					$index = array_search($id, array_column($rows, 'id'), true);
					if ($index === false) {
						throw new InvalidField('id', 'The selected forward is unavailable.');
					}
					$old = $rows[$index];
					switch ($this) {
						case self::Edit:
							$replaceSource = ($values['replace_source'] ?? false) === true;
							unset($values['replace_source']);
							if (!$replaceSource) {
								if (array_intersect_key($values, self::SOURCE_FIELDS) !== []) {
									throw new InvalidField('replace_source', 'Select Replace saved source settings to change the source.');
								}
								$values += array_intersect_key($old, self::SOURCE_FIELDS);
							}
							// A client that does not know the association must not turn a translation only forward into a permitting one.
							$choice = $values['filter'] ?? (isset($old['rule']) ? 'associated' : null);
							if (!array_key_exists('filter', $values)) $values = array_diff_key($values, self::MATCH_FIELDS)
								+ array_intersect_key($old, self::MATCH_FIELDS);
							if ($choice === 'associated' || $choice === 'unassociated') $values['filter'] = PortForward::RULES;
							$values += array_intersect_key($old, array_diff_key(self::KEPT, isset($values['target_port']) ? ['target_port_alias' => true] : []));
							if (!array_key_exists('public_vip', $values) && ($values['destination'] ?? '') === '') {
								$values += array_intersect_key($old, ['public_vip'=>true]);
							}
							if (($values['public_vip'] ?? null) === 'primary') unset($values['public_vip']);
							$row = self::match($values);
							self::requireReflection($document, PortForward::fromFields($row));
							$rows[$index] = self::associate($store, $document, $row, $choice, $old['rule'] ?? null);
							break;
						case self::Enable:
							$rows[$index]['enabled'] = $values['enabled'];
							if (isset($old['rule'])) $rows[$index]['rule'] = AssociatedRule::update($store, $document, PortForward::fromFields($rows[$index]), $old['rule']);
							break;
						case self::Move:
							$next = $index + ($values['direction'] === 'up' ? -1 : 1);
							if (!isset($rows[$next])) {
								throw new InvalidField('direction', 'The forward is already at this end of the list.');
							}
							[$rows[$index], $rows[$next]] = [$rows[$next], $rows[$index]];
							break;
						case self::Remove:
							$removed[$index] = $old;
							array_splice($rows, $index, 1);
							break;
					}
				}
				$saved = PortForwards::replace($document, $revision, $rows);
				AssociatedRule::remove($store, $document, array_values(array_filter(array_column($removed, 'rule'))));
				krsort($removed);
				foreach (array_keys($removed) as $index) {
					ForwardSeparators::forwardRemoved($document, $index);
				}
				// Moving separators does not change the forwards; the receipt names the saved forward revision.
				return ['revision' => $removed === [] ? $saved['revision'] : PortForwards::draft($document)['revision'], 'id' => $id];
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'Port forwards or their interface settings changed. Refresh before saving.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the port forward and its saved LAN and WAN settings.');
		}
	}
}
