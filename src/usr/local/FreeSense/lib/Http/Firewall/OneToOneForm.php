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
use FreeSense\Firewall\Nat\OneToOneMapping;
use FreeSense\Firewall\Nat\OneToOneMappings;
use FreeSense\Firewall\Nat\PortForward;
use FreeSense\Network\VirtualIp\VirtualIps;
use InvalidArgumentException;

enum OneToOneForm: string implements SystemCommand {
	case Create = 'createOneToOne';
	case Edit = 'editOneToOne';
	case Manage = 'manageOneToOne';
	case Bulk = 'bulkOneToOne';
	public const string CATALOG = '/api/v1/firewall/nat/one-to-one';

	public function path(): string {
		return self::CATALOG . match ($this) {self::Create=>'/create', self::Edit=>'/edit', self::Manage=>'/manage', self::Bulk=>'/bulk'};
	}

	public function permission(): ApiPermission {
		return $this === self::Manage || $this === self::Bulk ? ApiPermission::ManageOneToOne : ApiPermission::EditOneToOne;
	}

	public function schema(?DOMDocument $doc = null): array {
		$fields = ['revision'=>['type'=>'revision','required'=>true]];
		if ($this === self::Edit || $this === self::Manage) $fields['id'] = ['type'=>'string','required'=>true,'format'=>'identifier128','maxBytes'=>32,'label'=>'Mapping ID'];
		$labels = [];
		if ($this === self::Manage) {
			$fields['operation'] = ['type'=>'enum','choices'=>OrderedMappingRows::ACTIONS,'required'=>true,'label'=>'Mapping action'];
		} elseif ($this === self::Bulk) {
			$fields += OrderedMappingRows::bulkFields(OneToOneMappings::MAX);
		} else {
			[$roles, $names] = OrderedMappingRows::interfaces($doc);
			$selector = ['type'=>'string','format'=>'natSelectorAny','maxBytes'=>49];
			$flag = ['type'=>'boolean','required'=>false];
			$fields += [
				'enabled'=>['type'=>'boolean','required'=>true,'label'=>'Enable mapping'],
				'no_binat'=>$flag + ['label'=>'No BINAT (NOT)'],
				'interface'=>['type'=>'enum','choices'=>$roles,'required'=>false,'label'=>'Interface'],
				'family'=>['type'=>'enum','choices'=>PortForward::FAMILIES,'required'=>false,'label'=>'Address Family'],
				'external'=>['type'=>'string','required'=>false,'format'=>'natTargetAny','maxBytes'=>45,'label'=>'External subnet IP'],
				'internal'=>$selector + ['required'=>true,'label'=>'Internal IP or subnet'],
				'internal_not'=>$flag + ['label'=>'Invert internal'],
				'destination'=>$selector + ['required'=>true,'label'=>'Destination'],
				'destination_not'=>$flag + ['label'=>'Invert destination'],
				'description'=>['type'=>'string','required'=>false,'format'=>'printableLine','maxBytes'=>255,'label'=>'Description'],
				'reflection'=>['type'=>'enum','choices'=>['default', ...OneToOneMapping::REFLECTION],'required'=>false,'label'=>'NAT reflection'],
			];
			if ($this === self::Create) $fields['add_top'] = $flag + ['label'=>'Add at the top of the list'];
			$labels = ['interface'=>$names, 'family'=>['inet'=>'IPv4','inet6'=>'IPv6'],
				'reflection'=>['default'=>'Use system default','enable'=>'Enable','disable'=>'Disable']];
		}
		$schema = ['method'=>'PUT','encoding'=>'json','path'=>$this->path(),'fields'=>$fields] + ($labels ? ['choiceLabels'=>$labels] : []);
		if ($doc !== null) {
			$schema['currentRevision'] = OneToOneMappings::draft($doc)['revision'];
			if ($this === self::Create || $this === self::Edit) {
				foreach (VirtualIps::choices($doc) as $vip) {
					$schema['suggestions']['external'][$vip['address']] = $vip['description'] ?? 'Virtual IP';
				}
			}
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** Submitted values that mean "nothing saved". */
	private static function stored(array $values): array {
		foreach (['family'=>'inet', 'interface'=>'wan', 'reflection'=>'default', 'description'=>'', 'external'=>''] as $name => $unset) {
			if (($values[$name] ?? null) === $unset) unset($values[$name]);
		}
		foreach (['no_binat', 'internal_not', 'destination_not'] as $name) {
			if (($values[$name] ?? null) === false) unset($values[$name]);
		}
		return $values;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values): array {
				$authorize($doc);
				$draft = OneToOneMappings::draft($doc);
				$revision = $values['revision'];
				unset($values['revision']);
				if ($revision !== $draft['revision']) throw new DomainException('Stale 1:1 mappings.');
				$rows = $draft['mappings'];
				$id = $values['id'] ?? bin2hex(random_bytes(16));
				if ($this === self::Create) {
					$top = ($values['add_top'] ?? false) === true;
					unset($values['add_top']);
					$row = ['id'=>$id] + self::stored($values);
					$rows = $top ? [$row, ...$rows] : [...$rows, $row];
				} elseif ($this === self::Bulk) {
					$id = $values['ids'][0];
					OrderedMappingRows::bulk($rows, $values['ids'], $values['operation']);
				} else {
					$index = OrderedMappingRows::index($rows, $id);
					if ($this === self::Edit) {
						// A client that does not know these must not change what the mapping matches.
						$values += array_intersect_key($rows[$index], array_flip(['family', 'interface', 'no_binat', 'internal_not', 'destination_not', 'reflection']));
						$rows[$index] = self::stored($values);
					} else OrderedMappingRows::manage($rows, $index, $values['operation']);
				}
				$saved = OneToOneMappings::replace($doc, $revision, $rows);
				return ['revision'=>$saved['revision'], 'id'=>$id];
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'The 1:1 mappings or interface assignments changed. Refresh before saving.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the mapping and its interface assignments.');
		}
	}
}
