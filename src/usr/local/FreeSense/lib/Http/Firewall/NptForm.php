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
use FreeSense\Dhcp\Dhcp6Interfaces;
use FreeSense\Firewall\Nat\NptMappings;
use InvalidArgumentException;

/** Firewall > NAT > NPt. */
enum NptForm: string implements SystemCommand {
	case Create = 'createNpt';
	case Edit = 'editNpt';
	case Manage = 'manageNpt';
	case Bulk = 'bulkNpt';
	public const string CATALOG = '/api/v1/firewall/nat/npt';

	public function path(): string {
		return self::CATALOG . match ($this) {self::Create=>'/create', self::Edit=>'/edit', self::Manage=>'/manage', self::Bulk=>'/bulk'};
	}

	public function permission(): ApiPermission {
		return $this === self::Manage || $this === self::Bulk ? ApiPermission::ManageNpt : ApiPermission::EditNpt;
	}

	public function schema(?DOMDocument $doc = null): array {
		$fields = ['revision'=>['type'=>'revision','required'=>true]];
		if ($this === self::Edit || $this === self::Manage) $fields['id'] = ['type'=>'string','required'=>true,'format'=>'identifier128','maxBytes'=>32,'label'=>'Mapping ID'];
		$labels = [];
		if ($this === self::Manage) {
			$fields['operation'] = ['type'=>'enum','choices'=>OrderedMappingRows::ACTIONS,'required'=>true,'label'=>'Mapping action'];
		} elseif ($this === self::Bulk) {
			$fields += OrderedMappingRows::bulkFields(NptMappings::MAX);
		} else {
			[$roles, $names] = OrderedMappingRows::interfaces($doc);
			$fields += [
				'enabled'=>['type'=>'boolean','required'=>true,'label'=>'Enable mapping'],
				'interface'=>['type'=>'enum','choices'=>$roles,'required'=>false,'label'=>'Interface'],
				'internal'=>['type'=>'string','required'=>true,'format'=>'ipv6Network','maxBytes'=>43,'label'=>'Internal IPv6 prefix'],
				'external'=>['type'=>'string','required'=>true,'format'=>'printableLine','maxBytes'=>43,'label'=>'Destination IPv6 prefix'],
				'description'=>['type'=>'string','required'=>false,'format'=>'printableLine','maxBytes'=>255,'label'=>'Description'],
				'no_sync'=>['type'=>'boolean','required'=>false,'label'=>'No XMLRPC Sync'],
			];
			if ($this === self::Create) $fields['add_top'] = ['type'=>'boolean','required'=>false,'label'=>'Add at the top of the list'];
			$labels = ['interface'=>$names];
		}
		$schema = ['method'=>'PUT','encoding'=>'json','path'=>$this->path(),'fields'=>$fields] + ($labels ? ['choiceLabels'=>$labels] : []);
		if ($doc !== null) {
			$schema['currentRevision'] = NptMappings::draft($doc)['revision'];
			if ($this === self::Create || $this === self::Edit) {
				foreach (Dhcp6Interfaces::offered($doc) as $role => $facts) {
					if ($facts['mode'] === 'track6') {
						$schema['suggestions']['external']["track:$role"] = 'Delegated Prefix: ' . $facts['label'];
					}
				}
			}
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	private static function stored(array $values): array {
		foreach (['interface'=>'wan', 'description'=>'', 'no_sync'=>false] as $name => $unset) {
			if (($values[$name] ?? null) === $unset) unset($values[$name]);
		}
		return $values;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values): array {
				$authorize($doc);
				$draft = NptMappings::draft($doc);
				$revision = $values['revision'];
				unset($values['revision']);
				if ($revision !== $draft['revision']) throw new DomainException('Stale NPt mappings.');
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
					if ($this === self::Edit) $rows[$index] = self::stored($values);
					else OrderedMappingRows::manage($rows, $index, $values['operation']);
				}
				$saved = NptMappings::replace($doc, $revision, $rows);
				return ['revision'=>$saved['revision'], 'id'=>$id];
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'The NPt mappings or interface assignments changed. Refresh before saving.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the prefix translation and its interface.');
		}
	}
}
