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
use FreeSense\Firewall\Nat\OneToOneMappings;
use InvalidArgumentException;

enum OneToOneForm: string implements SystemCommand {
	case Create = 'createOneToOne';
	case Edit = 'editOneToOne';
	case Manage = 'manageOneToOne';
	public const string CATALOG = '/api/v1/firewall/nat/one-to-one';

	public function path(): string {
		return self::CATALOG . match ($this) {self::Create=>'/create', self::Edit=>'/edit', self::Manage=>'/manage'};
	}

	public function permission(): ApiPermission {
		return $this === self::Manage ? ApiPermission::ManageOneToOne : ApiPermission::EditOneToOne;
	}

	public function schema(?DOMDocument $doc = null): array {
		$fields = ['revision'=>['type'=>'revision','required'=>true]];
		$checks = [];
		if ($this !== self::Create) $fields['id'] = ['type'=>'string','required'=>true,'format'=>'identifier128','maxBytes'=>32,'label'=>'Mapping ID'];
		if ($this === self::Manage) {
			$fields['operation'] = ['type'=>'enum','choices'=>OrderedMappingRows::ACTIONS,'required'=>true,'label'=>'Mapping action'];
		} else {
			$fields += [
				'enabled'=>['type'=>'boolean','required'=>true,'label'=>'Enable mapping'],
				'external'=>['type'=>'string','required'=>true,'format'=>'ipv4Unicast','maxBytes'=>15,'label'=>'External subnet IP'],
				'internal'=>['type'=>'string','required'=>true,'format'=>'ipv4UnicastSelector','maxBytes'=>18,'label'=>'Internal IP or subnet'],
				'destination'=>['type'=>'string','required'=>true,'format'=>'ipv4RemoteSelector','maxBytes'=>18,'label'=>'Destination'],
				'description'=>['type'=>'string','required'=>false,'format'=>'printableLine','maxBytes'=>64,'label'=>'Description'],
			];
			$checks[] = ['kind'=>'ipv4EqualMapping','field'=>'external','other'=>'internal'];
		}
		$schema = ['method'=>'PUT','encoding'=>'json','path'=>$this->path(),'fields'=>$fields,'checks'=>$checks];
		if ($doc !== null) {
			$schema['currentRevision'] = OneToOneMappings::draft($doc)['revision'];
			if ($this !== self::Manage) {
				foreach (\FreeSense\Network\VirtualIp\VirtualIps::choices($doc, 'wan', 4) as $vip) {
					$schema['suggestions']['external'][$vip['address']] = $vip['description'] ?? 'WAN IP Alias';
				}
			}
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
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
				if ($this === self::Create) $rows[] = ['id'=>$id] + $values;
				else {
					$index = OrderedMappingRows::index($rows, $id);
					if ($this === self::Edit) $rows[$index] = $values;
					else OrderedMappingRows::manage($rows, $index, $values['operation']);
				}
				$saved = OneToOneMappings::replace($doc, $revision, $rows);
				return ['revision'=>$saved['revision'], 'id'=>$id];
			});
		} catch (DomainException) {
			throw new FormError(409, 'revision_conflict', 'The 1:1 mappings or interface assignments changed. Refresh before saving.');
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the mapping and its static interface assignments.');
		}
	}
}
