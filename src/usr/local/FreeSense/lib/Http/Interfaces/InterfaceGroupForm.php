<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceGroup;
use FreeSense\Network\Interfaces\InterfaceGroupService;
use FreeSense\Network\Interfaces\InterfaceGroups;
use InvalidArgumentException;

/** The editor may open a known group. Only the list grant enumerates or deletes groups. */
enum InterfaceGroupForm: string implements SystemCommand {
	case Create = 'createInterfaceGroup';
	case Edit = 'editInterfaceGroup';
	case Remove = 'removeInterfaceGroup';

	public const string PAGE = '/interfaces/groups';
	public const string PATH = '/api/v1/interfaces/groups';

	public function path(): string {
		return self::PATH . match ($this) {
			self::Create => '', self::Edit => '/edit', self::Remove => '/remove',
		};
	}

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::RemoveInterfaceGroup : ApiPermission::EditInterfaceGroup;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type'=>'revision', 'required'=>true]];
		if ($this !== self::Create) {
			$fields['id'] = ['type'=>'string', 'format'=>'identifier128', 'maxBytes'=>32, 'required'=>true, 'label'=>'Group ID'];
		}
		if ($this !== self::Remove) {
			$fields += [
				'name'=>['type'=>'string', 'required'=>true, 'maxBytes'=>15, 'format'=>'interfaceGroupName',
					'reserved'=>InterfaceGroup::RESERVED_NAMES, 'label'=>'Group Name'],
				'description'=>['type'=>'string', 'required'=>true, 'maxBytes'=>255, 'format'=>'printableLine', 'label'=>'Group Description'],
				'members'=>['type'=>'list', 'required'=>true, 'minItems'=>0, 'maxItems'=>128, 'unique'=>true, 'label'=>'Group Members',
					'items'=>['type'=>'string', 'format'=>'assignedRole', 'maxBytes'=>32]],
			];
		}
		$schema = ['method'=>'PUT', 'path'=>$this->path(), 'encoding'=>'json', 'fields'=>$fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public static function listing(DOMDocument $doc): ManagementResponse {
		$draft = InterfaceGroups::snapshot($doc);
		$members = array_merge([], ...array_column($draft['groups'], 'members'));
		$keys = array_flip($members);
		$draft['availableRoles'] = (object)array_intersect_key($draft['availableRoles'], $keys);
		$draft['roleLabels'] = (object)array_intersect_key($draft['roleLabels'], $keys);
		return new ManagementResponse(200, ['data'=>$draft]);
	}

	public static function editor(DOMDocument $doc, string $path): ManagementResponse {
		$draft = InterfaceGroups::snapshot($doc);
		$group = null;
		if ($path !== self::PATH . '/edit') {
			$id = basename($path);
			$index = array_search($id, array_column($draft['groups'], 'id'), true);
			if ($index === false) {
				return ManagementResponse::error(404, 'not_found', 'The selected interface group is unavailable.');
			}
			$group = $draft['groups'][$index];
		}
		return new ManagementResponse(200, ['data'=>['revision'=>$draft['revision'], 'availableRoles'=>(object)$draft['availableRoles'],
			'roleLabels'=>(object)$draft['roleLabels'], 'group'=>$group]]);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?InterfaceGroupService $service = null): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($values, $authorize): array {
				$authorize($doc);
				$id = $values['id'] ?? null;
				if ($this === self::Remove) {
					$draft = InterfaceGroups::remove($doc, $values['revision'], $id);
				} else {
					$draft = InterfaceGroups::save($doc, $values['revision'], $id, $values['name'], $values['description'], $values['members']);
					if ($id === null) {
						$id = $draft['groups'][array_search($values['name'], array_column($draft['groups'], 'name'), true)]['id'];
					}
				}
				return ['revision'=>$draft['revision'], 'id'=>$id];
			}, static fn(DOMDocument $doc, array $receipt): array => self::afterCommit($doc, $receipt, $service));
		} catch (DomainException $error) {
			throw new FormError(409, 'group_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the interface group settings.');
		}
	}

	public static function afterCommit(DOMDocument $doc, array $receipt, ?InterfaceGroupService $service = null): array {
		if ($service === null && PHP_OS !== 'FreeBSD') {
			return $receipt;
		}
		try {
			($service ?? new InterfaceGroupService())->reconcile($doc);
			return $receipt + ['membership'=>'current'];
		} catch (DomainException | InvalidArgumentException | \RuntimeException) {
			// The settings already committed. The operator may only hold the editor grant for one known group.
			return $receipt + ['membership'=>'pending'];
		}
	}
}
