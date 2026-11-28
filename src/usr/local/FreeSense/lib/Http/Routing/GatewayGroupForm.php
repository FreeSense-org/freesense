<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Http\Routing;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Gateways\GatewayGroup;
use FreeSense\Network\Gateways\GatewayGroupActivation;
use FreeSense\Network\Gateways\GatewayGroups;
use InvalidArgumentException;
use JsonException;
use RuntimeException;

enum GatewayGroupForm: string implements SystemCommand {
	case Create = 'createGatewayGroup';
	case Edit = 'editGatewayGroup';
	case Remove = 'removeGatewayGroup';
	case Approve = 'approveGatewayGroups';
	case Rollback = 'rollbackGatewayGroups';

	public const string PATH = '/api/v1/routing/groups';
	public const string PAGE = '/system/routing/groups';

	public function path(): string {
		return self::PATH . match($this) {
			self::Create=>'', self::Edit=>'/edit', self::Remove=>'/remove',
			self::Approve=>'/approve', self::Rollback=>'/rollback',
		};
	}

	public function permission(): ApiPermission {
		return in_array($this,[self::Remove,self::Approve,self::Rollback],true)
			? ApiPermission::ManageGatewayGroups : ApiPermission::WriteGatewayGroup;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields=['revision'=>['type'=>'revision','required'=>true]];
		$id=['type'=>'string','required'=>true,'format'=>'identifier128','maxBytes'=>32];
		if ($this === self::Remove || $this === self::Edit) $fields['id'] = $id;
		if ($this === self::Approve) $fields['approvalRevision'] = ['type'=>'revision','required'=>true];
		if ($this === self::Create || $this === self::Edit) {
			$fields += [
				'name'=>['type'=>'string','format'=>'aliasName','maxBytes'=>31,'required'=>true,'label'=>'Group Name'],
				'description'=>['type'=>'string','format'=>'printableLine','maxBytes'=>128,'required'=>false,'label'=>'Description'],
				'trigger'=>['type'=>'enum','choices'=>array_keys(GatewayGroup::TRIGGERS),'required'=>true,'label'=>'Trigger Level'],
				'keep_failover_states'=>['type'=>'enum','choices'=>array_keys(GatewayGroup::RECOVERY),'required'=>true,'label'=>'Keep Failover States'],
				'members'=>['type'=>'list','minItems'=>1,'maxItems'=>GatewayGroup::MAX_MEMBERS,'required'=>true,'items'=>[
					'type'=>'record','fields'=>[
						'gateway'=>['type'=>'string','format'=>'routingGatewayRef','maxBytes'=>32,'required'=>true],
						'tier'=>['type'=>'integer','min'=>1,'max'=>GatewayGroup::MAX_TIER,'required'=>true],
						'vip'=>['type'=>'string','format'=>'identifier128','maxBytes'=>32,'required'=>false],
					],
				]],
			];
		}
		$schema=['method'=>'PUT','path'=>$this->path(),'encoding'=>'json','fields'=>$fields];
		$confirmation = match ($this) {
			self::Remove=>'Remove this saved gateway group?',
			self::Approve=>'Approve the saved gateway group configuration?',
			self::Rollback=>'Restore the previous gateway group approval?',
			default=>null,
		};
		if ($confirmation !== null) $schema['confirmation'] = $confirmation;
		$schema['maxRequestBytes']=FormInput::limits($schema)[0];
		return $schema;
	}

	public static function view(ConfigurationStore $store, DOMDocument $document, string $path): ManagementResponse {
		$draft=GatewayGroups::draft($document);
		if ($path === self::PATH) {
			try {
				$approval = (new GatewayGroupActivation($store))->status($document);
			} catch (RuntimeException|JsonException) {
				$approval = null;
			}
			return new ManagementResponse(200,['data'=>[
				'revision'=>$draft['revision'],'groups'=>$draft['groups'],'approval'=>$approval,
				'names'=>(object)array_column($draft['gateways'],'name','id'),
				'triggers'=>(object)GatewayGroup::TRIGGERS,
			]]);
		}
		$id=basename($path);
		$row=$id==='edit' ? null : (array_column($draft['groups'],null,'id')[$id] ?? null);
		if ($row===null && $id!=='edit') return ManagementResponse::error(404,'not_found','The gateway group is unavailable.');
		return new ManagementResponse(200,['data'=>[
			'revision'=>$draft['revision'],'row'=>$row,'gateways'=>(object)$draft['gateways'],
			'virtualIps'=>(object)$draft['virtual_ips'],'linksAvailable'=>$draft['links_available'],
			'triggers'=>(object)GatewayGroup::TRIGGERS,'recovery'=>(object)GatewayGroup::RECOVERY,
		]]);
	}

	public function execute(ConfigurationStore $store,array $values,callable $authorize): array {
		try {
			if ($this === self::Approve || $this === self::Rollback) {
				return $store->withLockedDocument(function(DOMDocument $document) use ($store,$values,$authorize): array {
					$authorize($document);
					$activation = new GatewayGroupActivation($store);
					return $this===self::Approve ? $activation->apply($document,$values['revision'],$values['approvalRevision'])
						: $activation->rollback($document,$values['revision']);
				});
			}
			return $store->editDocument(function(DOMDocument $document) use($values,$authorize): array {
				$authorize($document);
				$id=$values['id']??null;
				$revision=$values['revision'];
				unset($values['id'],$values['revision']);
				return $this===self::Remove ? GatewayGroups::remove($document,$revision,$id)
					: GatewayGroups::save($document,$revision,$id,$values);
			});
		} catch (DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error,$this->schema()['fields'],'Check the gateway group settings.');
		} catch (FormError $error) {
			throw $error;
		} catch (RuntimeException|JsonException) {
			throw new FormError(503,'approval_unavailable','The gateway group settings or approval are unavailable.');
		}
	}
}
