<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dns;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\{AccessLists,ResolverConfig,ResolverService};
use FreeSense\Network\Diagnostics\SnapshotCollector;
use InvalidArgumentException;

enum AccessListForm: string implements SystemCommand {
	case Create = 'createDnsAccessList';
	case Edit = 'editDnsAccessList';
	case Remove = 'removeDnsAccessList';
	case Apply = 'applyDnsAccessLists';

	public const string PAGE = '/services/dns/access-lists';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Create => '', self::Edit => '/edit', self::Remove => '/remove', self::Apply => '/apply',
		};
	}

	public function permission(): ApiPermission { return ApiPermission::EditDnsAccessLists; }

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision'=>['type'=>'revision','required'=>true]];
		if ($this === self::Edit || $this === self::Remove) {
			$fields['id'] = ['type'=>'string','required'=>true,'maxBytes'=>32,'format'=>'identifier128'];
		}
		if ($this === self::Create || $this === self::Edit) {
			$fields += [
				'name'=>['type'=>'string','required'=>true,'format'=>'printableLine','minBytes'=>1,'maxBytes'=>80,'label'=>'Access List name'],
				'action'=>['type'=>'enum','required'=>true,'choices'=>array_keys(AccessLists::ACTIONS),'label'=>'Action'],
				'description'=>['type'=>'string','required'=>true,'format'=>'printableLine','maxBytes'=>256,'label'=>'Description'],
				'networks'=>['type'=>'list','required'=>true,'minItems'=>0,'maxItems'=>AccessLists::MAX_NETWORKS,'label'=>'Networks',
					'items'=>['type'=>'record','fields'=>[
						'network'=>['type'=>'string','required'=>true,'maxBytes'=>49,'format'=>'ipHostOrNetwork','label'=>'Network / prefix'],
						'description'=>['type'=>'string','required'=>true,'maxBytes'=>128,'format'=>'printableLine','label'=>'Description'],
					]]],
			];
		}
		$schema = ['method'=>'PUT','encoding'=>'json','fields'=>$fields,'path'=>$this->path()];
		if (isset($fields['action'])) $schema['choiceLabels'] = ['action'=>AccessLists::ACTIONS];
		if ($this === self::Apply) $schema['confirmation'] = 'Apply these access lists to the running DNS Resolver?';
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public static function detail(DOMDocument $doc, string $path): ManagementResponse {
		$draft = AccessLists::draft($doc);
		$id = basename($path);
		if ($id === 'edit') return new ManagementResponse(200,['data'=>['revision'=>$draft['revision'],'row'=>null]]);
		$index = array_search($id, array_column($draft['rows'],'id'), true);
		if ($index === false) return ManagementResponse::error(404,'not_found','The selected resolver access list is unavailable.');
		return new ManagementResponse(200,['data'=>['revision'=>$draft['revision'],'row'=>$draft['rows'][$index]]]);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			if ($this === self::Apply) {
				if (PHP_OS !== 'FreeBSD') throw new FormError(503,'service_unavailable','Native resolver activation requires FreeBSD.');
				$service = new ResolverService(getenv('FREESENSE_RESOLVER_DIR') ?: '/var/run/freesense-resolver');
				return $service->exclusive(fn(): array => $store->withLockedDocument(function(DOMDocument $doc) use ($service,$values,$authorize): array {
					$authorize($doc);
					$draft = AccessLists::draft($doc);
					if (!hash_equals($draft['revision'],$values['revision'])) throw new DomainException('The saved access lists changed.');
					$config = ResolverConfig::fromDocument($doc,(new SnapshotCollector())->collect());
					if ($config === null) throw new DomainException('Enable and apply the resolver service before applying access lists.');
					$service->applyAccessLists($config);
					return ['revision'=>$draft['revision']];
				}));
			}
			return $store->editDocument(function(DOMDocument $doc) use ($authorize,$values): array {
				$authorize($doc);
				$revision = $values['revision'];
				$id = $values['id'] ?? null;
				unset($values['revision'],$values['id']);
				return AccessLists::change($doc,$revision,$id,$this === self::Remove ? null : $values);
			});
		} catch (DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error,$this->schema()['fields'],'Check the DNS resolver access list.');
		}
	}
}
