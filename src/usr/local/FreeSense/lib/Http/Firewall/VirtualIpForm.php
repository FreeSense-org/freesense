<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\VirtualIp\VirtualIp;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Network\VirtualIp\VirtualIpService;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/** Each edit addresses one reviewed alias. The list owner controls removal and native activation. */
enum VirtualIpForm: string implements SystemCommand {
	case Create = 'createVirtualIp';
	case Edit = 'editVirtualIp';
	case Remove = 'removeVirtualIp';
	case Apply = 'applyVirtualIps';
	case Rollback = 'rollbackVirtualIps';

	public const string PAGE = '/firewall/virtual-ips';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) {
			self::Create => '', self::Edit => '/edit', self::Remove => '/remove', self::Apply => '/apply', self::Rollback => '/rollback',
		};
	}

	public function permission(): ApiPermission {
		return match ($this) { self::Create, self::Edit => ApiPermission::EditVirtualIp, default => ApiPermission::ManageVirtualIps };
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type'=>'revision', 'required'=>true]];
		if ($this === self::Remove || $this === self::Edit) {
			$fields['id'] = ['type'=>'string', 'format'=>'identifier128', 'required'=>true, 'maxBytes'=>32, 'label'=>'Virtual IP ID'];
		}
		if ($this === self::Create || $this === self::Edit) {
			// The pinned edit page order: Type, Interface, Address type, Address(es) with mask, Expansion, Description.
			$fields['mode'] = ['type'=>'enum', 'choices'=>array_keys(VirtualIp::MODES), 'required'=>false, 'label'=>'Type'];
			$fields['role'] = ['type'=>'enum', 'choices'=>['lan','wan'], 'required'=>true, 'label'=>'Interface'];
			$fields['type'] = ['type'=>'enum', 'choices'=>array_keys(VirtualIp::TYPES), 'required'=>false, 'label'=>'Address type'];
			$fields['address'] = ['type'=>'string', 'format'=>'ip', 'maxBytes'=>45, 'required'=>true, 'label'=>'Virtual IP address'];
			$fields['subnet_bits'] = ['type'=>'string', 'format'=>'digitsOrEmpty', 'maxBytes'=>3, 'required'=>false, 'label'=>'Prefix length'];
			$fields['noexpand'] = ['type'=>'boolean', 'required'=>false, 'label'=>'Disable expansion of this entry into IPs on NAT lists'];
			$fields['description'] = ['type'=>'string', 'format'=>'printableLine', 'maxBytes'=>64, 'required'=>false, 'label'=>'Description'];
		}
		$schema = ['method'=>'PUT', 'path'=>$this->path(), 'encoding'=>'json', 'fields'=>$fields];
		if (isset($fields['mode'])) $schema['choiceLabels'] = ['mode'=>VirtualIp::MODES, 'type'=>VirtualIp::TYPES, 'role'=>['lan'=>'LAN','wan'=>'WAN']];
		if ($this===self::Apply) { $schema['confirmation']='Apply the reviewed virtual IP addresses to the assigned interfaces?'; }
		if ($this===self::Rollback) { $schema['confirmation']='Restore the previous confirmed virtual IP addresses?'; }
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public static function listing(ConfigurationStore $store,DOMDocument $doc): ManagementResponse {
		$draft = VirtualIps::draft($doc);
		try { $confirmed = (new VirtualIpService($store))->status(); }
		catch (RuntimeException | \JsonException) { $confirmed = null; }
		// Proxy ARP needs choparp; the list says so instead of looking active (System\ProgramAvailability).
		$proxy = array_filter($draft['addresses'], static fn(array $row): bool => ($row['mode'] ?? 'ipalias') === 'proxyarp');
		$missing = $proxy === [] ? [] : (new \FreeSense\System\ProgramAvailability())->missing(['choparp']);
		return new ManagementResponse(200,['data'=>$draft + ['confirmed'=>$confirmed, 'missingPrograms'=>$missing]]);
	}

	public static function editor(DOMDocument $doc,string $path): ManagementResponse {
		$draft = VirtualIps::draft($doc);
		$row = null;
		if ($path !== self::PATH . '/edit') {
			$i = array_search(basename($path),array_column($draft['addresses'],'id'),true);
			if ($i === false) { return ManagementResponse::error(404,'not_found','The selected virtual IP is unavailable.'); }
			$row = $draft['addresses'][$i];
		}
		return new ManagementResponse(200,['data'=>['revision'=>$draft['revision'],'row'=>$row]]);
	}

	public function execute(ConfigurationStore $store,array $values,callable $authorize): array {
		try {
			if ($this===self::Apply || $this===self::Rollback) {
				return $store->withLockedDocument(function (DOMDocument $doc) use ($store,$values,$authorize): array {
					$authorize($doc);
					if (PHP_OS!=='FreeBSD') { throw new FormError(503,'service_unavailable','Native virtual IP activation requires FreeBSD.'); }
					return (new VirtualIpService($store))->apply($doc,$values['revision'],$this===self::Rollback);
				});
			}
			return $store->editDocument(function (DOMDocument $doc) use ($values,$authorize): array {
				$authorize($doc);
				$draft = VirtualIps::draft($doc);
				if (!hash_equals($draft['revision'],$values['revision'])) { throw new DomainException('Virtual IP settings changed.'); }
				$rows = $draft['addresses'];
				$id = $values['id'] ?? bin2hex(random_bytes(16));
				if ($this === self::Create) { $index = count($rows); }
				else {
					$index = array_search($id,array_column($rows,'id'),true);
					if ($index===false) { throw new InvalidField('id','The selected virtual IP is unavailable.'); }
				}
				if ($this === self::Remove) { array_splice($rows,$index,1); }
				else {
					unset($values['revision']);
					// An empty prefix or an unchecked expansion box is not stored (IP Alias rows keep the 2.0 fields only).
					$values = array_filter($values, static fn(mixed $v, string $k): bool => !($k === 'subnet_bits' && $v === '') && !($k === 'noexpand' && $v === false), ARRAY_FILTER_USE_BOTH);
					$rows[$index] = ['id'=>$id] + $values;
				}
				$next = VirtualIps::replace($doc,$draft['revision'],$rows);
				return ['revision'=>$next['revision'],'id'=>$id];
			});
		} catch (DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error,$this->schema()['fields'],'Check the selected virtual IP and its interface.');
		}
	}
}
