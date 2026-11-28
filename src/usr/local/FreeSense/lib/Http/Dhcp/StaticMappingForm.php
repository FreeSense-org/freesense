<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\FormConditions;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\LanPool;
use FreeSense\Dhcp\LanSettings;
use FreeSense\Dhcp\ServerConfig;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Dhcp\StaticMapping;
use FreeSense\Dhcp\StaticMappings;
use InvalidArgumentException;

/** The DHCP list owns deletion; the static mapping editor owns one addressed record. */
enum StaticMappingForm: string implements SystemCommand {
	case Create = 'createDhcpMapping';
	case Edit = 'editDhcpMapping';
	case Remove = 'removeDhcpMapping';

	public const string PAGE = '/services/dhcp/lan/mappings';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) { self::Create => '', self::Edit => '/edit', self::Remove => '/remove' };
	}

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::EditDhcp : ApiPermission::EditDhcpMapping;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision'=>['type'=>'revision', 'required'=>true]];
		if ($this !== self::Create) {
			$fields['id'] = ['type'=>'string', 'format'=>'identifier128', 'maxBytes'=>32, 'required'=>true, 'label'=>'Mapping ID'];
		}
		$checks = [];
		if ($this !== self::Remove) {
			foreach (StaticMapping::FIELDS as $name=>$field) { $fields[$name] = ['type'=>'string', 'required'=>false] + $field; }
			$fields['registrationPolicy'] = ['type'=>'enum', 'choices'=>\FreeSense\Dns\DhcpRegistration::POLICIES, 'required'=>false, 'label'=>'Early DNS registration'];
			$checks[] = ['kind'=>'dnsHostDomain', 'field'=>'registrationDomain', 'other'=>'hostname'];
			$checks[] = ['kind'=>'atLeastOne', 'field'=>'mac', 'other'=>'clientId'];
			if ($document !== null) {
				$saved = LanSettings::fromDocument($document);
				$cidr = LanSettings::draft($document, $saved)['cidr'];
				if ($cidr !== null) {
					$network = LanAddress::network($cidr);
					[$address] = explode('/', $cidr);
					$reserved = [...StaticMappings::interfaceAddresses($document), $saved->gateway, ...ServerConfig::dnsServers($document, $saved, $address)];
					$occupied = array_values(array_unique(array_filter($reserved,
						static fn($ip): bool => is_string($ip) && LanAddress::isHostOnNetwork($ip, $network))));
					$pool = null;
					try { $pool = LanPool::between($saved->from, $saved->to, ...explode('/', $cidr)); }
					catch (InvalidArgumentException) { /* A missing or stale pool can still be repaired on its settings page. */ }
					$checks[] = ['kind'=>'ipv4ReservationOn', 'field'=>'address', 'other'=>'revision', 'cidr'=>$cidr,
						'first'=>$pool?->from, 'last'=>$pool?->to, 'occupied'=>array_slice($occupied, 0, 256)];
				}
			}
		}
		$schema = ['method'=>'PUT', 'path'=>$this->path(), 'encoding'=>'json', 'fields'=>$fields, 'checks'=>FormConditions::register($checks, $fields)];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public static function editor(DOMDocument $doc, string $path, ?string $lease = null, ?Closure $read = null, ?string $reservation = null): ManagementResponse {
		$draft = StaticMappings::snapshot($doc);
		$mapping = null;
		if ($path !== self::PATH . '/edit') {
			$index = array_search(basename($path), array_column($draft['mappings'], 'id'), true);
			if ($index === false) { return ManagementResponse::error(404, 'not_found', 'This static mapping is unavailable.'); }
			$mapping = $draft['mappings'][$index];
		}
		$data = ['revision'=>$draft['revision'], 'mapping'=>$mapping];
		if ($lease !== null || $reservation !== null) {
			if ($mapping !== null || ($lease !== null && $reservation !== null)) return ManagementResponse::error(422,'invalid_lease','Open the new mapping editor to use a DHCP lease.');
			try {
				if ($reservation !== null) {
					$data['mapping'] = DhcpLeaseView::reservedMapping($reservation,$draft['mappings'],$read);
				} else {
					$data['seed'] = DhcpLeaseView::mappingSeed($lease,$read);
				}
			} catch (FormError $error) {
				throw $error;
			} catch (\RuntimeException|\JsonException) {
				throw new FormError(503,'dhcp_leases_unavailable','The DHCP lease snapshot is unavailable.');
			}
		}
		return new ManagementResponse(200, ['data'=>$data]);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values): array {
				$authorize($doc);
				return StaticMappings::change($doc, $values['revision'], $values['id'] ?? null, $this === self::Remove ? null : $values);
			});
		} catch (DomainException $exception) {
			throw new FormError(409, 'revision_conflict', $exception->getMessage());
		} catch (InvalidArgumentException $exception) {
			throw FormError::validation($exception, $this->schema()['fields'], 'Check the static mapping.');
		}
	}
}
