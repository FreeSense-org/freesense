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
use FreeSense\Dhcp\AddressPool;
use FreeSense\Dhcp\Scope;
use FreeSense\Dhcp\ScopeOptions;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Dhcp\StaticMapping;
use FreeSense\Dhcp\StaticMappings;
use InvalidArgumentException;

/** The DHCP list owns deletion; the static mapping editor owns one addressed record. */
enum StaticMappingForm: string implements SystemCommand {
	case Create = 'createDhcpMapping';
	case Edit = 'editDhcpMapping';
	case Remove = 'removeDhcpMapping';

	/** The commands; each names its interface. The pages are per interface: page($role). */
	public const string PATH = DhcpServerForm::API . '/mappings';
	public const string EDITOR_PAGES = '~\A/services/dhcp/' . DhcpServerForm::ROLE . '/mappings/edit\z~';
	private const string EDITOR_DATA = '~\A/api/v1/services/dhcp/' . DhcpServerForm::ROLE . '/mappings/edit(?:/([a-f0-9]{32}))?\z~';

	public static function page(string $role): string {
		return DhcpServerForm::PAGE . "/$role/mappings";
	}

	public function path(): string {
		return self::PATH . match ($this) { self::Create => '', self::Edit => '/edit', self::Remove => '/remove' };
	}

	public function permission(): ApiPermission {
		return $this === self::Remove ? ApiPermission::EditDhcp : ApiPermission::EditDhcpMapping;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['interface'=>DhcpServerForm::interfaceField($document), 'revision'=>['type'=>'revision', 'required'=>true]];
		if ($this !== self::Create) {
			$fields['id'] = ['type'=>'string', 'format'=>'identifier128', 'maxBytes'=>32, 'required'=>true, 'label'=>'Mapping ID'];
		}
		$checks = [];
		if ($this !== self::Remove) {
			foreach (StaticMapping::FIELDS as $name=>$field) { $fields[$name] = ['type'=>'string', 'required'=>false] + $field; }
			$fields['registrationPolicy'] = ['type'=>'enum', 'choices'=>\FreeSense\Dns\DhcpRegistration::POLICIES, 'required'=>false, 'label'=>'Early DNS registration'];
			$fields += ScopeOptions::schema(ScopeOptions::MAPPING);
			$checks = self::conditions();
		}
		$schema = ['method'=>'PUT', 'path'=>$this->path(), 'encoding'=>'json', 'fields'=>$fields, 'checks'=>FormConditions::register($checks, $fields)];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	private static function conditions(): array {
		return [['kind'=>'dnsHostDomain', 'field'=>'registrationDomain', 'other'=>'hostname'],
			['kind'=>'atLeastOne', 'field'=>'mac', 'other'=>'clientId']];
	}

	/** The checks of one interface's editor, for the browser: its subnet, pool and occupied addresses (the owner checks again). */
	public static function checks(DOMDocument $document, string $role): array {
		$checks = self::conditions();
		$saved = ScopeSettings::fromDocument($document, $role);
		$cidr = ScopeSettings::draft($document, $role, $saved)['cidr'];
		if ($cidr !== null) {
			$network = LanAddress::network($cidr);
			[$address] = explode('/', $cidr);
			$reserved = [...StaticMappings::interfaceAddresses($document), $saved->gateway, ...Scope::dnsServers($document, $saved, $address)];
			$occupied = array_values(array_unique(array_filter($reserved,
				static fn($ip): bool => is_string($ip) && LanAddress::isHostOnNetwork($ip, $network))));
			$pool = null;
			try { $pool = AddressPool::between($saved->from, $saved->to, ...explode('/', $cidr)); }
			catch (InvalidArgumentException) { /* A missing or stale pool can still be repaired on its settings page. */ }
			$checks[] = ['kind'=>'ipv4ReservationOn', 'field'=>'address', 'other'=>'revision', 'cidr'=>$cidr,
				'first'=>$pool?->from, 'last'=>$pool?->to, 'occupied'=>array_slice($occupied, 0, 256)];
		}
		return FormConditions::register($checks, self::Create->schema($document)['fields']);
	}

	/** `/api/v1/services/dhcp/<role>/mappings/edit[/<id>]` */
	public static function editor(DOMDocument $doc, string $path, ?string $lease = null, ?Closure $read = null, ?string $reservation = null): ManagementResponse {
		if (preg_match(self::EDITOR_DATA, $path, $match) !== 1) { return ManagementResponse::error(404, 'not_found', 'This static mapping is unavailable.'); }
		$role = $match[1];
		$tabs = DhcpServerPage::tabs($doc, $role);
		$draft = StaticMappings::snapshot($doc, $role);
		$mapping = null;
		if (isset($match[2])) {
			$index = array_search($match[2], array_column($draft['mappings'], 'id'), true);
			if ($index === false) { return ManagementResponse::error(404, 'not_found', 'This static mapping is unavailable.'); }
			$mapping = $draft['mappings'][$index];
		}
		$data = $tabs + ['revision'=>$draft['revision'], 'mapping'=>$mapping, 'checks'=>self::checks($doc, $role)];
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
				$may = DhcpServerForm::mayEditCustom($authorize($doc));
				return StaticMappings::change($doc, $values['interface'], $values['revision'], $values['id'] ?? null, $this === self::Remove ? null : $values, $may);
			});
		} catch (DomainException $exception) {
			throw new FormError(409, 'revision_conflict', $exception->getMessage());
		} catch (InvalidArgumentException $exception) {
			throw FormError::validation($exception, $this->schema()['fields'], 'Check the static mapping.');
		}
	}
}
