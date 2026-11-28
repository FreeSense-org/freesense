<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Dhcp;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisement;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisementOptions;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisementService;
use FreeSense\Validation\InvalidField;

enum RouterAdvertisementForm: string implements SystemCommand {
	case Save = 'saveRouterAdvertisement';
	case Apply = 'applyRouterAdvertisement';

	public const string PAGE = '/services/router-advertisement/lan';
	public const string PATH = '/api/v1/services/router-advertisement/lan';

	/** The pinned services_radvd.php options (optional: an older client that omits them keeps the saved values). */
	private const array OPTION_FIELDS = [
		'validLifetime'=>['type'=>'string','required'=>false,'maxBytes'=>9,'label'=>'Valid Lifetime'],
		'preferredLifetime'=>['type'=>'string','required'=>false,'maxBytes'=>9,'label'=>'Preferred Lifetime'],
		'minInterval'=>['type'=>'string','required'=>false,'maxBytes'=>9,'label'=>'Minimum RA Interval'],
		'maxInterval'=>['type'=>'string','required'=>false,'maxBytes'=>9,'label'=>'Maximum RA Interval'],
		'routerLifetime'=>['type'=>'string','required'=>false,'maxBytes'=>9,'label'=>'Router Lifetime'],
		'pref64'=>['type'=>'boolean','required'=>false,'label'=>'Advertise a NAT64 prefix'],
		'pref64Prefix'=>['type'=>'string','required'=>false,'maxBytes'=>49,'label'=>'NAT64 Prefix'],
		'pref64Lifetime'=>['type'=>'string','required'=>false,'maxBytes'=>9,'label'=>'NAT64 Prefix Lifetime'],
		'subnets'=>['type'=>'list','required'=>false,'minItems'=>0,'maxItems'=>RouterAdvertisementOptions::MAX_SUBNETS,'unique'=>true,
			'label'=>'RA Subnets','items'=>['type'=>'string','maxBytes'=>49]],
		'dnsEnabled'=>['type'=>'boolean','required'=>false,'label'=>'Provide DNS Configuration via the RA Daemon'],
		'mirrorDhcp6'=>['type'=>'boolean','required'=>false,'label'=>'Mirror DHCPv6 DNS Configuration'],
		'domainSearchList'=>['type'=>'string','required'=>false,'maxBytes'=>1024,'label'=>'Domain Search List'],
	];

	public function path(): string {
		return $this === self::Save ? self::PATH : self::PATH . '/apply';
	}

	public function permission(): ApiPermission {
		return $this === self::Save ? ApiPermission::EditRouterAdvertisement : ApiPermission::ApplyRouterAdvertisement;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision'=>['type'=>'revision','required'=>true]];
		if ($this === self::Save) {
			$fields += [
				'interface'=>['type'=>'string','format'=>'internalRole','required'=>false,'maxBytes'=>32,'label'=>'Interface'],
				'mode'=>['type'=>'enum','required'=>true,'choices'=>RouterAdvertisement::MODES,'label'=>'Router Mode'],
				'priority'=>['type'=>'enum','required'=>true,'choices'=>RouterAdvertisement::PRIORITIES,'label'=>'Router Priority'],
				'dns'=>['type'=>'list','required'=>true,'minItems'=>0,'maxItems'=>RouterAdvertisement::MAX_DNS,'unique'=>true,
					'label'=>'DNS Servers','items'=>['type'=>'string','format'=>'ipv6RoutedHost','maxBytes'=>39]],
			] + self::OPTION_FIELDS;
		}
		$schema = ['method'=>'PUT','path'=>$this->path(),'encoding'=>'json','fields'=>$fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** The page data of one interface tab (pinned services_radvd.php?if=), with the tabs and the revision of the common Apply. */
	public static function snapshot(ConfigurationStore $store, DOMDocument $doc, string $role = 'lan'): array {
		$roles = RouterAdvertisement::offeredRoles($doc);
		if (!in_array($role, $roles, true)) {
			throw new FormError(404, 'not_found', 'Router Advertisements are not offered on this interface.');
		}
		$draft = RouterAdvertisement::snapshot($doc, $role);
		$draft['interfaces'] = array_map(static function (string $name) use ($doc): array {
			$label = trim((new \DOMXPath($doc))->evaluate("string(/freesense/interfaces/$name/descr)"));
			return ['interface' => $name, 'label' => $label !== '' ? $label : strtoupper($name)];
		}, $roles);
		$draft['applyRevision'] = \FreeSense\Network\RouterAdvertisement\RouterAdvertisements::revision($doc);
		try {
			$service = RouterAdvertisementService::forStore($store)->status();
			$state = $service['state'];
		} catch (\RuntimeException | \DomainException) {
			$state = 'unavailable';
		}
		$draft['service'] = in_array($state, ['running','stopped'], true) ? $state : 'unavailable';
		return $draft;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			if ($this === self::Apply) {
				return RouterAdvertisementService::forStore($store)->apply($values['revision'], $authorize);
			}
			return $store->editDocument(static function (DOMDocument $doc) use ($values, $authorize): array {
				$authorize($doc);
				$options = array_intersect_key($values, self::OPTION_FIELDS);
				$role = $values['interface'] ?? 'lan';
				if (!in_array($role, RouterAdvertisement::offeredRoles($doc), true)) {
					throw new InvalidField('interface', 'Router Advertisements can only be enabled on interfaces configured with static IPv6 or Track Interface.');
				}
				return RouterAdvertisement::edit($doc, $values['revision'], $values['mode'], $values['priority'], $values['dns'], null,
					$options === [] ? null : $options + RouterAdvertisementOptions::read($doc, $role)['options']->fields(), $role);
			});
		} catch (FormError $error) {
			throw $error;
		} catch (\DomainException) {
			$message = $this === self::Apply
				? 'Refresh the settings and check the confirmed LAN advertisement permission before applying.'
				: 'The advertisement settings or LAN binding changed. Refresh before saving.';
			throw new FormError(409, 'revision_conflict', $message);
		} catch (\InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], $error instanceof InvalidField
				? 'Check the router advertisement settings.' : 'Check the LAN IPv6 configuration and advertisement settings.');
		}
	}
}
