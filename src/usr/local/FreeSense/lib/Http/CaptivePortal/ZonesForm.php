<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\ZoneSettings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;

/** Services > Captive Portal: the zone list with Add (name and description) and Delete. */
enum ZonesForm: string implements SystemCommand {
	case Create = 'createCaptivePortalZone';
	case Remove = 'removeCaptivePortalZone';

	public const string PAGE = '/services/captive-portal';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . ($this === self::Create ? '' : '/remove');
	}

	public function permission(): ApiPermission {
		return $this === self::Create ? ApiPermission::EditCaptivePortalZone : ApiPermission::ManageCaptivePortalZones;
	}

	public function schema(?DOMDocument $document = null): array {
		$zone = ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'label' => 'Zone name'];
		$fields = ['revision' => ['type' => 'revision', 'required' => true], 'zone' => $zone];
		if ($this === self::Create) {
			$fields['descr'] = ['type' => 'string', 'required' => true, 'maxBytes' => 255, 'format' => 'printableLine', 'label' => 'Zone description'];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$name = strtolower((string)$values['zone']);
		$before = null;
		$result = PortalChange::run(fn(): array => $store->editDocument(function (DOMDocument $doc) use ($values, $authorize, &$before, &$name): array {
			$authorize($doc);
			if (!hash_equals(PortalConfig::revision($doc), (string)$values['revision'])) {
				throw new DomainException('The zones changed in the meantime. Reload the page and try again.');
			}
			if ($this === self::Create) {
				$name = PortalConfig::create($doc, (string)$values['zone'], (string)$values['descr']);
				return ['zone' => $name, 'message' => 'Captive portal zone saved.'];
			}
			$name = (string)$values['zone'];
			PortalConfig::zone($doc, $name);
			$before = 'removed';
			PortalConfig::remove($doc, $name);
			return ['message' => 'Captive portal zone deleted.'];
		}));
		if ($this === self::Remove) {
			$problems = PortalChange::apply($store, $name, $before);
			$result['message'] = trim($result['message'] . ' ' . implode(' ', $problems));
		}
		return $result;
	}

	public static function listing(ConfigurationStore $store, DOMDocument $doc): ManagementResponse {
		$runtime = PortalChange::runtime($store);
		$interfaces = ZoneSettings::interfaces($doc);
		$rows = [];
		foreach (PortalConfig::zones($doc) as $name => $zone) {
			$rows[] = ['zone' => $name, 'descr' => PortalConfig::text($zone, 'descr'), 'enabled' => PortalConfig::has($zone, 'enable'),
				'interfaces' => array_map(static fn(string $role): string => $interfaces[$role]['name'] ?? strtoupper($role), ZoneSettings::list($zone, 'interface')),
				'users' => $runtime === null ? null : count($runtime->sessions->sessions($name))];
		}
		return new ManagementResponse(200, ['data' => ['revision' => PortalConfig::revision($doc), 'rows' => $rows]]);
	}
}
