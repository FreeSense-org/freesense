<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Network\VirtualIp\CarpStatus;
use FreeSense\Network\VirtualIp\VirtualIpService;
use RuntimeException;

/** Status > CARP: persistent maintenance mode, temporarily disabling CARP and resetting the demotion counter. */
enum CarpStatusForm: string implements SystemCommand {
	case Maintenance = 'setCarpMaintenance';
	case Enable = 'setCarpEnabled';
	case ResetDemotion = 'resetCarpDemotion';

	public const string PAGE = '/status/carp';
	public const string PATH = '/api/v1' . self::PAGE;
	/** The 1.2 top-level element. */
	public const string ELEMENT = 'virtualip_carp_maintenancemode';

	public function path(): string {
		return self::PATH . match ($this) { self::Maintenance => '/maintenance', self::Enable => '/enable', self::ResetDemotion => '/demotion' };
	}

	public function permission(): ApiPermission {
		return ApiPermission::ControlCarp;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = $this === self::ResetDemotion ? []
			: ['enabled' => ['type' => 'boolean', 'required' => true, 'label' => $this === self::Maintenance ? 'Maintenance mode' : 'CARP enabled']];
		$fields = ['revision' => ['type' => 'revision', 'required' => true]] + $fields;
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public static function maintenance(DOMDocument $doc): bool {
		return (new DOMXPath($doc))->query('/freesense/' . self::ELEMENT)->length > 0;
	}

	public static function revision(DOMDocument $doc): string {
		return hash('sha256', 'freesense-carp-v1' . (self::maintenance($doc) ? '1' : '0'));
	}

	/** Set or remove the persistent maintenance element. */
	public static function save(DOMDocument $doc, bool $enabled): void {
		$found = (new DOMXPath($doc))->query('/freesense/' . self::ELEMENT);
		foreach (iterator_to_array($found) as $node) {
			$node->parentNode->removeChild($node);
		}
		if ($enabled) {
			$doc->documentElement->appendChild($doc->createElement(self::ELEMENT));
		}
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?CarpStatus $carp = null,
		?VirtualIpService $service = null): array {
		$native = PHP_OS === 'FreeBSD' || $service !== null;
		try {
			if ($this === self::Maintenance) {
				return $store->editDocument(static function (DOMDocument $doc) use ($values, $authorize): array {
					$authorize($doc);
					if (!hash_equals(self::revision($doc), $values['revision'])) {
						throw new DomainException('CARP maintenance mode changed. Refresh first.');
					}
					self::save($doc, $values['enabled']);
					return ['revision' => self::revision($doc)];
				}, static function (DOMDocument $doc, array $receipt) use ($store, $service, $native): array {
					if (!$native) {
						return $receipt;
					}
					($service ?? new VirtualIpService($store))->maintenance($doc);
					return $receipt;
				});
			}
			return $store->withLockedDocument(function (DOMDocument $doc) use ($store, $values, $authorize, $carp, $service, $native): array {
				$authorize($doc);
				if (!$native) {
					throw new FormError(503, 'service_unavailable', 'CARP control requires FreeBSD.');
				}
				$carp ??= new CarpStatus();
				$service ??= new VirtualIpService($store);
				if ($this === self::ResetDemotion) {
					$carp->resetDemotion();
				} elseif ($values['enabled']) {
					$carp->setEnabled(true);
					$service->restore($doc);
				} else {
					$service->withdrawCarp();
					$carp->setEnabled(false);
				}
				return ['revision' => self::revision($doc)];
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (RuntimeException $error) {
			throw new FormError(503, 'service_unavailable', $error->getMessage());
		}
	}
}
