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
use FreeSense\Network\Gateways\DefaultGatewayRoute;
use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\Gateways\GatewayMonitorSettings;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Network\Routing\StaticRouteService;
use InvalidArgumentException;
use RuntimeException;

enum StaticRoutingForm: string implements SystemCommand {
	case CreateGateway = 'createGateway';
	case EditGateway = 'editGateway';
	case RemoveGateway = 'removeGateway';
	case SaveDefaultGateways = 'saveDefaultGateways';
	case ApplyGateways = 'applyGateways';
	case RollbackGateways = 'rollbackGateways';
	case CreateRoute = 'createStaticRoute';
	case EditRoute = 'editStaticRoute';
	case RemoveRoute = 'removeStaticRoute';
	case ApplyRoutes = 'applyStaticRoutes';
	case RollbackRoutes = 'rollbackStaticRoutes';

	public const string PAGE = '/system/routing';
	public const string API = '/api/v1/routing';

	public function area(): string {
		return match ($this) {
			self::CreateGateway, self::EditGateway, self::RemoveGateway, self::SaveDefaultGateways, self::ApplyGateways, self::RollbackGateways => 'gateways',
			default => 'routes',
		};
	}

	public function path(): string {
		return self::API . '/' . $this->area() . match ($this) {
			self::CreateGateway, self::CreateRoute => '',
			self::EditGateway, self::EditRoute => '/edit',
			self::SaveDefaultGateways => '/default',
			self::RemoveGateway, self::RemoveRoute => '/remove',
			self::ApplyGateways, self::ApplyRoutes => '/apply',
			self::RollbackGateways, self::RollbackRoutes => '/rollback',
		};
	}

	public function permission(): ApiPermission {
		return match ($this) {
			self::CreateGateway, self::EditGateway => ApiPermission::WriteGateway,
			self::RemoveGateway, self::SaveDefaultGateways, self::ApplyGateways, self::RollbackGateways => ApiPermission::ManageGateways,
			self::CreateRoute, self::EditRoute => ApiPermission::WriteStaticRoute,
			default => ApiPermission::ManageStaticRoutes,
		};
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if (in_array($this, [self::EditGateway, self::EditRoute, self::RemoveGateway, self::RemoveRoute], true)) {
			$fields['id'] = ['type'=>'string', 'required'=>true, 'format'=>'identifier128', 'maxBytes'=>32];
		}
		$enabled = ['type'=>'boolean', 'required'=>true, 'label'=>'Enabled'];
		$description = ['type'=>'string', 'required'=>false, 'format'=>'printableLine', 'maxBytes'=>128, 'label'=>'Description'];
		if ($this === self::CreateGateway || $this === self::EditGateway) {
			$fields += [
				'enabled' => $enabled,
				'role' => ['type'=>'string', 'required'=>true, 'format'=>'assignedRole', 'maxBytes'=>32, 'label'=>'Interface'],
				'name' => ['type'=>'string', 'required'=>true, 'format'=>'aliasName', 'maxBytes'=>31, 'label'=>'Name'],
				'address' => ['type'=>'string', 'required'=>true, 'format'=>'routingGatewayHost', 'maxBytes'=>45, 'label'=>'Gateway'],
				'ipprotocol' => ['type'=>'enum','required'=>false,'choices'=>['inet','inet6'],'label'=>'Address family'],
				'weight' => ['type'=>'integer','required'=>false,'min'=>1,'max'=>\FreeSense\Network\Routing\RouteGateway::MAX_WEIGHT,'label'=>'Weight'],
				'nonlocal' => ['type'=>'boolean','required'=>false,'label'=>'Use non-local gateway'],
				'description' => $description,
			] + GatewayMonitorSettings::schema();
		} elseif ($this === self::SaveDefaultGateways) {
			foreach (DefaultGatewaySelection::KEYS as $key) {
				$fields[$key] = ['type'=>'string','required'=>false,'maxBytes'=>64,'label'=>$key === 'defaultgw4' ? 'Default gateway IPv4' : 'Default gateway IPv6'];
			}
		} elseif ($this === self::CreateRoute || $this === self::EditRoute) {
			$fields += [
				'destination' => ['type'=>'string', 'required'=>true, 'format'=>'routeDestination', 'maxBytes'=>49, 'label'=>'Destination network'],
				'gateway' => ['type'=>'string', 'required'=>true, 'format'=>'routingGatewayRef', 'maxBytes'=>32, 'label'=>'Gateway'],
				'enabled' => $enabled, 'description' => $description,
			];
		}
		$schema = ['encoding'=>'json', 'method'=>'PUT', 'path'=>$this->path(), 'fields'=>$fields];
		if ($this === self::CreateGateway || $this === self::EditGateway) $schema['checks'] = GatewayMonitorSettings::checks();
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		$confirm = match ($this) {
			self::ApplyGateways => 'Apply saved gateway changes to the confirmed routes that use them?',
			self::ApplyRoutes => 'Apply saved static routes with the confirmed gateways?',
			self::RollbackGateways => 'Restore the previous confirmed gateways?',
			self::RollbackRoutes => 'Restore the previous confirmed static routes?',
			default => null,
		};
		if ($confirm !== null) $schema['confirmation'] = $confirm;
		return $schema;
	}

	public static function listing(ConfigurationStore $store, DOMDocument $doc, string $area): ManagementResponse {
		$draft = StaticRouting::draft($doc);
		$rows = $draft[$area];
		if ($area === 'routes') {
			$roles = array_column([...$draft['defaultGateways'], ...$draft['gateways']], 'role', 'id');
			foreach ($rows as &$row) {
				$row['gatewayLabel'] = $draft['gatewayChoices'][$row['gateway']] ?? $row['gateway'];
				$row['role'] = $roles[$row['gateway']] ?? null;
			}
			unset($row);
		}
		try {
			$native = (new StaticRouteService($store))->status($area, $doc);
			$confirmed = ['active'=>$native['active'], 'can_rollback'=>$native['can_rollback'], 'pending'=>$native['pending']];
		} catch (RuntimeException | \JsonException) {
			$confirmed = null;
		}
		$data = ['revision'=>$draft['revision'], 'rows'=>$rows, 'confirmed'=>$confirmed];
		if ($area === 'gateways') {
			$data['defaults'] = $draft['defaultGateways'];
			$data['defaultSelection'] = $draft['defaultSelection'];
			$data['defaultChoices'] = [4=>DefaultGatewaySelection::choices($doc,$draft,4), 6=>DefaultGatewaySelection::choices($doc,$draft,6)];
		}
		return new ManagementResponse(200, ['data'=>$data]);
	}

	public static function editor(DOMDocument $doc, string $area, string $path): ManagementResponse {
		$draft = StaticRouting::draft($doc);
		$row = null;
		if (basename($path) !== 'edit') {
			$index = array_search(basename($path), array_column($draft[$area], 'id'), true);
			if ($index === false) return ManagementResponse::error(404, 'not_found', 'The selected entry is unavailable.');
			$row = $draft[$area][$index];
		}
		$choices = $area === 'gateways' ? $draft['roles'] : $draft['gatewayChoices'];
		return new ManagementResponse(200, ['data'=>['revision'=>$draft['revision'], 'row'=>$row, 'choices'=>$choices]]);
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		try {
			if (in_array($this, [self::ApplyGateways, self::ApplyRoutes, self::RollbackGateways, self::RollbackRoutes], true)) {
				return $store->withLockedDocument(function (DOMDocument $doc) use ($store, $authorize, $values): array {
					$authorize($doc);
					if (PHP_OS !== 'FreeBSD') throw new FormError(503, 'service_unavailable', 'Native route activation requires FreeBSD.');
					$service = new StaticRouteService($store);
					$result = match ($this) {
						self::ApplyGateways, self::ApplyRoutes => $service->apply($doc, $values['revision'], $this->area()),
						default => $service->rollback($doc, $values['revision'], $this->area()),
					};
					// The confirmed gateways may change the path of the selected default gateway; its owner follows them.
					return ['active'=>$result['active']] + ($this->area() === 'gateways' ? ['defaultRoute'=>(new DefaultGatewayRoute($store))->reconcile($doc, time())] : []);
				});
			}
			if ($this === self::SaveDefaultGateways) {
				return $store->editDocument(function (DOMDocument $doc) use ($values, $authorize): array {
					$authorize($doc);
					$revision = $values['revision'];
					unset($values['id'], $values['revision']);
					$automatic = DefaultGatewaySelection::read($doc)['defaultgw4'] === '';
					$saved = StaticRouting::saveDefaults($doc, $revision, $values);
					return [$saved, $automatic !== (DefaultGatewaySelection::read($doc)['defaultgw4'] === '')];
				}, static function (DOMDocument $doc, array $result) use ($store): array {
					[$saved, $changedOwner] = $result;
					if (PHP_OS !== 'FreeBSD') return $saved;
					// Change the DHCP client's script under the same lock, before handing the route to the selected gateway.
					if ($changedOwner) (new \FreeSense\Network\Interfaces\Dhcp4ClientControl())->followDefaultGateway($doc);
					\FreeSense\Network\Dhcp6\Dhcp6Service::followDefaultGateway($doc);
					return $saved + ['defaultRoute' => (new DefaultGatewayRoute($store))->reconcile($doc, time())];
				});
			}
			return $store->editDocument(function (DOMDocument $doc) use ($values, $authorize): array {
				$authorize($doc);
				$id = $values['id'] ?? null;
				$revision = $values['revision'];
				unset($values['id'], $values['revision']);
				return match ($this) {
					self::SaveDefaultGateways => StaticRouting::saveDefaults($doc, $revision, $values),
					self::CreateGateway, self::EditGateway => StaticRouting::saveGateway($doc, $revision, $id, $values),
					self::CreateRoute, self::EditRoute => StaticRouting::saveRoute($doc, $revision, $id, $values),
					self::RemoveGateway => StaticRouting::removeGateway($doc, $revision, $id),
					self::RemoveRoute => StaticRouting::removeRoute($doc, $revision, $id),
				};
			});
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the static routing settings.');
		}
	}
}
