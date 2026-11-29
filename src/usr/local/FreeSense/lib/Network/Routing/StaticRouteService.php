<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\Network\Gateways\DynamicGateway;
use FreeSense\Network\Interfaces\InterfaceBinding;
use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\KernelBoot;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/** Every mutating entry point holds the System configuration lock, including boot replay. */
final readonly class StaticRouteService {
	private StaticRouteReceipt $receipt;
	public function __construct(private ConfigurationStore $store, private NativeStaticRoutes $native = new NativeStaticRoutes(), private Closure $boot = KernelBoot::current(...)) {
		$this->receipt = new StaticRouteReceipt($store->directory);
	}

	private static function opposite(string $area): ?string {
		return match ($area) {
			'all'=>null, 'routes'=>'gateways', 'gateways'=>'routes',
			default=>throw new InvalidArgumentException('Unknown routing permission area.'),
		};
	}

	private static function digest(array $generation): string {
		return hash('sha256',"freesense-static-routing-v1\n".json_encode($generation,JSON_THROW_ON_ERROR));
	}

	private static function view(array $record, string $area): array {
		$opposite = self::opposite($area);
		$previous = $record['previous'];
		$rollback = $previous !== null && ($opposite === null || $record['active']['definitions'][$opposite] === $previous['definitions'][$opposite]);
		if ($area === 'routes' && $previous !== null && $record['active']['gateways'] !== $previous['gateways']) $rollback = false;
		if ($rollback && $area === 'gateways') $rollback = self::withinGatewayScope($record['active'], $previous);
		if ($rollback) {
			try {
				StaticRouting::requireReferences($previous['definitions']);
			} catch (InvalidArgumentException) {
				$rollback = false;
			}
		}
		return ['active'=>self::digest($record['active']), 'can_rollback'=>$rollback]
			+ ($area === 'gateways' ? [] : ['routes'=>array_values($record['active']['routes'])]);
	}

	public function status(string $area = 'all', ?DOMDocument $doc = null): array {
		$record = $this->receipt->read();
		$result = self::view($record, $area);
		if ($doc === null) return $result;
		$confirmed = $record['active'];
		try {
			$definitions = StaticRouting::definitions($doc);
			$opposite = self::opposite($area);
			if ($opposite !== null) $definitions[$opposite] = $confirmed['definitions'][$opposite];
			$pending = $definitions !== $confirmed['definitions'];
			if (!$pending && $area !== 'gateways') StaticRouting::requireReferences($definitions);
			if (!$pending && $area !== 'routes') $pending = self::named(StaticRouting::gatewayBindings($doc,$definitions)) !== $confirmed['gateways'];
			if (!$pending && $area !== 'gateways') $pending = self::usedPlan($doc,$definitions)['routes'] !== $confirmed['routes'];
			$result['pending'] = $pending;
		} catch (DomainException|InvalidArgumentException) {
			$result['pending'] = true;
		}
		return $result;
	}

	private function recover(array &$record, ?string $epoch = null): void {
		$epoch ??= ($this->boot)();
		if ($record['boot'] !== $epoch) {
			$record['boot'] = $epoch;
			$record['owned'] = [];
			$record['pending'] = null;
			return;
		}
		if ($record['pending'] !== null) {
			$deadline = hrtime(true) + $this->native->syncDelay();
			$this->settle($record);
			$this->native->awaitLookup($deadline);
		}
	}

	/** Resolve an interrupted add/change/delete from its private same-boot intent and exact native outcome. */
	private function settle(array &$record): void {
		$pending = $record['pending'];
		if ($pending === null) return;
		$before = $pending['before'];
		$after = $pending['after'];
		$destination = $before['route']['destination'] ?? $after['destination'];
		$rows = $this->native->entries([$destination])[$destination];
		if ($rows === []) {
			unset($record['owned'][$destination]);
		} elseif ($before !== null && NativeStaticRoutes::fingerprint($before['route'],$rows) === $before['nhop']) {
			$record['owned'][$destination] = $before;
		} elseif ($after !== null && ($fingerprint = NativeStaticRoutes::fingerprint($after,$rows)) !== null) {
			$record['owned'][$destination] = ['route'=>$after,'nhop'=>$fingerprint];
		} else {
			throw new DomainException('A foreign route occupies the destination of a pending operation. Its route was preserved.');
		}
		$record['pending'] = null;
		$this->receipt->save($record);
	}

	private static function ownership(?array $entry, array $rows): void {
		if ($rows && ($entry === null || NativeStaticRoutes::fingerprint($entry['route'],$rows) !== $entry['nhop'])) {
			throw new DomainException('An existing route or its native owner differs from the confirmed route. It was preserved.');
		}
	}

	private function reconcile(array &$record, array $target, ?array $scope = null, bool $exclusivePrefixes = false): void {
		$wanted = array_column($target,null,'destination');
		$destinations = $scope ?? array_unique([...array_keys($record['owned']),...array_keys($wanted)]);
		if (!$destinations) return;
		$this->native->requireGateways($wanted);
		$current = $this->native->entries($destinations, $exclusivePrefixes);
		// Preflight the whole batch before touching even the first destination.
		foreach ($destinations as $dest) self::ownership($record['owned'][$dest] ?? null, $current[$dest]);
		$deadline = 0;
		foreach ($destinations as $dest) {
			$before = $record['owned'][$dest] ?? null;
			$after = $wanted[$dest] ?? null;
			if ($current[$dest] && ($before['route'] ?? null) === $after) continue;
			$live = $this->native->entries([$dest])[$dest];
			self::ownership($before, $live);
			if (!$live) {
				if ($before !== null) {
					unset($record['owned'][$dest]);
					$this->receipt->save($record);
				}
				$before = null;
			}
			if ($before === null && $after === null) continue;
			$delay ??= $this->native->syncDelay();
			$record['pending'] = ['before'=>$before,'after'=>$after];
			$this->receipt->save($record);
			$ok = $this->native->change($before['route'] ?? null, $after);
			if (!$ok) {
				// A completed, refused native add never grants ownership of a concurrently added foreign route.
				$record['pending'] = null;
				$this->receipt->save($record);
				throw new RuntimeException('FreeBSD refused the static route update.');
			}
			$deadline = hrtime(true) + $delay;
			$this->settle($record);
			if (($record['owned'][$dest]['route'] ?? null) !== $after) {
				throw new RuntimeException('FreeBSD did not confirm the requested static route update.');
			}
		}
		if ($deadline) $this->native->awaitLookup($deadline);
		$final = $this->native->entries($destinations, $exclusivePrefixes);
		foreach ($destinations as $dest) {
			self::ownership($record['owned'][$dest] ?? null, $final[$dest]);
			if ((bool)$final[$dest] !== isset($wanted[$dest])) throw new RuntimeException('The final native route readback differs from the reviewed destinations.');
		}
	}

	/** The package may retire the clone once System no longer retains any route requiring it. */
	public function retainsDevice(string $device): bool {
		$record = $this->receipt->read();
		return array_any($record['active']['routes'], static fn(array $route): bool => $route['device'] === $device)
			|| array_any($record['owned'], static fn(array $entry): bool => $entry['route']['device'] === $device)
			|| ($record['pending']['after']['device'] ?? null) === $device;
	}

	/** Caller holds the config lock. A tunnel may replay only a confirmed destination through its own approved peer. */
	public function requireSiteRoutes(DOMDocument $doc, string $role, string $device, array $sites, bool $restore = false): void {
		if (!$sites) return;
		if (!str_starts_with($role, 'opt') || InterfaceBinding::forRole($doc, $role)->device !== $device || $device !== 'tun_wg0') {
			throw new DomainException('The site requires the assigned WireGuard OPT interface.');
		}
		$record = $this->receipt->read();
		$active = array_column($record['active']['routes'], null, 'destination');
		$links = RoutingLinks::fromDocument($doc);
		$wanted = [];
		foreach ($sites as $destination=>$hosts) {
			$route = $active[$destination] ?? null;
			if ($route === null || $route['role'] !== $role || $route['device'] !== $device || !in_array($route['gateway'], $hosts, true)) {
				throw new DomainException('Approve an exact System static route for each site through a connected address of its own peer.');
			}
			if ($links->gateway(['address'=>$route['gateway'], 'role'=>$role]) !== array_diff_key($route, ['destination'=>true])) {
				throw new DomainException('The approved site gateway binding has changed.');
			}
			$links->requireRemote($destination);
			$wanted[$destination] = $route;
		}
		$epoch = ($this->boot)();
		if ($record['boot'] === $epoch && $record['pending'] !== null) {
			throw new DomainException('Complete the interrupted System static route operation before applying WireGuard.');
		}
		$this->recover($record, $epoch);
		if ($restore) {
			$this->reconcile($record, $wanted, array_keys($wanted), true);
			return;
		}
		foreach ($this->native->entries(array_keys($wanted), true) as $dest=>$rows) {
			self::ownership($record['owned'][$dest] ?? null, $rows);
		}
	}

	private function commit(array &$record, array $next, string $area): array {
		$old = $record['active'];
		if ($old['gateways'] !== $next['gateways'] || $old['definitions']['gateways'] !== $next['definitions']['gateways']) {
			\FreeSense\Firewall\GatewayRuleRoutes::requireNamedOwners($this->store,$next);
		}
		$previousBoot = $record['boot'];
		$this->recover($record);
		try {
			$this->reconcile($record,$next['routes']);
			if ($old !== $next) {
				$record['previous'] = $old;
				$record['active'] = $next;
			}
			if ($old !== $next || $previousBoot !== $record['boot']) $this->receipt->save($record);
		} catch (Throwable $failure) {
			$this->settle($record);
			$this->reconcile($record,$old['routes']);
			throw $failure;
		}
		return self::view($record,$area);
	}

	private static function withinGatewayScope(array $old,array $next): bool {
		$refs = array_column($old['definitions']['routes'],'gateway','id');
		$before = array_column($old['definitions']['gateways'],null,'id');
		$after = array_column($next['definitions']['gateways'],null,'id');
		foreach ($next['routes'] as $id=>$route) {
			if (($old['routes'][$id] ?? null) === $route) continue;
			$ref = $refs[$id];
			$left = $before[$ref] ?? [];
			$right = $after[$ref] ?? [];
			if (($left['role'] ?? null) === ($right['role'] ?? null) && ($left['address'] ?? null) === ($right['address'] ?? null)) {
				return false;
			}
		}
		return true;
	}

	public function apply(DOMDocument $doc,string $revision,string $area = 'all'): array {
		$opposite = self::opposite($area);
		$draft = StaticRouting::draft($doc);
		if (!hash_equals($draft['revision'],$revision)) throw new DomainException('The static routing draft changed.');
		$record = $this->receipt->read();
		$definitions = ['gateways'=>$draft['gateways'],'routes'=>$draft['routes']];
		if ($opposite !== null) $definitions[$opposite] = $record['active']['definitions'][$opposite];
		if ($area === 'routes') {
			StaticRouting::requireReferences($definitions);
			$plan = self::usedPlan($doc,$definitions);
			$gateways = $record['active']['gateways'];
			foreach (self::named($plan['gateways']) as $id=>$link) {
				if (($gateways[$id] ?? null) !== $link) throw new DomainException('Approve the changed named gateway binding from the gateways page first.');
			}
		} else {
			$plan = StaticRouting::plan($doc,$definitions);
			$gateways = self::named($plan['gateways']);
			$this->native->requireGateways($gateways);
		}
		$next = ['definitions'=>$definitions,'routes'=>$plan['routes'],'gateways'=>$gateways];
		if ($area === 'gateways' && !self::withinGatewayScope($record['active'],$next)) {
			throw new DomainException('An unchanged gateway binding drifted. Withdraw affected routes, reapprove the gateway binding, then restore the routes.');
		}
		return $this->commit($record,$next,$area);
	}

	public function rollback(DOMDocument $doc,string $activeDigest,string $area = 'all'): array {
		$record = $this->receipt->read();
		$view = self::view($record,$area);
		if (!hash_equals($view['active'],$activeDigest) || !$view['can_rollback']) throw new DomainException('There is no matching previous generation within this routing permission.');
		$next = $record['previous'];
		self::requireBindings($doc,$next);
		if ($area !== 'routes') {
			$actual = self::named(StaticRouting::gatewayBindings($doc,$next['definitions']));
			if ($actual !== $next['gateways']) throw new DomainException('The previous gateway binding changed.');
			$this->native->requireGateways($actual);
		}
		return $this->commit($record,$next,$area);
	}

	private static function named(array $bindings): array {
		return array_filter($bindings, static fn(string $id): bool => !DynamicGateway::builtinId($id), ARRAY_FILTER_USE_KEY);
	}

	/** A withdrawn route can be retired even if its now-unused saved gateway is off-line. */
	private static function usedPlan(DOMDocument $doc,array $definitions): array {
		$routes = array_values(array_filter($definitions['routes'],static fn(array $row): bool => $row['enabled']));
		$ids = array_fill_keys(array_column($routes,'gateway'),true);
		$gateways = array_values(array_filter($definitions['gateways'],static fn(array $row): bool => isset($ids[$row['id']])));
		return StaticRouting::plan($doc,['gateways'=>$gateways,'routes'=>$routes]);
	}

	private static function requireBindings(DOMDocument $doc,array $generation): void {
		if (self::usedPlan($doc,$generation['definitions'])['routes'] !== $generation['routes']) {
			throw new DomainException('The configured static route bindings differ from the confirmed network devices or gateways.');
		}
	}

	public function start(DOMDocument $doc): array {
		$record = $this->receipt->read();
		if ($record['active'] === StaticRouteReceipt::EMPTY && !$record['owned'] && $record['pending'] === null) return self::view($record,'all');
		$generation = $record['active'];
		$tunnel = array_filter($generation['routes'], static fn(array $r): bool => $r['device'] === 'tun_wg0');
		$scope = null;
		if ($tunnel) {
			try {
				$this->native->requireGateways($tunnel);
				$links = RoutingLinks::fromDocument($doc);
				foreach ($tunnel as $route) {
					if ($links->gateway(['address'=>$route['gateway'], 'role'=>$route['role']]) !== array_diff_key($route, ['destination'=>true])) {
						throw new DomainException('The approved tunnel gateway is unavailable.');
					}
				}
			} catch (DomainException|InvalidArgumentException) {
				// A disabled or unready Optional tunnel must not withhold an independent physical route on boot.
				$generation['routes'] = array_diff_key($generation['routes'], $tunnel);
				$generation['definitions']['routes'] = array_values(array_filter($generation['definitions']['routes'],
					static fn(array $r): bool => !isset($tunnel[$r['id']])));
				$scope = array_column($generation['routes'], 'destination');
			}
		}
		// Routes through a dynamic gateway follow the current lease or link; every other binding must be the confirmed one.
		$plan = self::usedPlan($doc, $generation['definitions'])['routes'];
		$references = array_column($generation['definitions']['routes'], 'gateway', 'id');
		$fixed = static fn(array $routes): array => array_filter($routes,
			static fn(string $id): bool => !DynamicGateway::builtinId($references[$id] ?? ''), ARRAY_FILTER_USE_KEY);
		if ($fixed($plan) !== $fixed($generation['routes'])) {
			throw new DomainException('The configured static route bindings differ from the confirmed network devices or gateways.');
		}
		$followed = $plan !== $generation['routes'];
		$generation['routes'] = $plan;
		if ($followed) $record['active']['routes'] = array_replace($tunnel, $plan);
		$previousBoot = $record['boot'];
		$this->recover($record);
		$this->reconcile($record, $generation['routes'], $scope);
		// A named gateway can be approved without any static destinations to replay.
		if ($followed) ksort($record['active']['routes'], SORT_STRING);
		if ($record['boot'] !== $previousBoot || $followed) $this->receipt->save($record);
		return self::view($record,'all');
	}
}
