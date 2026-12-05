<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Routing\IpDefaultRoute;
use FreeSense\Network\Routing\RouteGateway;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRouteReceipt;
use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;
use Throwable;

/**
 * The one owner that points the system default route at the selected default gateway of System > Routing > Gateways
 * (`gateways/defaultgw4|6`): a confirmed named gateway, or the first active member of an approved gateway group. Automatic
 * leaves the route to its existing owners (WanAddress for IPv4, Ipv6Runtime for static IPv6), which add the WAN default
 * when there is none. A route this class installed is recorded, so switching back to Automatic restores the WAN default.
 * Caller holds the configuration lock (Apply gateways, the default selection save, boot and the gateway monitor refresh).
 */
final readonly class DefaultGatewayRoute {
	private string $file;

	/** @param Closure|null $groups fn(DOMDocument $doc, int $now): array GatewayGroupActivation::decisions */
	public function __construct(private ConfigurationStore $store, private Closure $command = CommandOutput::read(...),
		private NetworkFacts $facts = new SystemInfo(), private ?Closure $groups = null) {
		$this->file = $store->directory . '/default-gateway-route.json';
	}

	/**
	 * Pure: the wanted default route per selected family, `null` when the selection has no usable path now (the current route
	 * is kept). Automatic families are absent.
	 * @param array $confirmed the active generation of the static route receipt
	 * @param array<string,array> $decisions group decisions keyed by group id, each with `members` and `paths`
	 * @return array<int,?array{gateway:string,device:string,scoped:string,nonlocal?:true}>
	 */
	public static function targets(DOMDocument $doc, array $confirmed, array $decisions): array {
		$result = [];
		foreach (DefaultGatewaySelection::read($doc) as $key=>$name) {
			if ($name === '') continue;
			$family = array_search($key, DefaultGatewaySelection::KEYS, true);
			$result[$family] = self::named($name, $family, $confirmed) ?? self::group($doc, $name, $family, $decisions, $confirmed);
		}
		return $result;
	}

	private static function named(string $name, int $family, array $confirmed): ?array {
		foreach ($confirmed['definitions']['gateways'] ?? [] as $row) {
			if ($row['name'] !== $name) continue;
			$link = $confirmed['gateways'][$row['id']] ?? null;
			if (!$row['enabled'] || $link === null || !DynamicGateway::resolved($link) || IpLiteral::parse($link['gateway'])?->version() !== $family) return null;
			return self::path($link['gateway'], $link['device'], ($link['nonlocal'] ?? false) === true);
		}
		return null;
	}

	private static function group(DOMDocument $doc, string $name, int $family, array $decisions, array $confirmed): ?array {
		foreach (GatewayGroups::entries($doc) as $id=>$group) {
			if ($group->name !== $name) continue;
			$decision = $decisions[$id] ?? null;
			foreach ($decision['members'] ?? [] as $member) {
				$path = $decision['paths'][$member] ?? null;
				if ($path === null || !DynamicGateway::resolved($path)) continue;
				$address = explode('%', $path['gateway'], 2)[0];
				if (IpLiteral::parse($address)?->version() === $family) return self::path($address, $path['device'], ($confirmed['gateways'][$member]['nonlocal'] ?? false) === true);
			}
			return null;
		}
		return null;
	}

	private static function path(string $gateway, string $device, bool $nonlocal = false): array {
		return ['gateway'=>$gateway, 'device'=>$device, 'scoped'=>str_starts_with($gateway, 'fe80:') ? "$gateway%$device" : $gateway]
			+ ($nonlocal ? ['nonlocal'=>true] : []);
	}

	/**
	 * Bring the default routes in line with the saved selection and verify them by reading the table back.
	 * @return array<int,string> per family: automatic, unchanged, changed, restored, unavailable or failed
	 */
	public function reconcile(DOMDocument $doc, int $now): array {
		$selection = DefaultGatewaySelection::read($doc);
		$owned = $this->owned();
		$status = [];
		$wanted = [];
		try {
			$decisions = [];
			if (array_any($selection, static fn(string $name): bool => $name !== '')
				&& array_any(GatewayGroups::entries($doc), static fn(GatewayGroup $group): bool => in_array($group->name, $selection, true))) {
				$decisions = ($this->groups ?? fn(DOMDocument $d, int $t): array => (new GatewayGroupActivation($this->store))->decisions($d, $t))($doc, $now)['groups'] ?? [];
			}
			$wanted = self::targets($doc, (new StaticRouteReceipt($this->store->directory))->read()['active'], $decisions);
		} catch (Throwable) {
			// An unreadable selection or receipt leaves every route as it is.
			return [4=>'failed', 6=>'failed'];
		}
		foreach (DefaultGatewaySelection::KEYS as $family=>$key) {
			$table = new IpDefaultRoute($this->command, $family, $this->facts);
			try {
				if ($selection[$key] === '') {
					$status[$family] = $this->restore($doc, $table, $family, $owned);
					continue;
				}
				$target = $wanted[$family] ?? null;
				if ($target === null) {
					$status[$family] = 'unavailable';
					continue;
				}
				$status[$family] = $this->point($table, $target, $family, $owned);
			} catch (RuntimeException|\DomainException|\InvalidArgumentException) {
				$status[$family] = 'failed';
			}
		}
		$this->save($owned);
		return $status;
	}

	private function point(IpDefaultRoute $table, array $target, int $family, array &$owned): string {
		$expected = ['gateway'=>$target['gateway'], 'device'=>$target['device']];
		if (($target['nonlocal'] ?? false) === true) {
			$table->addHostRoute($target['scoped'], $target['device']);
		}
		$current = $table->current();
		if ($current === $expected) {
			if (isset($owned[$family])) $owned[$family] = $expected;
			return 'unchanged';
		}
		if (!$table->replace($target['scoped'], $target['device'], $current !== null) || $table->current() !== $expected) {
			throw new RuntimeException('The default route could not be confirmed.');
		}
		$owned[$family] = $expected;
		return 'changed';
	}

	/** Automatic: hand a route this class installed back to the WAN default; any other route stays with its owner. */
	private function restore(DOMDocument $doc, IpDefaultRoute $table, int $family, array &$owned): string {
		if (!isset($owned[$family])) return 'automatic';
		$builtin = RoutingLinks::fromDocument($doc)->defaults['wan' . $family] ?? null;
		if ($table->current() !== $owned[$family] || $builtin === null) {
			// Another owner changed the route meanwhile, or there is no WAN default to return to: forget it.
			unset($owned[$family]);
			return 'automatic';
		}
		if (!RouteGateway::validAddress($builtin['address'])) {
			// A DHCP or PPP gateway with no current lease or peer retains its name only.
			return 'unavailable';
		}
		$device = InterfaceBinding::forRole($doc, 'wan')->device;
		$target = self::path($builtin['address'], $device, ($family === 4 && (RoutingLinks::fromDocument($doc)->links['wan'][4]['prefix'] ?? 0) === 32));
		if (isset($target['nonlocal'])) {
			$table->addHostRoute($target['scoped'], $device);
		}
		if (!$table->replace($target['scoped'], $device, true) || $table->current() !== ['gateway'=>$target['gateway'], 'device'=>$device]) {
			// The record stays, so the next reconcile tries again.
			throw new RuntimeException('The WAN default route could not be restored.');
		}
		unset($owned[$family]);
		return 'restored';
	}

	private function owned(): array {
		try {
			$data = PrivateFile::read($this->file, 4096);
			$owned = $data === null ? [] : json_decode($data, true, 4, JSON_THROW_ON_ERROR);
		} catch (Throwable) {
			return [];
		}
		$result = [];
		foreach (is_array($owned) ? $owned : [] as $family=>$route) {
			if (in_array((int)$family, [4, 6], true) && is_array($route) && is_string($route['gateway'] ?? null) && is_string($route['device'] ?? null)
				&& RouteGateway::validAddress($route['gateway']) && InterfaceBinding::validDevice($route['device'])) {
				$result[(int)$family] = ['gateway'=>$route['gateway'], 'device'=>$route['device']];
			}
		}
		return $result;
	}

	private function save(array $owned): void {
		if ($owned === $this->owned()) return;
		if ($owned === []) {
			if (is_file($this->file)) @unlink($this->file);
			return;
		}
		PrivateFile::replace($this->file, json_encode($owned, JSON_THROW_ON_ERROR));
	}
}
