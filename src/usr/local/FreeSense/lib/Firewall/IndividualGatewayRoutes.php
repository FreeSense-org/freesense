<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Gateways\DynamicGateway;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Gateways\GatewaySource;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Routing\StaticRouteReceipt;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\System\KernelBoot;
use InvalidArgumentException;
use RuntimeException;

/** Independently approved individual next hops and their current native usability. Group policy stays separate. */
final readonly class IndividualGatewayRoutes {
	private function __construct(public array $bindings, private array $readings) {}

	public static function choices(ConfigurationStore $store,DOMDocument $doc): array {
		$choices = [];
		foreach ((new GatewayMonitor($store))->targets($doc) as $id=>$target) {
			$link = $target['historyBinding'] ?? $target['unresolved'];
			if ($link !== null) $choices[$id] = ['name'=>$target['name'],'family'=>$target['family'] === 4 ? 'inet' : 'inet6','address'=>DynamicGateway::resolved($link) ? $link['gateway'] : 'dynamic'];
		}
		return $choices;
	}

	public static function observe(ConfigurationStore $store,DOMDocument $doc,int $now,array $ids,?GatewayMonitor $monitor = null,
		SnapshotCollector $collector = new SnapshotCollector(),GatewaySource $source = new GatewaySource(),Closure $boot = KernelBoot::current(...)): self {
		$monitor ??= new GatewayMonitor($store);
		$targets = $monitor->targets($doc);
		$restoring = false;
		if (array_filter($ids, static fn(string $id): bool => !DynamicGateway::builtinId($id))) {
			$record = (new StaticRouteReceipt($store->directory))->read();
			$restoring = $record['boot'] !== $boot();
			if (!$restoring && $record['pending'] !== null) throw new DomainException('Finish recovery of the pending static route operation first.');
		}
		$devices = $collector->collect()->devices;
		$samples = $monitor->groupInputs($doc,$now,true,awaiting: true);
		$bindings = $readings = [];
		foreach ($ids as $id) {
			$target = $targets[$id] ?? null;
			$link = $target['historyBinding'] ?? null;
			if ($link === null) {
				// A dynamic gateway whose interface has no lease or link yet (1.2: a gateway without an address).
				$link = $target['unresolved'] ?? throw new DomainException('Review the original gateway and its confirmed interface first.');
				$bindings[$id] = ['link'=>$link,'monitor_disabled'=>$target['disabled']];
				$readings[$id] = ['state'=>'unavailable','source'=>null];
				continue;
			}
			$unmonitored = $target['disabled'];
			$bindings[$id] = ['link'=>$link,'monitor_disabled'=>$unmonitored];
			$sample = $samples[$id] ?? [];
			// 1.2 routes to an unmonitored gateway and to one it takes no action on. A gateway the monitor has not reported
			// on is not known to be down either: its rules must not leave by the default route meanwhile.
			$regardless = !($target['force_down'] ?? false) && ($unmonitored || ($target['action_disable'] ?? false) || ($sample['health'] ?? '') === 'pending');
			$live = null;
			if (!$restoring || $target['default']) {
				try {
					$live = $source->resolve($link,$target['verify_default'],$devices);
				} catch (DomainException|InvalidArgumentException|RuntimeException) {
					// FreeBSD may return no on-link FIB entry after an address or peer disappears.
				}
			}
			if ($live === null) {
				$readings[$id] = $regardless && isset($devices[$link['device']]) && GatewaySource::acceptsSource($link,$link['primary'])
					? ['state'=>'ready','source'=>$link['primary']] : ['state'=>'unavailable','source'=>null];
				continue;
			}
			$ready = $regardless || (($sample['binding'] ?? null) === $live['key'] && ($unmonitored
				? ($sample['health'] ?? '') === 'unmonitored'
				: (($sample['source'] ?? null) === $live['source'] && in_array($sample['health'] ?? '', ['healthy','warning'],true))));
			$readings[$id] = $ready || !$unmonitored ? ['state'=>$ready ? 'ready' : 'down','source'=>$live['source']] : ['state'=>'unavailable','source'=>null];
		}
		return self::fromInput(['bindings'=>$bindings,'readings'=>$readings]);
	}

	public static function fromInput(mixed $input): self {
		if (!is_array($input) || array_keys($input) !== ['bindings','readings'] || !is_array($input['bindings']) || !$input['bindings']
			|| count($input['bindings']) > StaticRouting::MAX_GATEWAYS+2 || !is_array($input['readings']) || array_keys($input['bindings']) !== array_keys($input['readings'])) {
			throw new InvalidArgumentException('Invalid reviewed individual gateway inputs.');
		}
		StaticRouteReceipt::gatewayLinks($input['bindings']);
		$last = '';
		foreach ($input['bindings'] as $id=>$entry) {
			if (strcmp($id,$last) <= 0) throw new InvalidArgumentException('Unsorted individual gateway bindings.');
			$last = $id;
			$link = $entry['link'];
			$read = $input['readings'][$id];
			if (!is_array($read) || array_keys($read) !== ['state','source'] || !in_array($read['state'],['ready','down','unavailable'],true)
				|| ($read['state'] === 'unavailable' ? $read['source'] !== null : !is_string($read['source']) || !GatewaySource::acceptsSource($link,$read['source']))
				|| ($entry['monitor_disabled'] && $read['state'] === 'down')) throw new InvalidArgumentException('Invalid individual gateway source or state.');
		}
		return new self($input['bindings'],$input['readings']);
	}

	public function input(): array {
		return ['bindings'=>$this->bindings,'readings'=>$this->readings];
	}

	public function requireAssignments(DOMDocument $doc,bool $wan4Only = false): void {
		$links = null;
		foreach ($this->bindings as $id=>$entry) {
			$link = $entry['link'];
			if ($wan4Only && ($link['role'] !== 'wan' || IpLiteral::parse($link['gateway'])->version() !== 4)) continue;
			$links ??= RoutingLinks::fromDocument($doc);
			$row = $links->defaults[$id] ?? ['address'=>$link['gateway'],'role'=>$link['role']];
			if ((DynamicGateway::builtinId($id) && !isset($links->defaults[$id])) || !DynamicGateway::same($links->gateway($row),$link)) {
				throw new DomainException('The interface assignment or System default of an approved individual gateway changed.');
			}
		}
	}

	public function routeTo(string $id,RuleFamily $family,string $whenUnavailable): ?string {
		$link = $this->bindings[$id]['link'] ?? throw new InvalidArgumentException('Individual gateway approval is missing.');
		if (IpLiteral::parse($link['gateway'])->version() !== ($family === RuleFamily::Ipv4 ? 4 : 6)) throw new InvalidArgumentException(
			'Select an individual gateway from the rule family.');
		return match ($this->readings[$id]['state']) {
			'ready'=>' route-to ('.$link['device'].' '.GatewaySource::destination($link).')',
			default=>$whenUnavailable === 'skip' ? null : '',
		};
	}
}
