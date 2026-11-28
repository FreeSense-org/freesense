<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\PolicyActivation;
use RuntimeException;
use Throwable;

/** Own only children launched in this process. Validate the confirmed tuple again on every refresh. */
final class GatewayMonitorWorker {
	private array $children = [];
	private array $sources = [];
	private array $routes = [];
	private GatewayMonitor $monitor;
	private GatewayMonitorRoute $route;
	private DefaultGatewayRoute $defaultRoute;
	private GatewayDownStates $downStates;

	public function __construct(private readonly ConfigurationStore $store, private readonly string $directory = GatewayMonitor::DIRECTORY,
		private readonly string $binary = '/usr/local/bin/dpinger', ?DefaultGatewayRoute $defaultRoute = null, ?GatewayDownStates $downStates = null) {
		$this->monitor = new GatewayMonitor($store, $directory);
		$this->route = new GatewayMonitorRoute();
		$this->defaultRoute = $defaultRoute ?? new DefaultGatewayRoute($store);
		$this->downStates = $downStates ?? new GatewayDownStates();
	}

	/**
	 * After each refresh, under the configuration lock: the default route follows the selected default gateway (a group
	 * fails over to its next member), then the states of gateways that went down are killed as configured.
	 * @return array{default_route:array<int,string>,states:array{flush:bool,kill:list<string>}}
	 */
	public function followHealth(DOMDocument $doc, int $now): array {
		$routes = $this->defaultRoute->reconcile($doc, $now);
		$states = $this->downStates->observe($this->monitor->targets($doc), $this->monitor->groupInputs($doc, $now));
		return ['default_route'=>$routes, 'states'=>$states];
	}

	private function followHealthLocked(): void {
		try {
			$result = $this->store->withLockedDocument(fn(DOMDocument $doc): array => $this->followHealth($doc, time()));
		} catch (Throwable) {
			return;
		}
		foreach ($result['default_route'] as $family=>$status) {
			if (in_array($status, ['changed', 'restored'], true)) syslog(LOG_NOTICE, "FreeSense switched the IPv$family default route ($status).");
		}
		if ($result['states']['flush']) syslog(LOG_NOTICE, 'FreeSense flushed all states after a gateway went down.');
		// OpenVPN instances that listen on a gateway group move to its new member (pinned openvpn_resync_gwgroup()).
		try {
			$this->store->withLockedDocument(function (DOMDocument $doc): void {
				if (\FreeSense\Vpn\OpenVpn\OpenVpnService::usesGatewayGroups($doc)) {
					$moved = \FreeSense\Vpn\OpenVpn\OpenVpnService::forStore($this->store)->followGatewayGroups($doc, $this->monitor->groupInputs($doc, time()));
					foreach ($moved as $instance) syslog(LOG_NOTICE, "FreeSense reconfigured OpenVPN $instance for its gateway group member.");
				}
			});
		} catch (Throwable) {
			syslog(LOG_WARNING, 'FreeSense could not move an OpenVPN instance to its gateway group member.');
		}
		foreach ($result['states']['kill'] as $gateway) syslog(LOG_NOTICE, "FreeSense killed the states of down gateway $gateway.");
	}

	private function sources(): array {
		$targets = $this->store->withLockedDocument($this->monitor->targets(...));
		$wanted = array_filter($targets, static fn(array $t): bool => $t['binding'] !== null);
		if (!$wanted) return [];
		$devices = (new SnapshotCollector())->collect()->devices;
		$source = new GatewaySource();
		$sources = [];
		foreach ($wanted as $id=>$target) {
			$link = $target['binding'];
			try {
				$sources[$id] = $source->resolve($link,$target['verify_default'],$devices) + ['settings'=>$target['settings'],'route'=>null];
				if ($target['monitor'] !== $link['gateway']) {
					$monitor = $target['monitor'];
					$sources[$id]['destination'] = str_starts_with($monitor,'fe80:') ? $monitor.'%'.$link['device'] : $monitor;
					if ($target['host_route'] && !GatewayMonitorRoute::onLink($link,$monitor)) {
						$sources[$id]['route'] = ['monitor'=>$monitor,'gateway'=>GatewaySource::destination($link),'device'=>$link['device']];
					}
				}
			} catch (\DomainException|\InvalidArgumentException|RuntimeException) {
				// This link is no longer eligible. Other approved interfaces continue independently.
			}
		}
		return $sources;
	}

	public function refresh(): void {
		try {
			$this->sources = $this->sources();
		} catch (Throwable) {
			$this->sources = [];
		}
		foreach ($this->children as $id=>$child) {
			$wanted = $this->sources[$id] ?? null;
			if ($wanted === null || $wanted['key'] !== $child->key || $wanted['source'] !== $child->source
				|| $wanted['destination'] !== $child->destination || $wanted['settings'] !== $child->settings
				|| ($wanted['route']['monitor'] ?? null) !== ($this->routes[$id] ?? null)) $this->remove($id);
		}
		foreach ($this->sources as $id=>$wanted) {
			if (isset($this->children[$id])) continue;
			try {
				if ($wanted['route'] !== null) {
					$this->route->add($wanted['route']['monitor'],$wanted['route']['gateway'],$wanted['route']['device']);
					$this->routes[$id] = $wanted['route']['monitor'];
				}
				$this->children[$id] = new GatewayEcho($id,$wanted['source'],$wanted['key'],$wanted['destination'],$this->directory,$this->binary,$wanted['settings']);
			} catch (RuntimeException) {
				// A failing native probe has no sample and can retry on the next refresh.
				$this->dropRoute($id);
			}
		}
	}

	private function remove(string $id): void {
		$this->children[$id]->stop();
		unset($this->children[$id]);
		$this->dropRoute($id);
	}

	private function dropRoute(string $id): void {
		if (!isset($this->routes[$id])) return;
		$this->route->remove($this->routes[$id]);
		unset($this->routes[$id]);
	}

	/** Atomic, volatile heartbeat. Frequent telemetry does not need a durable configuration journal. */
	public function sample(): void {
		$entries = [];
		foreach ($this->children as $id=>$child) {
			try {
				$entries[$id] = $child->poll() + ['source'=>$child->source];
			} catch (RuntimeException) {
				$this->remove($id);
			}
		}
		$file = $this->directory . '/sample.json';
		if (!$entries) {
			if (is_file($file) && !unlink($file)) throw new RuntimeException('Cannot retire gateway measurements.');
			return;
		}
		$data = json_encode(['at'=>time(),'entries'=>$entries],JSON_THROW_ON_ERROR);
		$temp = tempnam($this->directory, '.samples-');
		if ($temp === false) throw new RuntimeException('Cannot stage the gateway measurements.');
		try {
			if (dirname($temp) !== $this->directory || !chmod($temp,0600) || file_put_contents($temp,$data) !== strlen($data)
				|| !rename($temp,$file)) throw new RuntimeException('Cannot publish the gateway measurements.');
		} finally {
			if (is_file($temp)) unlink($temp);
		}
	}

	public function run(): void {
		$lock = fopen($this->directory . '/watch.lock', 'ce');
		if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) throw new RuntimeException('Another gateway observer owns the probes.');
		try {
			$firewall = PolicyActivation::forStore($this->store);
			$lastError = null;
			$refresh = 0;
			while (true) {
				$refreshDue = hrtime(true) >= $refresh;
				if ($refreshDue) {
					$this->refresh();
					$refresh = hrtime(true) + 4000000000;
				}
				$this->sample();
				if ($refreshDue) {
					try {
						$firewall->reconcileGateways();
						$lastError = null;
					} catch (\DomainException|\InvalidArgumentException|\RuntimeException|\JsonException $error) {
						// A foreign or pending PF generation must not interrupt independently owned probes.
						if ($lastError !== $error::class) syslog(LOG_WARNING,'FreeSense gateway policy requires firewall review or recovery.');
						$lastError = $error::class;
					}
					$this->followHealthLocked();
					// IPsec phase 1 entries on a gateway group follow its live member (1.2 rc.ipsec on gateway events).
					try {
						$note = (new \FreeSense\Vpn\Ipsec\IpsecFailover($this->store))->follow(time());
						if ($note !== null) syslog(LOG_NOTICE, $note);
					} catch (\Throwable) {
						// IPsec reconfiguration never interrupts the gateway probes.
					}
				}
				sleep(1);
			}
		} finally {
			foreach (array_keys($this->children) as $id) $this->remove($id);
			fclose($lock);
		}
	}
}
