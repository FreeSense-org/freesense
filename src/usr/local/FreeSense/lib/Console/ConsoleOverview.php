<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Console;

use Closure;
use DOMXPath;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;
use Throwable;

/* Collect one local snapshot per refresh, even if an appliance service is unavailable. */
final readonly class ConsoleOverview {
	public string $firmware;

	public function __construct(
		private ConfigurationStore $store,
		private SnapshotCollector $network,
		private Closure $provisioning,
		?string $architecture = null,
		/** Returns the firewall line, for example FirewallRecovery::summary(). */
		private ?Closure $firewall = null,
		private SystemFacts $facts = new SystemInfo(),
		private NetworkFacts $routes = new SystemInfo(),
		private ConsoleText $text = new ConsoleText(),
	) {
		// The loader remains fixed for this console session. The arm64 kernel has no x86 bootmethod sysctl.
		if (in_array($architecture ?? php_uname('m'), ['arm64', 'aarch64'], true)) {
			$version = trim((string)$this->facts->kenvOrNull('efi-version'));
			$this->firmware = preg_match('/\A[1-9][0-9]{0,4}\.[0-9]{1,5}\z/', $version) ? 'UEFI' : 'unknown';
		} else {
			$method = trim((string)$this->facts->sysctlOrNull('machdep.bootmethod'));
			$this->firmware = in_array($method, ['UEFI', 'BIOS'], true) ? $method : 'unknown';
		}
	}

	public function snapshot(): array {
		$assignments = [];
		try {
			$config = new DOMXPath($this->store->document());
			foreach ($config->query('/freesense/interfaces/*') as $node) {
				$name = $config->evaluate('string(device)', $node) ?: $config->evaluate('string(if)', $node);
				$assignments[$name] = strtoupper($node->nodeName);
			}
			$configuration = $this->text->t('Loaded');
		} catch (Throwable) {
			$configuration = $this->text->t('Needs attention');
		}
		$interfaces = [];
		foreach ($this->network->collect()->devices as $name => $network) {
			if (!isset($assignments[$name]) && in_array('LOOPBACK', $network['flags'], true)) {
				continue;
			}
			$addresses = [];
			foreach ([...$network['inet'], ...$network['inet6']] as $address) {
				$addresses[] = $address['address'] . ($address['prefix'] === null ? '' : '/' . $address['prefix']);
			}
			$interfaces[] = [
				'role' => $assignments[$name] ?? '-', 'device' => $name,
				'link' => $network['status'] ?? (in_array('UP', $network['flags'], true) ? 'up' : 'down'),
				'addresses' => $addresses, 'mac' => $network['mac'] ?? '-', 'mtu' => $network['mtu'],
			];
			unset($assignments[$name]);
		}
		foreach ($assignments as $name => $role) {
			$interfaces[] = ['role' => $role, 'device' => $name, 'link' => 'missing', 'addresses' => [], 'mac' => '-', 'mtu' => '-'];
		}
		$routes = [];
		foreach (['inet' => 'IPv4', 'inet6' => 'IPv6'] as $family => $label) {
			try {
				$table = $this->routes->routes($family);
			} catch (RuntimeException) {
				continue;
			}
			foreach ($table as $route) {
				if (($route['prefix'] ?? null) === 0 && in_array('U', $route['flags'] ?? [], true) && is_string($route['gateway'] ?? null)
					&& filter_var($route['gateway'], FILTER_VALIDATE_IP) !== false) {
					$routes[] = $label . ' ' . $route['gateway'];
					break;
				}
			}
		}
		$uptime = $this->text->t('unknown');
		try {
			$booted = $this->facts->uptime()['boot'];
		} catch (\RuntimeException) {
			$booted = null;
		}
		if ($booted !== null) {
			$minutes = max(0, intdiv(time() - $booted, 60));
			$uptime = $this->text->t('{days}d {hours}h {minutes}m', ['days' => intdiv($minutes, 1440), 'hours' => intdiv($minutes % 1440, 60), 'minutes' => $minutes % 60]);
		}
		try {
			$fleet = ($this->provisioning)();
			$fleet = is_string($fleet) && str_contains($fleet, 'Fleet') ? $this->text->message($fleet) : null;
		} catch (Throwable) {
			$fleet = $this->text->t('Fleet provisioning needs attention.');
		}
		try {
			$administrator = \FreeSense\Auth\Accounts\AdministratorAccount::state($this->store->document());
		} catch (Throwable) {
			$administrator = 'unknown';
		}
		$unknown = $this->text->t('unknown');
		try {
			$firewall = $this->firewall === null ? null : ($this->firewall)();
		} catch (Throwable) {
			$firewall = $this->text->t('Firewall state unavailable');
		}
		return ['hostname' => gethostname() ?: $unknown, 'uptime' => $uptime, 'configuration' => $configuration, 'firewall' => $firewall,
			'firmware' => $this->firmware, 'administrator' => $administrator,
			'gateways' => $routes, 'interfaces' => $interfaces,
			'fleet' => $fleet];
	}
}
