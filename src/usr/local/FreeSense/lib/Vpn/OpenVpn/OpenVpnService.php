<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Gateways\GatewayMonitor;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;
use RuntimeException;
use Throwable;

/**
 * Reconcile the running OpenVPN instances with the saved configuration (the pinned openvpn_resync_all() and
 * openvpn_resync_csc_all()): write each enabled instance's files, restart it when its files changed or it is not running,
 * retire disabled and deleted instances, and rewrite the client specific override files. One instance's failure does
 * not stop the others; it is reported.
 */
final readonly class OpenVpnService {
	public function __construct(private InstanceSupervisor $supervisor = new InstanceSupervisor(), private InstanceFiles $files = new InstanceFiles(),
		private ContextResolver $resolver = new ContextResolver(), private SnapshotCollector $snapshots = new SnapshotCollector(),
		private OverrideWriter $overrides = new OverrideWriter(), private string $base = InstanceContext::BASE,
		private ClientSessions $sessions = new ClientSessions()) {}

	/** The service with the gateway monitor's health, so a gateway group listen interface follows its current member. */
	public static function forStore(ConfigurationStore $store): self {
		$health = static function (DOMDocument $doc) use ($store): array {
			try {
				return (new GatewayMonitor($store))->groupInputs($doc, time());
			} catch (Throwable) {
				return [];
			}
		};
		return new self(resolver: new ContextResolver(gatewayHealth: $health));
	}

	/**
	 * After a gateway health change (GatewayMonitorWorker): reconfigure the instances that listen on a gateway group; an
	 * instance whose member did not change keeps its files and keeps running (the pinned openvpn_resync_gwgroup()).
	 * @return list<string> the instances looked at
	 */
	public function followGatewayGroups(DOMDocument $document, array $observed): array {
		$done = [];
		$section = new OpenVpnSection($document);
		foreach ([...$section->entries('server'), ...$section->entries('client')] as $entry) {
			if ($entry->disabled() || !GatewayGroupListen::isGroup($document, $entry->value('interface'))) {
				continue;
			}
			// Only a changed member reconfigures the instance (the pinned "interface" file comparison).
			$member = json_encode(GatewayGroupListen::resolve($document, $entry->value('interface'), $observed), JSON_THROW_ON_ERROR);
			$file = InstanceSupervisor::STATE . '/' . $entry->instance() . '.member';
			if (is_file($file) && file_get_contents($file) === $member) {
				continue;
			}
			$this->apply($document, $entry->instance());
			if (is_dir(InstanceSupervisor::STATE)) {
				file_put_contents($file, $member);
			}
			$done[] = $entry->instance();
		}
		return $done;
	}

	/** Whether any enabled instance listens on a gateway group (a cheap check for the gateway monitor). */
	public static function usesGatewayGroups(DOMDocument $document): bool {
		$section = new OpenVpnSection($document);
		foreach ([...$section->entries('server'), ...$section->entries('client')] as $entry) {
			if (!$entry->disabled() && GatewayGroupListen::isGroup($document, $entry->value('interface'))) {
				return true;
			}
		}
		return false;
	}

	/**
	 * @param ?string $only reconcile only this instance (serverN or clientN), still rewriting the override files
	 * @return array{instances:array<string,array{state:string,pid:?int,error?:string}>}
	 */
	public function apply(DOMDocument $document, ?string $only = null, bool $force = false): array {
		$section = new OpenVpnSection($document);
		$interfaces = $this->snapshots->collect();
		$wanted = [];
		$report = [];
		$servers = $section->entries('server');
		foreach ([...$servers, ...$section->entries('client')] as $entry) {
			if ($entry->vpnid() < 1) {
				continue;
			}
			$instance = $entry->instance();
			if ($entry->disabled()) {
				continue;
			}
			$wanted[$instance] = $entry;
			if ($only !== null && $only !== $instance) {
				continue;
			}
			// A client bound to a CARP address runs on the master only (pinned openvpn_restart()).
			if ($entry->kind === 'client' && (new \FreeSense\Network\VirtualIp\CarpStatus())->standby($document, $entry->value('interface'))) {
				$this->supervisor->stop($instance);
				$report[$instance] = ['state' => 'stopped', 'pid' => null, 'error' => 'CARP backup: the client runs on the master.'];
				continue;
			}
			try {
				$context = $this->resolver->resolve($entry, $document, $interfaces);
				if ($context->dhFile !== null) {
					$this->dhParameters($context->dhFile, $entry->value('dh_length'));
				}
				$changed = $this->files->install($instance, $this->files->plan($entry, $document, $context), $entry->isTlsServer());
				$pid = $this->supervisor->pid($instance);
				if ($changed || $force || $pid === null) {
					$pid = $this->supervisor->restart($entry);
					if ($entry->kind === 'server') {
						$this->sessions->clear($instance);
					}
				}
				$report[$instance] = ['state' => 'running', 'pid' => $pid];
			} catch (Throwable $failure) {
				$report[$instance] = ['state' => 'failed', 'pid' => null, 'error' => $failure instanceof RuntimeException || $failure instanceof \InvalidArgumentException
					? $failure->getMessage() : 'The OpenVPN instance could not be started.'];
			}
		}
		foreach ($this->stale($wanted) as $instance) {
			if ($only !== null && $only !== $instance) {
				continue;
			}
			$this->supervisor->retire($instance, (str_starts_with($instance, 'server') ? 'ovpns' : 'ovpnc') . substr($instance, 6));
			$this->files->remove($instance);
			$report[$instance] = ['state' => 'stopped', 'pid' => null];
		}
		$this->applyOverrides($section, $servers);
		return ['instances' => $report];
	}

	/** Stop every instance (rc shutdown). The files and devices stay. */
	public function stopAll(): void {
		foreach ($this->supervisor->known() as $instance) {
			$this->supervisor->stop($instance);
		}
	}

	/** @param list<OpenVpnEntry> $servers */
	public function applyOverrides(OpenVpnSection $section, array $servers): void {
		$byServer = [];
		foreach ($servers as $server) {
			if (!$server->disabled() && $server->isTlsServer()) {
				$byServer[$server->vpnid()] = [];
			}
		}
		foreach ($section->entries('csc') as $csc) {
			$name = OverrideWriter::fileName($csc->value('common_name'));
			foreach ($name === null ? [] : $this->overrides->render($csc, $servers) as $vpnid => $text) {
				$byServer[$vpnid][$name] = $text;
			}
		}
		foreach ($byServer as $vpnid => $files) {
			$this->files->installOverrides($vpnid, $files);
		}
	}

	/** @param array<string,OpenVpnEntry> $wanted @return list<string> */
	private function stale(array $wanted): array {
		$known = $this->supervisor->known();
		foreach (glob($this->base . '/*', GLOB_ONLYDIR) ?: [] as $directory) {
			if (preg_match('/\A(?:server|client)[1-9][0-9]{0,4}\z/', basename($directory)) === 1) {
				$known[] = basename($directory);
			}
		}
		return array_values(array_diff(array_unique($known), array_keys($wanted)));
	}

	/** The RFC 7919 group of the selected length, made once with openssl (the pinned /etc/dh-parameters.N files). */
	private function dhParameters(string $file, string $bits): void {
		if (is_file($file) && filesize($file) > 0) {
			return;
		}
		if (!is_dir($this->base) && !mkdir($this->base, 0755) && !is_dir($this->base)) {
			throw new RuntimeException('Cannot create the OpenVPN directory.');
		}
		$result = CommandOutput::read(['/usr/bin/openssl', 'genpkey', '-genparam', '-algorithm', 'DH', '-pkeyopt', 'group:ffdhe' . $bits], 65536);
		if ($result->exitCode !== 0 || !str_contains($result->stdout, 'PARAMETERS-----') || file_put_contents($file, $result->stdout) === false) {
			throw new RuntimeException('Cannot prepare the DH parameters.');
		}
		chmod($file, 0644);
	}
}
