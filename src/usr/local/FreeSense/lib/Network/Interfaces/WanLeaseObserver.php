<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\Routing\IpForwarding;
use FreeSense\Network\Routing\Ipv4Router;
use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Automatic\WanAddressStates;
use FreeSense\System\CommandOutput;
use FreeSense\System\Networking\NetworkingSettings;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\ProcessLookup;
use RuntimeException;
use Throwable;

/* The FreeBSD daemon supervisor holds the pidfile locks until an explicit stop. */
final readonly class WanLeaseObserver {
	private const string PROGRAM = '/usr/local/sbin/freesense-routing';
	private const string SERVICE = '/usr/local/etc/rc.d/freesense_routing';

	public function __construct(private string $directory, private ProcessFacts $facts = new SystemInfo()) {}

	public function arm(): bool {
		return $this->exclusive(function (): bool {
			$store = new ConfigurationStore($this->directory);
			$wan = $store->withLockedDocument(WanAddress::validatedSettings(...));
			if ($wan === null || $wan[1] !== 'dhcp' || !$this->allowed()) {
				$this->disarm();
				if ($wan !== null && $wan[1] === 'dhcp') {
					throw new RuntimeException('The rc configuration does not grant routing ownership.');
				}
				return false;
			}
			if ($this->pid('supervisor') !== null && !$this->workerMatches($wan[0])) {
				$this->disarm();
			}
			if ($this->held()) {
				unlink($this->file('hold'));
			}
			if ($this->pid('supervisor') !== null && $this->workerMatches($wan[0])) {
				return true;
			}
			$start = CommandOutput::read(['/usr/sbin/daemon', '-f', '-r', '-R', '2', '-t', 'freesense-routing',
				'-P', $this->file('supervisor'), '-p', $this->file('child'), '/usr/local/bin/php', self::PROGRAM, 'observe', $wan[0]]);
			for ($i = 0; $start->exitCode === 0 && $i < 40; ++$i) {
				if ($this->workerMatches($wan[0])) {
					return true;
				}
				usleep(50000);
			}
			$this->disarm();
			throw new RuntimeException('Cannot establish the DHCP routing observer.');
		});
	}

	public function supervises(string $device): bool {
		return !$this->held() && $this->pid('supervisor') !== null && $this->workerMatches($device) && $this->allowed();
	}

	private function workerMatches(string $device): bool {
		$pid = $this->pid('child');
		if ($pid === null) {
			return false;
		}
		return ((new ProcessLookup($this->facts))->process($pid)['args'] ?? null) === ['/usr/local/bin/php', self::PROGRAM, 'observe', $device];
	}

	public function watch(string $device, Ipv4Router $router, IpForwarding $switch): void {
		if (!InterfaceBinding::validDevice($device) || $this->pid('child') !== getmypid() || $this->pid('supervisor') === null) {
			throw new RuntimeException('The configured routing supervisor must start this observer.');
		}
		try {
			$last = null;
			$address = null;
			while ($this->pid('supervisor') !== null) {
				$lease = null;
				try {
					$lease = $router->observeDhcp($device, fn(): bool => !$this->held() && $this->allowed());
					$address = self::afterAddressChange($this->directory, $address, $lease->address);
					$message = 'The managed DHCP uplink and confirmed forwarding are ready.';
				} catch (Throwable) {
					$message = 'Forwarding suspended until routing ownership, the active firewall and the WAN lease are confirmed.';
				}
				if ($last !== $message) {
					syslog(LOG_NOTICE, $message);
					$last = $message;
				}
				sleep($lease === null ? 5 : max(0, min(5, $lease->expiresAt - time())));
			}
		} finally {
			try {
				$this->withdraw();
			} finally {
				$switch->set(false);
			}
		}
	}

	/**
	 * After the rules and routes follow a new lease address, kill the states of the former address, or every state when
	 * System > Advanced > Networking "Reset All States" is set (the pinned rc.newwanip). A failure is logged, never fatal.
	 * @param ?Closure(string,int):void $log receives the line and the syslog priority
	 */
	public static function afterAddressChange(string $directory, ?string $before, string $after, ?WanAddressStates $states = null,
		?Closure $log = null, ?Closure $tunnels = null): string {
		$log ??= static function (string $line, int $priority): void {
			syslog($priority, $line);
		};
		if ($before !== null && $before !== $after) {
			try {
				$killAll = NetworkingSettings::fromDocument((new ConfigurationStore($directory))->document())->flag('ip_change_kill_states');
				$line = WanAddressStates::message(($states ?? new WanAddressStates())->afterChange($before, $after, $killAll), $before);
				if ($line !== null) {
					$log($line, LOG_NOTICE);
				}
			} catch (Throwable) {
				$log('The firewall states of the former WAN address could not be reset.', LOG_WARNING);
			}
		}
		if ($before !== $after) {
			// Dynamic DNS clients and the DNS Forwarder's learned name servers follow the lease (1.2 rc.newwanip).
			self::refreshNameServices();
			// Static routes through the DHCP gateway follow the lease.
			try {
				if ((new \DOMXPath((new ConfigurationStore($directory))->document()))->query('/freesense/static_routing/route[gateway="wan4"]')->length > 0
					&& CommandOutput::read(['/usr/local/sbin/freesense-static-routes', 'start'])->exitCode !== 0) {
					$log('The static routes of the DHCP gateway could not be applied.', LOG_WARNING);
				}
			} catch (Throwable) {
				$log('The static routes of the DHCP gateway could not be applied.', LOG_WARNING);
			}
			// 6rd/6to4 ride on the WAN IPv4 address (1.2 rc.newwanip reconfigured them): a new or first lease re-applies the
			// tunnels; StfTunnel leaves an unchanged one alone.
			try {
				($tunnels ?? self::reapplyTunnels(...))($directory);
			} catch (Throwable) {
				$log('The 6rd/6to4 tunnel could not follow the new WAN address.', LOG_WARNING);
			}
		}
		return $after;
	}

	/** Started detached: a Dynamic DNS provider may take minutes to answer. Their minute checks catch what is missed here. */
	private static function refreshNameServices(): void {
		foreach (['/usr/local/sbin/freesense-dynamic-dns' => 'watch', '/usr/local/sbin/freesense-dns-forwarder' => 'apply'] as $program => $verb) {
			try {
				if (is_executable($program)) {
					CommandOutput::read(\FreeSense\System\SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-f', $program, $verb]), 512);
				}
			} catch (Throwable) {
				syslog(LOG_WARNING, 'A name service could not follow the new WAN address.');
			}
		}
	}

	/** Re-apply the saved 6rd/6to4 tunnels against the current WAN address (no work without a 6rd/6to4 interface). */
	public static function reapplyTunnels(string $directory): void {
		$store = new ConfigurationStore($directory);
		$doc = $store->document();
		$tunnel = new StfTunnel();
		if (StfTunnel::fromDocument($doc) === [] && $tunnel->states() === []) {
			return;
		}
		foreach ($store->withLockedDocument(static fn(DOMDocument $locked): array => $tunnel->apply($locked,
			DefaultGatewaySelection::read($locked)['defaultgw6'])) as $role => $result) {
			syslog($result === 'up' ? LOG_NOTICE : LOG_WARNING, $result === 'up' ? "6rd/6to4 tunnel of $role follows the WAN address."
				: "6rd/6to4 tunnel of $role is not up: $result");
		}
	}

	public function stop(IpForwarding $switch): void {
		try {
			$this->exclusive($this->disarm(...));
		} finally {
			$switch->set(false);
		}
	}

	private function held(): bool {
		$file = $this->file('hold');
		clearstatcache(true, $file);
		return file_exists($file) || is_link($file);
	}

	private function disarm(): void {
		try {
			if (!$this->held()) {
				PrivateFile::replace($this->file('hold'), "disarmed\n");
			}
			$this->stopProcess();
		} finally {
			$this->withdraw();
		}
	}

	private function withdraw(): void {
		if (file_exists($this->directory . '/firewall-generations.json')) {
			PolicyActivation::forStore(new ConfigurationStore($this->directory))->reconcileDhcp(withdraw: true);
		}
	}

	private function exclusive(Closure $operation): mixed {
		$lock = fopen($this->file('control'), 'ce');
		if ($lock === false) {
			throw new RuntimeException('Cannot open the routing service lock.');
		}
		try {
			if (!flock($lock, LOCK_EX)) {
				throw new RuntimeException('Cannot lock routing service state.');
			}
			return $operation();
		} finally {
			fclose($lock);
		}
	}

	private function stopProcess(): void {
		$pid = $this->pid('supervisor');
		if ($pid === null) {
			return;
		}
		CommandOutput::read(['/bin/pkill', '-TERM', '-L', '-F', $this->file('supervisor'), '-f', '^daemon: freesense-routing(\[|$)']);
		for ($i = 0; $i < 50; ++$i) {
			if ($this->pid('supervisor') === null && $this->pid('child') === null) {
				return;
			}
			usleep(50000);
		}
		throw new RuntimeException('Could not confirm the DHCP routing observer stopped.');
	}

	private function allowed(): bool {
		return CommandOutput::read(['/bin/sh', self::SERVICE, 'owner'])->exitCode === 0;
	}

	private function file(string $kind): string {
		return '/var/run/freesense-routing-' . $kind . match ($kind) { 'control' => '.lock', 'hold' => '.flag', default => '.pid' };
	}

	private function pid(string $kind): ?int {
		$file = $this->file($kind);
		clearstatcache(true, $file);
		if (!file_exists($file)) {
			return null;
		}
		try {
			$handle = fopen($file, 'rb');
		} catch (Throwable $error) {
			clearstatcache(true, $file);
			if (!file_exists($file)) {
				return null;
			}
			throw $error;
		}
		if ($handle === false) {
			throw new RuntimeException('Cannot open the DHCP routing observer PID record.');
		}
		try {
			$stat = fstat($handle);
			if (!is_array($stat) || is_link($file) || ($stat['mode'] & 0170022) !== 0100000 || $stat['uid'] !== 0 || $stat['nlink'] > 1) {
				throw new RuntimeException('Unsafe DHCP routing observer PID record.');
			}
			$criteria = $kind === 'supervisor' ? ['args' => '/^daemon: freesense-routing(\[|\z)/'] : ['comm' => 'php'];
			$process = (new ProcessLookup($this->facts))->locked($file, $criteria);
			if ($process === null) {
				// A retiring supervisor unlocks and unlinks its records. A locked child record naming another process is not ours.
				$record = $this->facts->pidfile($file);
				if ($record === null || !$record['locked'] || ($kind === 'child' && ($record['pid'] >= 1 || $stat['size'] === 0))) {
					return null;
				}
				throw new RuntimeException('Cannot verify the DHCP routing observer process.');
			}
		} finally {
			fclose($handle);
		}
		return $process['pid'];
	}
}
