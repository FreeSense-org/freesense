<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Igmpproxy;

use Closure;
use DOMDocument;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\AtomicTextFile;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\StepFailure;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

/**
 * Runs igmpproxy under daemon(8) from the stored settings (pinned services_igmpproxy_configure()): quickleave, one `phyint`
 * line per entry with its `altnet` networks, every other interface disabled. It also records which saved revision runs, so
 * the page can show that changes still wait for Apply Changes.
 */
final readonly class IgmpProxyService {
	public const string BINARY = '/usr/local/sbin/igmpproxy';
	public const string CONFIG = '/var/etc/igmpproxy.conf';
	public const string STATE = '/var/run/freesense-igmpproxy';

	/**
	 * @param ?Closure(string, bool): bool $control `start`, `stop` or `running` with the verbose flag; native supervision when null
	 * @param ?Closure(): list<string> $devices devices with an IPv4 address, to switch off the ones without an entry
	 */
	public function __construct(private string $root = '', private AtomicTextFile $files = new AtomicTextFile(),
		private ?Closure $control = null, private ?Closure $devices = null) {}

	public function installed(): bool {
		return $this->control !== null || is_executable(self::BINARY);
	}

	public function running(): bool {
		if ($this->control === null && PrivateServiceState::absent(self::STATE)) return false;
		try {
			return $this->control('running', false);
		} catch (RuntimeException) {
			return false;
		}
	}

	public function pending(DOMDocument $document): bool {
		$applied = $this->files->read($this->root . self::STATE . '/applied.revision', 128);
		if ($applied === null) return IgmpProxySettings::fromDocument($document)->enabled;
		return trim($applied) !== IgmpProxyEditor::revision($document);
	}

	/** The configuration text, or null when the proxy is off or lacks an upstream or downstream interface. */
	public function configuration(DOMDocument $document): ?string {
		$settings = IgmpProxySettings::fromDocument($document);
		$devices = $settings->activeDevices($document);
		if ($devices === []) return null;
		$text = "# Managed by FreeSense (Services > IGMP Proxy).\n## Quickleave: send leaves at once.\nquickleave\n\n";
		foreach ($settings->resolved($document) as $entry) {
			$threshold = IgmpProxySettings::validThreshold($entry['threshold']) && !in_array($entry['threshold'], ['', '0'], true)
				? $entry['threshold'] : '1';
			$text .= "phyint {$entry['device']} {$entry['type']} ratelimit 0 threshold $threshold\n";
			foreach ($entry['networks'] as $network) {
				if (IgmpProxySettings::validNetwork($network)) $text .= "altnet $network\n";
			}
			$text .= "\n";
		}
		foreach (array_unique([...array_values(InterfaceBinding::diagnosticAssignments($document)), ...$this->otherDevices()]) as $device) {
			if (!in_array($device, $devices, true) && InterfaceBinding::validDevice($device)) $text .= "phyint $device disabled\n";
		}
		return $text;
	}

	/** Bring the daemon in line with the saved settings and remember the applied revision. The message is safe to show. */
	public function apply(DOMDocument $document): string {
		$settings = IgmpProxySettings::fromDocument($document);
		$text = $this->configuration($document);
		if ($text !== null && !$this->installed()) throw new StepFailure('The IGMP proxy (igmpproxy) is not installed on this system.');
		$this->stop();
		// The revision record lives in the private state directory; create it with its mode before writing there.
		if ($this->control === null && $this->root === '') new PrivateServiceState(self::STATE);
		if ($text !== null) {
			$this->files->write($this->root . self::CONFIG, $text, 0644);
			try {
				$this->control('start', $settings->verbose);
			} catch (RuntimeException) {
				throw new StepFailure('The IGMP proxy could not be started with the saved settings. Check the system log.');
			}
		}
		$this->files->write($this->root . self::STATE . '/applied.revision', IgmpProxyEditor::revision($document) . "\n", 0600);
		if ($text !== null) return 'IGMP proxy settings applied and the service started.';
		return $settings->enabled ? 'The IGMP proxy does not run: add an upstream and a downstream interface that has an address.'
			: 'The IGMP proxy is disabled.';
	}

	public function stop(): void {
		if ($this->control !== null || !PrivateServiceState::absent(self::STATE)) {
			try {
				$this->control('stop', false);
			} catch (RuntimeException) {
				throw new StepFailure('The running IGMP proxy did not stop.');
			}
		}
		if (is_file($this->root . self::CONFIG)) unlink($this->root . self::CONFIG);
	}

	/** @return list<string> */
	private function otherDevices(): array {
		if ($this->devices !== null) return ($this->devices)();
		$result = [];
		foreach ((new SnapshotCollector())->collect()->devices as $name => $device) {
			if ($device['inet'] !== [] && !in_array('LOOPBACK', $device['flags'], true)) $result[] = (string)$name;
		}
		return $result;
	}

	private function control(string $verb, bool $verbose): bool {
		if ($this->control !== null) return ($this->control)($verb, $verbose);
		$state = new PrivateServiceState(self::STATE);
		$plain = ['-n', self::CONFIG];
		$loud = ['-n', '-v', self::CONFIG];
		$daemon = new SupervisedDaemon($state, self::BINARY, $verbose ? $loud : $plain, alternateArguments: [$verbose ? $plain : $loud]);
		if ($verb === 'running') return $daemon->pid() !== null;
		$state->exclusive(static function () use ($daemon, $verb): void {
			if ($verb === 'stop') $daemon->stop();
			else $daemon->start(static fn(int $pid): bool => true);
		});
		return true;
	}
}
