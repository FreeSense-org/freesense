<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns\Forwarder;

use Closure;
use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\System\AtomicTextFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;
use Throwable;

/**
 * Runs dnsmasq from the saved settings. The confirmed arguments and hosts file are kept in a private directory, so the
 * page knows whether changes are pending and a failed start restores the previous configuration.
 */
final class ForwarderService {
	public const string BINARY = '/usr/local/sbin/dnsmasq';
	public const string DIRECTORY = '/var/run/freesense-dns-forwarder';

	public function __construct(private readonly string $directory = self::DIRECTORY, private readonly string $hostsFile = ForwarderConfig::HOSTS,
		private readonly ?Closure $command = null, private readonly ?Closure $interfaces = null) {}

	public static function standard(): self {
		return new self(getenv('FREESENSE_FORWARDER_DIR') ?: self::DIRECTORY);
	}

	public function plan(DOMDocument $document): ?ForwarderConfig {
		$snapshot = $this->interfaces !== null ? ($this->interfaces)() : (new SnapshotCollector())->collect();
		return ForwarderConfig::fromDocument($document, $snapshot, ForwarderConfig::systemServers($document), $this->hostsFile);
	}

	/**
	 * Ask dnsmasq whether it accepts these custom options. Without the program nothing can be checked and they are accepted.
	 * @param list<string> $options
	 */
	public function accepts(array $options): bool {
		return $this->test(array_map(static fn(string $option): string => '--' . $option, $options));
	}

	/** @param list<string> $arguments */
	private function test(array $arguments): bool {
		if ($this->command === null && !is_executable(self::BINARY)) return true;
		return $this->run([self::BINARY, '--test', '--conf-file=/dev/null', ...array_values(array_filter($arguments,
			static fn(string $argument): bool => !in_array($argument, ['--conf-file=/dev/null', '--keep-in-foreground'], true)))])->exitCode === 0;
	}

	public function installed(): bool {
		return is_executable(self::BINARY);
	}

	/** Whether the running service differs from the saved settings. */
	public function pending(DOMDocument $document): bool {
		$plan = $this->plan($document);
		$confirmed = $this->confirmed();
		if ($plan === null) return $confirmed !== null;
		return $confirmed === null || $confirmed['arguments'] !== $plan->arguments || $confirmed['hosts'] !== $plan->hosts || !$this->running();
	}

	public function running(): bool {
		$confirmed = $this->confirmed();
		if ($confirmed === null) return false;
		try {
			return $this->daemon($confirmed['arguments'])->pid() !== null;
		} catch (RuntimeException) {
			return false;
		}
	}

	/** Bring the service in line with the saved settings. @return string state: running or stopped */
	public function apply(DOMDocument $document): string {
		$plan = $this->plan($document);
		return $this->state()->exclusive(function () use ($plan): string {
			if ($plan === null) {
				$this->halt();
				return 'stopped';
			}
			if (!$this->installed()) throw new RuntimeException('The DNS Forwarder program is not installed.');
			if (!$this->test($plan->arguments)) throw new RuntimeException('dnsmasq rejected the configuration. Check the custom options.');
			$previous = $this->confirmed();
			// Nothing differs: keep the running daemon and its cache.
			if ($previous !== null && $previous['arguments'] === $plan->arguments && $previous['hosts'] === $plan->hosts && $this->running()) {
				return 'running';
			}
			$this->halt();
			try {
				$this->launch($plan->arguments, $plan->hosts);
			} catch (Throwable $error) {
				if ($previous !== null) {
					$this->halt();
					$this->launch($previous['arguments'], $previous['hosts']);
					throw new RuntimeException('The DNS Forwarder did not start. The previous configuration is running again.', previous: $error);
				}
				throw new RuntimeException('The DNS Forwarder did not start. Check that no other service uses its port.', previous: $error);
			}
			return 'running';
		});
	}

	public function stop(): void {
		if (PrivateServiceState::absent($this->directory)) return;
		$this->state()->exclusive($this->halt(...));
	}

	private function halt(): void {
		$confirmed = $this->confirmed();
		if ($confirmed === null) return;
		$this->daemon($confirmed['arguments'])->stop(5);
		unlink($this->directory . '/confirmed.json');
	}

	/** @param list<string> $arguments */
	private function launch(array $arguments, string $hosts): void {
		// dnsmasq reads this file after it has given up root.
		(new AtomicTextFile())->write($this->hostsFile, $hosts, 0644);
		// Recorded first: a daemon that started must always be known to stop().
		PrivateFile::replace($this->directory . '/confirmed.json', json_encode(['arguments' => $arguments, 'hosts' => $hosts], JSON_THROW_ON_ERROR));
		try {
			$daemon = $this->daemon($arguments);
			$daemon->start(static function (int $pid) use ($daemon): bool {
				// A configuration or port error ends dnsmasq at once.
				usleep(300000);
				return $daemon->pid() === $pid;
			});
		} catch (Throwable $error) {
			unlink($this->directory . '/confirmed.json');
			throw $error;
		}
	}

	/** @return ?array{arguments:list<string>,hosts:string} */
	private function confirmed(): ?array {
		$file = $this->directory . '/confirmed.json';
		clearstatcache(true, $file);
		if (!is_file($file)) return null;
		$value = json_decode((string)file_get_contents($file), true);
		return is_array($value) && is_array($value['arguments'] ?? null) && is_string($value['hosts'] ?? null) ? $value : null;
	}

	private function state(): PrivateServiceState {
		return new PrivateServiceState($this->directory);
	}

	/** @param list<string> $arguments */
	private function daemon(array $arguments): SupervisedDaemon {
		return new SupervisedDaemon($this->state(), self::BINARY, $arguments);
	}

	private function run(array $argv): CommandOutput {
		return $this->command !== null ? ($this->command)($argv) : CommandOutput::read($argv, 4096);
	}
}
