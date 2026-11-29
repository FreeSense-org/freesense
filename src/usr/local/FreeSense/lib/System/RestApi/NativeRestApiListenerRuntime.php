<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

/** One supervised nginx per listener, so a listener that cannot start affects neither the WebUI nor the other listeners. */
final readonly class NativeRestApiListenerRuntime implements RestApiListenerRuntime {
	private const string NGINX = '/usr/local/sbin/nginx';

	public function __construct(private string $run = RestApiListenerService::RUN, private ProcessFacts $processes = new SystemInfo(),
		private NetworkFacts $network = new SystemInfo()) {}

	private function daemon(string $id): SupervisedDaemon {
		$state = new PrivateServiceState($this->run . '/' . $id . '/control');
		$arguments = ['-e', '/dev/null', '-c', $state->directory . '/nginx.conf'];
		return new SupervisedDaemon($state, self::NGINX, $arguments,
			processTitle: 'nginx: master process ' . self::NGINX . ' ' . implode(' ', $arguments), facts: $this->processes);
	}

	public function running(string $id): bool {
		try {
			return is_dir($this->run . '/' . $id . '/control') && $this->daemon($id)->pid() !== null;
		} catch (RuntimeException) {
			return false;
		}
	}

	/**
	 * What already listens on the port on every address or on one of $addresses (pure). FreeBSD lets a server bound to one address
	 * take that address over from one listening on all of them, so this is checked before a listener starts.
	 * @param list<array<string,mixed>> $sockets
	 * @param list<string> $addresses
	 * @return list<string>
	 */
	public static function conflicts(array $sockets, array $addresses, int $port): array {
		$users = [];
		foreach ($sockets as $socket) {
			$local = (string)($socket['local']['address'] ?? '');
			if ($socket['listening'] === true && str_starts_with($socket['proto'], 'tcp') && $socket['local']['port'] === $port
				&& ($local === '' || in_array($local, $addresses, true))) {
				$users[($socket['command'] ?? 'another service') . ' on ' . ($local === '' ? 'all addresses' : $local)] = true;
			}
		}
		return array_keys($users);
	}

	public function start(string $id, string $config, array $addresses, int $port): void {
		$users = self::conflicts([...$this->network->sockets('inet'), ...$this->network->sockets('inet6')], $addresses, $port);
		if ($users !== []) {
			throw new RuntimeException('Port ' . $port . ' is already in use (' . implode(', ', array_slice($users, 0, 3)) . '). It was left as it is.');
		}
		$check = CommandOutput::read([self::NGINX, '-t', '-q', '-e', 'stderr', '-c', $config], 2048);
		if ($check->exitCode !== 0) {
			throw new RuntimeException('The web server rejected the listener configuration.');
		}
		$this->daemon($id)->start(fn(int $master): bool => $this->listens($addresses, $port));
	}

	private function listens(array $addresses, int $port): bool {
		$bound = [];
		foreach ([...$this->network->sockets('inet'), ...$this->network->sockets('inet6')] as $socket) {
			if ($socket['listening'] === true && str_starts_with($socket['proto'], 'tcp') && $socket['local']['port'] === $port
				&& ($socket['command'] ?? 'nginx') === 'nginx') {
				$bound[] = inet_pton($socket['local']['address'] === '' ? '0.0.0.0' : $socket['local']['address']);
			}
		}
		return array_all($addresses, static fn(string $address): bool => in_array(inet_pton($address), $bound, true));
	}

	public function stop(string $id): void {
		if (is_dir($this->run . '/' . $id . '/control')) {
			$this->daemon($id)->stop();
		}
	}
}
