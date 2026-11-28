<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

use FreeSense\Auth\LanManagement;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Diagnostics\SocketTable;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\ProcessLookup;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;
use Throwable;

/** One exact LAN listener, a fixed unprivileged FastCGI entry and a separately protected read broker. */
final readonly class HttpsTransport {
	private const string LIVE = '/usr/local/sbin/freesense-management-live';
	private const string BROKER = '/usr/local/sbin/freesense-management-read';
	private const string NGINX = '/usr/local/sbin/nginx';
	private PrivateServiceState $state;
	private SupervisedDaemon $broker;
	private SupervisedDaemon $worker;
	private SupervisedDaemon $live;
	private SupervisedDaemon $web;
	private TransportSockets $sockets;
	private SupervisedDaemon $server;
	private string $config;

	public function __construct(private string $run = '/var/run/freesense-management', private ProcessFacts $processes = new SystemInfo(),
		private NetworkFacts $network = new SystemInfo()) {
		if (!is_dir($run)) {
			if (@mkdir($run, 0755)) {
				chmod($run, 0755);
			} elseif (!is_dir($run)) {
				throw new RuntimeException('Could not create the management socket directory.');
			}
		}
		if (realpath($run) !== $run || fileowner($run) !== 0 || (fileperms($run) & 0777) !== 0755) {
			throw new RuntimeException('Management sockets require a root-owned 0755 directory.');
		}
		$this->state = new PrivateServiceState($run . '/control');
		$this->config = $this->state->directory . '/nginx.conf';
		$nginxArgs = ['-e', '/dev/null', '-c', $this->config];
		$this->server = new SupervisedDaemon($this->child('nginx'), self::NGINX, $nginxArgs,
			processTitle: 'nginx: master process ' . self::NGINX . ' ' . implode(' ', $nginxArgs), facts: $processes);
		$this->worker = new SupervisedDaemon($this->child('fcgi'), '/usr/local/sbin/fcgiwrap', ['-p', HttpsConfiguration::CGI], 'fscgi', facts: $processes);
		$php = realpath('/usr/local/bin/php') ?: '/usr/local/bin/php';
		$this->broker = new SupervisedDaemon($this->child('broker'), $php, [self::BROKER], facts: $processes);
		$this->live = new SupervisedDaemon($this->child('live'), $php, [self::LIVE], 'fslive', facts: $processes);
		$this->web = new SupervisedDaemon($this->child('web'), $php, WebUiBackend::arguments(), facts: $processes);
		$this->sockets = new TransportSockets($run, $network);
	}

	private function child(string $name): PrivateServiceState {
		return new PrivateServiceState($this->state->directory . '/' . $name);
	}

	public function start(LanManagement|ListenerEndpoint $endpoint, ServerCertificate $tls): bool {
		return $this->state->exclusive(function () use ($endpoint, $tls): bool {
			try {
				$config = HttpsConfiguration::render($endpoint, $tls, $this->run);
				if (CommandOutput::read(['/usr/local/libexec/freesense-management-account'], 128)->exitCode !== 0) {
					throw new RuntimeException('The dedicated management worker identity is unavailable.');
				}
				if ($this->ready($config, $endpoint)) {
					return $this->liveInstance() !== null;
				}
				$this->stopOwned(allowUnavailableStream: true);
				PrivateFile::replace($this->config, $config);
				if (CommandOutput::read([self::NGINX, '-t', '-q', '-e', '/dev/null', '-c', $this->config], 1024)->exitCode !== 0) {
					throw new RuntimeException('The native HTTPS server rejected its configuration.');
				}
				$this->broker->start(fn (int $pid): bool => $this->sockets->ready('read.sock', $pid, 'fscgi'));
				$this->sockets->start($this->worker, 'fastcgi.sock');
				if ($endpoint instanceof ListenerEndpoint && $endpoint->webui) {
					$this->web->start($this->webListens(...), environment: WebUiBackend::environment());
				}
				$this->server->start(fn (int $pid): bool => $this->listens($pid, $endpoint));
			} catch (Throwable $failure) {
				$this->stopOwned();
				throw $failure;
			}
			try {
				$this->startLiveOwned();
				return true;
			} catch (Throwable) {
				// The HTTP snapshot remains available if the optional stream worker cannot start.
				$this->unpublish();
				return false;
			}
		});
	}

	public function running(LanManagement|ListenerEndpoint $endpoint, ServerCertificate $tls): bool {
		return $this->state->exclusive(fn (): bool => $this->ready(HttpsConfiguration::render($endpoint, $tls, $this->run), $endpoint));
	}

	private function ready(string $config, LanManagement|ListenerEndpoint $endpoint): bool {
		$server = $this->server->pid();
		$worker = $this->worker->pid();
		$broker = $this->broker->pid();
		return $server !== null && $worker !== null && $broker !== null && is_file($this->config)
			&& hash_equals(hash('sha256', $config), hash_file('sha256', $this->config))
			&& $this->sockets->ready('read.sock', $broker, 'fscgi') && $this->sockets->ready('fastcgi.sock', $worker, 'www')
			&& $this->webReady($endpoint) && $this->listens($server, $endpoint);
	}

	/** Only the WebUI listener has a front controller; a paired-status listener must not leave one running. */
	private function webReady(LanManagement|ListenerEndpoint $endpoint): bool {
		$pid = $this->web->pid();
		if (!($endpoint instanceof ListenerEndpoint && $endpoint->webui)) {
			return $pid === null;
		}
		return $pid !== null && $this->webListens($pid);
	}

	private function webListens(int $pid): bool {
		$children = (new ProcessLookup($this->processes))->find(['ppid' => $pid, 'comm' => 'php']);
		$pids = [$pid, ...array_column($children, 'pid')];
		try {
			return WebUiBackend::ownsLoopback([...$this->network->sockets('inet'), ...$this->network->sockets('inet6')], $pids);
		} catch (RuntimeException) {
			return false;
		}
	}

	private function listens(int $master, LanManagement|ListenerEndpoint $endpoint): bool {
		$workers = (new ProcessLookup($this->processes))->find(['ppid' => $master, 'real_user' => 'www', 'comm' => 'nginx']);
		if ($workers === []) {
			return false;
		}
		$pids = array_column($workers, 'pid');
		$seen = [];
		$target = $endpoint->address . ':' . $endpoint->port;
		foreach ([...$this->network->sockets('inet'), ...$this->network->sockets('inet6')] as $socket) {
			if ($socket['listening'] !== true || !str_starts_with($socket['proto'], 'tcp')) {
				continue;
			}
			$local = SocketTable::endpoint($socket['local']);
			$owned = $socket['pid'] === $master || in_array($socket['pid'], $pids, true);
			if ($owned || $local === $target || $local === '*:' . $endpoint->port) {
				if (!$owned || $local !== $target || $socket['proto'] !== 'tcp4') {
					return false;
				}
				$seen[$socket['pid']] = true;
			}
		}
		return isset($seen[$master]) && array_diff($pids, array_keys($seen)) === [];
	}

	public function stop(): void {
		$this->state->exclusive($this->stopOwned(...));
	}

	private function stopOwned(bool $allowUnavailableStream = false): void {
		$this->server->stop();
		try {
			$this->stopLiveOwned();
		} catch (RuntimeException $failure) {
			if (!$allowUnavailableStream || file_exists($this->run . '/live.instance') || is_link($this->run . '/live.instance')) {
				throw $failure;
			}
		} finally {
			$this->web->stop();
			$this->worker->stop();
			$this->broker->stop();
			$this->sockets->remove('fastcgi.sock', 'www');
			$this->sockets->remove('read.sock', 'fscgi');
			$this->sockets->removeProof('peer.key', 'fscgi');
			$this->sockets->remove('live-control.sock', 'fslive');
			$this->sockets->removeProof('live-peer.key', 'fslive');
		}
	}

	/** Queried by the root broker without taking the config/PF or transport locks again. */
	public function liveInstance(): ?string {
		$path = $this->run . '/live.instance';
		clearstatcache(true, $path);
		if (!is_file($path) || is_link($path)) {
			return null;
		}
		$stat = lstat($path);
		if (!$stat || $stat['mode'] !== 0100600 || $stat['uid'] !== 0 || $stat['nlink'] !== 1) {
			return null;
		}
		try {
			$record = @file_get_contents($path, length: 96);
			if (!is_string($record) || !preg_match('/\A([1-9][0-9]{0,8})\n([0-9a-f]{64})\n\z/', $record, $match)) {
				return null;
			}
			$pid = $this->live->pid();
			return $pid === (int)$match[1] && $this->sockets->ready('live.sock', $pid, 'www') ? $match[2] : null;
		} catch (RuntimeException) {
			return null;
		}
	}

	public function startLive(LanManagement|ListenerEndpoint $endpoint, ServerCertificate $tls): void {
		$this->state->exclusive(function () use ($endpoint, $tls): void {
			if (!$this->ready(HttpsConfiguration::render($endpoint, $tls, $this->run), $endpoint)) {
				throw new RuntimeException('Start the confirmed HTTPS service before its live statistics worker.');
			}
			$this->startLiveOwned();
		});
	}

	private function startLiveOwned(): void {
		if ($this->liveInstance() !== null) {
			return;
		}
		$this->stopLiveOwned();
		$broker = $this->broker->pid();
		if ($broker === null || !$this->sockets->ready('live-control.sock', $broker, 'fslive')) {
			throw new RuntimeException('The protected live status broker is unavailable.');
		}
		try {
			$this->sockets->start($this->live, 'live.sock');
			$pid = $this->live->pid();
			if ($pid === null) {
				throw new RuntimeException('The live status worker exited before readiness.');
			}
			PrivateFile::replace($this->run . '/live.instance', $pid . "\n" . bin2hex(random_bytes(32)) . "\n");
		} catch (Throwable $failure) {
			$this->stopLiveOwned();
			throw $failure;
		}
	}

	public function stopLive(): void {
		$this->state->exclusive($this->stopLiveOwned(...));
	}

	private function stopLiveOwned(): void {
		$this->unpublish();
		$this->live->stop();
		$this->sockets->remove('live.sock', 'www');
	}

	private function unpublish(): void {
		$path = $this->run . '/live.instance';
		clearstatcache(true, $path);
		if (file_exists($path) || is_link($path)) {
			$stat = lstat($path);
			if (!$stat || $stat['mode'] !== 0100600 || $stat['uid'] !== 0 || $stat['nlink'] !== 1 || !unlink($path)) {
				throw new RuntimeException('The live instance record has unexpected ownership.');
			}
		}
	}
}
