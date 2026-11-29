<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;
use RuntimeException;
use Throwable;

/* One private control socket and confirmed configuration belong to this resolver instance. */
final readonly class ResolverService {
	private PrivateServiceState $state;

	public function __construct(private string $directory) {
		$this->state = new PrivateServiceState($directory);
	}

	public function exclusive(Closure $operation): mixed {
		return $this->state->exclusive($operation);
	}

	public function check(ResolverConfig $config): string {
		if ($config->dnssec) DnssecTrust::prepare();
		$body = $config->render($this->directory);
		if ($config->tlsFiles !== []) {
			PrivateFile::replace($this->directory . '/tls.pem', $config->tlsFiles[0]);
			PrivateFile::replace($this->directory . '/tls.key', $config->tlsFiles[1]);
		}
		if (str_contains($body, '  include: "' . \FreeSense\Dhcp\LeaseRegistration::INCLUDE . '"')) {
			(new \FreeSense\Dhcp\LeaseRegistration())->ensureInclude();
		}
		if (str_contains($body, '  include: "' . \FreeSense\Vpn\OpenVpn\ClientRegistration::INCLUDE . '"')) {
			(new \FreeSense\Vpn\OpenVpn\ClientRegistration())->ensureInclude();
		}
		$id = hash('sha256', $body);
		$stamped = "server:\n  identity: \"fs-$id\"\n  hide-identity: yes\n" . $body;
		$file = $this->directory . '/candidate.conf';
		PrivateFile::replace($file, $stamped);
		try {
			if (CommandOutput::read(['/usr/sbin/local-unbound-checkconf', $file], 4096)->exitCode !== 0) {
				throw new RuntimeException('Native Unbound rejected the resolver configuration.');
			}
		} finally {
			unlink($file);
		}
		return $stamped;
	}

	/** Called with the service lock, then the configuration lock, matching the resolver CLI. */
	public function applyAccessLists(ResolverConfig $config): void {
		$active = $this->directory . '/active.conf';
		$confirmed = $this->directory . '/confirmed.conf';
		if (!$this->running() || !is_file($confirmed)) throw new \DomainException('Apply and start the resolver before applying access lists.');
		$previous = file_get_contents($confirmed);
		if (!is_string($previous) || file_get_contents($active) !== $previous
			|| !preg_match('/\Aserver:\n  identity: "fs-([0-9a-f]{64})"\n  hide-identity: yes\n/', $previous, $stamp)) {
			throw new \DomainException('The confirmed resolver generation is unavailable.');
		}
		$body = substr($previous,strlen($stamp[0]));
		if (!hash_equals($stamp[1],hash('sha256',$body)) || ResolverAccessPolicy::environment($body) !== ResolverAccessPolicy::environment($config->render($this->directory))) {
			throw new \DomainException('Other resolver settings have changed. Apply those settings with the resolver administrator before applying access lists.');
		}
		$this->apply($config);
	}

	public function apply(ResolverConfig $config): void {
		$text = $this->check($config);
		$active = $this->directory . '/active.conf';
		$confirmed = $this->directory . '/confirmed.conf';
		$previous = is_file($confirmed) ? file_get_contents($confirmed) : null;
		$running = $this->running();
		if ($running && $text === $previous && $text === file_get_contents($active)) {
			return;
		}
		if ($running) {
			$this->stop();
		}
		try {
			PrivateFile::replace($active, $text);
			$this->start();
			PrivateFile::replace($confirmed, $text);
		} catch (Throwable $error) {
			try {
				if ($this->running()) {
					$this->stop();
				}
				if (is_string($previous)) {
					PrivateFile::replace($active, $previous);
					$this->start();
				}
			} catch (Throwable $rollback) {
				throw new RuntimeException('Resolver start and recovery both failed; inspect the private runtime state.', previous: $rollback);
			}
			throw new RuntimeException($previous === null ? 'Resolver startup failed.' :
				'Resolver startup failed. Restored the confirmed configuration.', previous: $error);
		}
	}

	/** Inspect the private control identity without taking the resolver lock or cleaning its socket. */
	public function observed(): bool {
		return $this->readIdentity(false);
	}

	public function running(): bool {
		return $this->readIdentity(true);
	}

	private function readIdentity(bool $cleanStale): bool {
		$socket = $this->directory . '/control.sock';
		clearstatcache(true, $socket);
		if (!file_exists($socket)) {
			return false;
		}
		$active = $this->directory . '/active.conf';
		$content = is_file($active) ? file_get_contents($active) : '';
		if (!preg_match('/\Aserver:\n  identity: "(fs-[a-f0-9]{64})"\n/', $content, $match)) {
			throw new RuntimeException('The resolver has no matching managed configuration.');
		}
		$id = $this->control(['get_option', 'identity']);
		if ($id->exitCode !== 0 && $cleanStale && $this->staleSocket($socket)) {
			return false;
		}
		if ($id->exitCode !== 0 || trim($id->stdout) !== $match[1]) {
			throw new RuntimeException('The running resolver identity could not be verified.');
		}
		return true;
	}

	public function stop(): void {
		if (!$this->running()) {
			return;
		}
		if ($this->control(['stop'])->exitCode !== 0) {
			throw new RuntimeException('Could not stop the managed resolver.');
		}
		$path = $this->directory . '/control.sock';
		for ($i = 0; $i < 80; ++$i) {
			clearstatcache(true, $path);
			if (!file_exists($path) || $this->staleSocket($path)) {
				return;
			}
			usleep(25000);
		}
		throw new RuntimeException('The managed resolver did not stop in time.');
	}

	private function start(): void {
		$result = CommandOutput::read(\FreeSense\System\SupervisedDaemon::isolatedArguments(
			['/usr/sbin/daemon', '-f', '/usr/sbin/local-unbound', '-d', '-c', $this->directory . '/active.conf']), 4096);
		if ($result->exitCode === 0) {
			for ($i = 0; $i < 60; ++$i) {
				try {
					if ($this->readIdentity(false)) {
						return;
					}
				} catch (RuntimeException) {
					// The daemon creates its control socket before it begins serving requests.
				}
				usleep(25000);
			}
		}
		throw new RuntimeException('The requested resolver did not report its configuration identity.');
	}

	private function staleSocket(string $path): bool {
		clearstatcache(true, $path);
		$before = @lstat($path);
		if (!$before || ($before['mode'] & 0170000) !== 0140000) {
			return false;
		}
		$stream = @stream_socket_client('unix://' . $path, $errno, $detail, 0.2);
		if ($stream !== false) {
			fclose($stream);
			return false;
		}
		// FreeBSD ECONNREFUSED on this private UNIX socket proves there is no listener.
		clearstatcache(true, $path);
		$after = @lstat($path);
		if ($errno !== 61 || !$after || $before['ino'] !== $after['ino'] || $before['dev'] !== $after['dev']) {
			return false;
		}
		return unlink($path);
	}

	/** Read-only control output for Status > DNS Resolver, or null while the resolver is not running. */
	public function inspect(string $command): ?string {
		if (!in_array($command, ['dump_infra', 'stats_noreset'], true)) throw new \InvalidArgumentException('Unsupported resolver query.');
		if (!$this->running()) return null;
		$result = CommandOutput::read(['/bin/timeout', '5', '/usr/sbin/local-unbound-control', '-c', $this->directory . '/active.conf', $command], 4194304);
		return $result->exitCode === 0 ? $result->stdout : null;
	}

	private function control(array $args): CommandOutput {
		return CommandOutput::read(['/bin/timeout', '2', '/usr/sbin/local-unbound-control', '-c',
			$this->directory . '/active.conf', ...$args], 2048);
	}

}
