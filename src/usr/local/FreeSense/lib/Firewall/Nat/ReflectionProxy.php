<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

/**
 * The relays of NAT + Proxy reflection: xinetd on loopback ports only, each running nc towards one internal server as `nobody`.
 * It follows the loaded policy and stops when no forward uses the proxy.
 */
final readonly class ReflectionProxy {
	private const string DIRECTORY = '/var/run/freesense-reflection';
	private const string BINARY = '/usr/local/sbin/xinetd';
	private const string RELAY = '/usr/bin/nc';

	public function __construct(private string $directory = self::DIRECTORY, private string $binary = self::BINARY) {}

	/** @param list<ReflectionProxyListener> $listeners */
	public static function configuration(array $listeners, int $timeout): string {
		$text = "defaults\n{\n\tlog_type = SYSLOG daemon info\n\tcps = 1000 1\n}\n";
		foreach ($listeners as $listener) {
			$udp = $listener->protocol === 'udp';
			$text .= "\nservice fs-reflect-{$listener->protocol}-{$listener->port}\n{\n\ttype = UNLISTED\n\tbind = 127.0.0.1\n"
				. "\tport = {$listener->port}\n\tsocket_type = " . ($udp ? 'dgram' : 'stream') . "\n\tprotocol = {$listener->protocol}\n"
				. "\twait = " . ($udp ? 'yes' : 'no') . "\n\tuser = nobody\n\tserver = " . self::RELAY . "\n"
				. "\tserver_args = " . ($udp ? '-u ' : '') . "-w $timeout {$listener->host} {$listener->targetPort}\n}\n";
		}
		return $text;
	}

	/** @param list<ReflectionProxyListener> $listeners */
	public function reconcile(array $listeners, int $timeout): void {
		if ($listeners === [] && PrivateServiceState::absent($this->directory)) {
			return;
		}
		$state = new PrivateServiceState($this->directory);
		$state->exclusive(function () use ($state, $listeners, $timeout): void {
			$file = $state->directory . '/xinetd.conf';
			$daemon = new SupervisedDaemon($state, $this->binary, ['-dontfork', '-f', $file]);
			$wanted = $listeners === [] ? null : self::configuration($listeners, $timeout);
			$running = $daemon->pid() !== null;
			if ($running && $wanted !== null && is_file($file) && file_get_contents($file) === $wanted) {
				return;
			}
			if ($running) {
				$daemon->stop();
			}
			if ($wanted === null) {
				if (is_file($file)) {
					unlink($file);
				}
				return;
			}
			if (file_put_contents($file, $wanted) !== strlen($wanted) || !chmod($file, 0600)) {
				throw new RuntimeException('Cannot write the NAT reflection proxy configuration.');
			}
			$daemon->start(static fn(int $pid): bool => true);
		});
	}
}
