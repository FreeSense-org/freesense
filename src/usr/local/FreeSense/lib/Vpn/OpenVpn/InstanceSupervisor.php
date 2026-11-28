<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use FreeSense\System\CommandOutput;
use FreeSense\System\Native\ProcessFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

/**
 * One foreground openvpn process per enabled server or client, each under daemon(8) with its own private state directory
 * (/var/run/freesense-openvpn/<instance>). Before the first start the tun or tap device is created and renamed to its
 * pinned name (ovpnsN, ovpncN) and joined to the `openvpn` interface group, as openvpn_reconfigure() did. The instance is
 * ready when its management socket answers.
 */
final readonly class InstanceSupervisor {
	public const string BINARY = '/usr/local/sbin/openvpn';
	public const string STATE = '/var/run/freesense-openvpn';
	private const string IFCONFIG = '/sbin/ifconfig';

	public function __construct(private ProcessFacts $facts = new SystemInfo(), private ManagementSocket $socket = new ManagementSocket(),
		private string $base = InstanceContext::BASE) {}

	public function pid(string $instance): ?int {
		if (!is_dir(self::STATE . '/' . $instance)) {
			return null;
		}
		return $this->daemon($instance)->pid();
	}

	/** Restart (or start) the instance with its installed configuration. */
	public function restart(OpenVpnEntry $entry): int {
		$instance = $entry->instance();
		$daemon = $this->daemon($instance);
		$state = new PrivateServiceState(self::STATE . '/' . $instance);
		return $state->exclusive(function () use ($daemon, $entry, $instance): int {
			$daemon->stop(5);
			$this->ensureDevice($entry);
			$daemon->start(fn(int $pid): bool => $this->socket->available($instance));
			return $daemon->pid() ?? throw new RuntimeException('The OpenVPN instance did not start.');
		});
	}

	public function stop(string $instance): void {
		if (!is_dir(self::STATE . '/' . $instance)) {
			return;
		}
		$state = new PrivateServiceState(self::STATE . '/' . $instance);
		$daemon = $this->daemon($instance);
		$state->exclusive(static fn() => $daemon->stop(5));
	}

	/** Stop the instance, destroy its device and forget its state (a deleted or disabled instance). */
	public function retire(string $instance, string $device): void {
		$this->stop($instance);
		if (self::deviceExists($device)) {
			CommandOutput::read([self::IFCONFIG, $device, 'destroy'], 1024);
		}
		$directory = self::STATE . '/' . $instance;
		if (is_dir($directory) && !is_link($directory)) {
			foreach (glob($directory . '/*') ?: [] as $file) {
				if (is_file($file)) {
					unlink($file);
				}
			}
			@rmdir($directory);
		}
	}

	/** @return list<string> instance names that have supervisor state */
	public function known(): array {
		$names = [];
		foreach (glob(self::STATE . '/*', GLOB_ONLYDIR) ?: [] as $directory) {
			if (preg_match('/\A(?:server|client)[1-9][0-9]{0,4}\z/', basename($directory)) === 1) {
				$names[] = basename($directory);
			}
		}
		return $names;
	}

	public static function deviceExists(string $device): bool {
		return preg_match('/\A[a-z]{3,5}[0-9]{1,5}\z/', $device) === 1 && CommandOutput::read([self::IFCONFIG, $device], 65536)->exitCode === 0;
	}

	private function ensureDevice(OpenVpnEntry $entry): void {
		$device = $entry->device();
		$node = $entry->devMode() . $entry->vpnid();
		if (self::deviceExists($device)) {
			// A tun device cannot become a tap device: recreate it when the mode changed.
			if (file_exists('/dev/' . $node)) {
				return;
			}
			CommandOutput::read([self::IFCONFIG, $device, 'destroy'], 1024);
		}
		if (!file_exists('/dev/' . $node) && CommandOutput::read([self::IFCONFIG, $node, 'create'], 1024)->exitCode !== 0) {
			throw new RuntimeException('Cannot create the OpenVPN tunnel device.');
		}
		if (CommandOutput::read([self::IFCONFIG, $node, 'name', $device], 1024)->exitCode !== 0
			|| CommandOutput::read([self::IFCONFIG, $device, 'group', 'openvpn'], 1024)->exitCode !== 0) {
			throw new RuntimeException('Cannot prepare the OpenVPN tunnel device.');
		}
	}

	private function daemon(string $instance): SupervisedDaemon {
		if (preg_match('/\A(?:server|client)[1-9][0-9]{0,4}\z/', $instance) !== 1) {
			throw new RuntimeException('Invalid OpenVPN instance name.');
		}
		if (!is_dir(self::STATE) && !mkdir(self::STATE, 0700) && !is_dir(self::STATE)) {
			throw new RuntimeException('Cannot create the OpenVPN state directory.');
		}
		return new SupervisedDaemon(new PrivateServiceState(self::STATE . '/' . $instance), self::BINARY,
			['--config', $this->base . '/' . $instance . '/config.ovpn'], facts: $this->facts);
	}
}
