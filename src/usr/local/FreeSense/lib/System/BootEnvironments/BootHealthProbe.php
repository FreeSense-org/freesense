<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\BootEnvironments;

use Closure;
use DOMXPath;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\CommandOutput;
use RuntimeException;
use Throwable;

/**
 * What the first boot of an updated environment must show (the 2.0 form of 1.2's xmllint, php-fpm and pfctl checks): the
 * configuration loads, the packet filter is enabled with a loaded rule set, a network interface is up, a default route exists when a
 * gateway is configured, the DNS Resolver and the DHCPv4 server run when the configuration enables them, and the WebUI answers when
 * it is enabled. Each check is read-only; nothing is started or stopped.
 */
final readonly class BootHealthProbe {
	public const string PFCTL = '/sbin/pfctl';
	public const string MANAGEMENT = '/usr/local/sbin/freesense-management-service';
	public const string IFCONFIG = '/sbin/ifconfig';
	public const string NETSTAT = '/usr/bin/netstat';
	public const string RESOLVER = '/usr/local/sbin/freesense-resolver';
	public const string DHCP4 = '/usr/local/sbin/freesense-dhcp4';
	/** Interfaces that are up without carrying traffic: they do not count as "a network interface is up". */
	private const string VIRTUAL = '/\A(?:lo|pflog|pfsync|enc|ipfw|gif|stf|tun|tap)[0-9]*\z/';

	/** @param Closure(list<string>,int):CommandOutput $command */
	public function __construct(private ConfigurationStore $store, private Closure $command) {}

	public static function standard(ConfigurationStore $store): self {
		return new self($store, CommandOutput::read(...));
	}

	/** @return list<string> the reasons the system is not healthy right now; empty when it is */
	public function __invoke(): array {
		$reasons = [];
		$document = null;
		try {
			$document = $this->store->document();
		} catch (Throwable) {
			$reasons[] = 'The configuration does not load.';
		}
		$info = $this->read([self::PFCTL, '-s', 'info']);
		$rules = $this->read([self::PFCTL, '-s', 'rules']);
		if ($info === null || preg_match('/^Status: Enabled\b/m', $info) !== 1 || $rules === null || trim($rules) === '') {
			$reasons[] = 'The packet filter is not enabled with a rule set.';
		}
		$up = $this->read([self::IFCONFIG, '-l', '-u']);
		if ($up === null || array_filter(preg_split('/\s+/', trim($up)) ?: [], static fn(string $name): bool => $name !== '' && preg_match(self::VIRTUAL, $name) !== 1) === []) {
			$reasons[] = 'No network interface is up.';
		}
		if ($document !== null) {
			$path = new DOMXPath($document);
			if ($path->query('/freesense/gateways/gateway_item')->length > 0) {
				$routes = $this->read([self::NETSTAT, '-rn', '-f', 'inet']);
				if ($routes === null || preg_match('/^default\s/m', $routes) !== 1) {
					$reasons[] = 'There is no default route although a gateway is configured.';
				}
			}
			if ($path->query('/freesense/unbound/enable')->length > 0 && !str_contains((string)$this->read([self::RESOLVER, 'status']), 'running')) {
				$reasons[] = 'The DNS Resolver is enabled but does not run.';
			}
			if ($path->query('/freesense/dhcpd/*/enable')->length > 0 && !str_contains((string)$this->read([self::DHCP4, 'status']), 'running')) {
				$reasons[] = 'The DHCP server is enabled but does not run.';
			}
		}
		$web = $this->read([self::MANAGEMENT, 'webui-status']);
		if ($web === null || (preg_match('/^state=active$/m', $web) === 1 && preg_match('/^running=yes$/m', $web) !== 1)) {
			$reasons[] = 'The WebUI is enabled but does not run.';
		}
		return $reasons;
	}

	/** @param list<string> $argv */
	private function read(array $argv): ?string {
		try {
			$result = ($this->command)($argv, 262144);
		} catch (RuntimeException) {
			return null;
		}
		return $result->exitCode === 0 ? $result->stdout : null;
	}
}
