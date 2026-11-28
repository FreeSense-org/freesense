<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\OpenVpn;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\System\PrivateServiceState;
use InvalidArgumentException;

/**
 * The client-connect and client-disconnect hooks of a remote access server (pinned openvpn.attributes.sh,
 * openvpn.connect_async.sh and openvpn_connect_async.php):
 *  - "Duplicate connection limit" (`connlimit`, with "Duplicate connection"): a user (or certificate CN) with that many active
 *    sessions on the server is refused;
 *  - RADIUS reply attributes remembered at authentication are pushed to the client (DNS servers, routes, Framed-IP) and its
 *    Cisco ACL rules are loaded into the pf anchor `openvpn/<device>_<user>_<port>` with the client's tunnel address;
 *  - on disconnect the anchor is flushed and the states of the client's tunnel addresses are killed.
 * Session records live in a private directory per instance; OpenVPN passes everything else in the environment.
 */
final readonly class ClientSessions {
	public const string DIRECTORY = '/var/run/freesense-openvpn-sessions';
	private const string NAME = UserAuthenticator::NAME_PATTERN;

	/** @param ?Closure(list<string>):int $pfctl runs pfctl with the arguments (tests) */
	public function __construct(private string $directory = self::DIRECTORY, private ?Closure $pfctl = null) {}

	/** Remember the RADIUS reply attributes of an accepted user until its client-connect. */
	public function remember(string $instance, string $username, array $attributes): void {
		if (preg_match(self::NAME, $username) !== 1) {
			return;
		}
		$state = $this->state($instance);
		$file = $state->directory . '/pending.' . $username;
		if ($attributes === []) {
			if (is_file($file)) {
				unlink($file);
			}
			return;
		}
		$text = json_encode($attributes, JSON_THROW_ON_ERROR);
		if (file_put_contents($file, $text) !== strlen($text) || !chmod($file, 0600)) {
			throw new \RuntimeException('Cannot keep the RADIUS attributes.');
		}
	}

	/**
	 * client-connect: returns whether the client may connect. $configFile is the file OpenVPN reads the client's options from.
	 * @param array<string,string> $env
	 */
	public function connect(string $instance, OpenVpnEntry $server, array $env, string $configFile, ?Closure $log = null): bool {
		$state = $this->state($instance);
		$username = $env['username'] ?? '';
		$identity = $username !== '' ? $username : ($env['X509_0_CN'] ?? $env['common_name'] ?? '');
		if ($username !== '' && preg_match(self::NAME, $username) !== 1) {
			$log?->__invoke('user name contains characters that are not allowed');
			return false;
		}
		$port = $env['trusted_port'] ?? $env['untrusted_port'] ?? '';
		if (preg_match('/\A[0-9]{1,5}\z/', $port) !== 1) {
			return false;
		}
		return $state->exclusive(function () use ($state, $server, $env, $configFile, $identity, $username, $port, $log): bool {
			$key = hash('sha256', $identity);
			$limit = $server->has('duplicate_cn') && preg_match('/\A[1-9][0-9]{0,8}\z/', $server->value('connlimit')) === 1 ? (int)$server->value('connlimit') : 0;
			if ($limit > 0) {
				$active = count(glob($state->directory . '/session.' . $key . '.*') ?: []);
				if ($active >= $limit) {
					$log?->__invoke("active connection limit of '{$limit}' reached");
					return false;
				}
			}
			file_put_contents($state->directory . '/session.' . $key . '.' . $port, $identity);
			if ($username === '') {
				return true;
			}
			$pending = $state->directory . '/pending.' . $username;
			$attributes = is_file($pending) ? json_decode((string)file_get_contents($pending, length: 65536), true) : null;
			if (is_file($pending)) {
				unlink($pending);
			}
			if (!is_array($attributes)) {
				return true;
			}
			$radius = new RadiusAttributes($attributes);
			$pushed = $radius->pushed();
			if ($pushed !== '' && str_starts_with($configFile, '/') && file_put_contents($configFile, $pushed . "\n", FILE_APPEND) === false) {
				return false;
			}
			$device = $env['dev'] ?? $server->device();
			$rules = $radius->rules($device);
			if ($rules !== '') {
				// Stale anchors of this user's earlier sessions on the device go first (the pinned anchor sweep).
				foreach (glob($state->directory . '/anchor.' . $username . '.*') ?: [] as $old) {
					$oldPort = substr($old, strrpos($old, '.') + 1);
					if (!is_file($state->directory . '/session.' . $key . '.' . $oldPort)) {
						$this->pf(['-a', self::anchor($device, $username, $oldPort), '-F', 'rules']);
						unlink($old);
					}
				}
				$text = str_replace(['{clientip}', '{clientipv6}'], [$env['ifconfig_pool_remote_ip'] ?? '', $env['ifconfig_pool_remote_ip6'] ?? ''], $rules);
				$file = $state->directory . '/anchor.' . $username . '.' . $port;
				file_put_contents($file, $text);
				if ($this->pf(['-a', self::anchor($device, $username, $port), '-f', $file]) !== 0) {
					$log?->__invoke('the RADIUS firewall rules could not be loaded');
					return false;
				}
			}
			return true;
		});
	}

	/** @param array<string,string> $env */
	public function disconnect(string $instance, array $env): void {
		$state = $this->state($instance);
		$username = $env['username'] ?? '';
		$identity = $username !== '' ? $username : ($env['X509_0_CN'] ?? $env['common_name'] ?? '');
		$port = $env['trusted_port'] ?? $env['untrusted_port'] ?? '';
		$state->exclusive(function () use ($state, $env, $identity, $username, $port): void {
			if (preg_match('/\A[0-9]{1,5}\z/', $port) === 1) {
				$session = $state->directory . '/session.' . hash('sha256', $identity) . '.' . $port;
				if (is_file($session)) {
					unlink($session);
				}
				$anchor = $state->directory . '/anchor.' . $username . '.' . $port;
				if ($username !== '' && preg_match(self::NAME, $username) === 1 && is_file($anchor)) {
					$this->pf(['-a', self::anchor($env['dev'] ?? '', $username, $port), '-F', 'rules']);
					unlink($anchor);
				}
			}
			foreach (['ifconfig_pool_remote_ip', 'ifconfig_pool_remote_ip6'] as $name) {
				$address = $env[$name] ?? '';
				if (filter_var($address, FILTER_VALIDATE_IP) !== false) {
					$this->pf(['-k', $address]);
					$this->pf(['-K', $address]);
				}
			}
		});
	}

	public static function anchor(string $device, string $username, string $port): string {
		if (preg_match('/\Aovpns[1-9][0-9]{0,4}\z/', $device) !== 1 || preg_match(self::NAME, $username) !== 1 || preg_match('/\A[0-9]{1,5}\z/', $port) !== 1) {
			throw new InvalidArgumentException('Invalid OpenVPN client anchor.');
		}
		return "openvpn/{$device}_{$username}_{$port}";
	}

	/** Forget every session of an instance (it was restarted or retired). */
	public function clear(string $instance): void {
		$directory = $this->directory . '/' . $instance;
		if (is_dir($directory) && !is_link($directory)) {
			foreach (glob($directory . '/session.*') ?: [] as $file) {
				unlink($file);
			}
		}
	}

	private function state(string $instance): PrivateServiceState {
		if (preg_match('/\Aserver[1-9][0-9]{0,4}\z/', $instance) !== 1) {
			throw new InvalidArgumentException('Invalid OpenVPN instance name.');
		}
		if (!is_dir($this->directory) && !mkdir($this->directory, 0700) && !is_dir($this->directory)) {
			throw new \RuntimeException('Cannot create the OpenVPN session directory.');
		}
		return new PrivateServiceState($this->directory . '/' . $instance);
	}

	private function pf(array $arguments): int {
		if ($this->pfctl !== null) {
			return ($this->pfctl)($arguments);
		}
		return CommandOutput::read(['/sbin/pfctl', ...$arguments], 65536)->exitCode;
	}
}
