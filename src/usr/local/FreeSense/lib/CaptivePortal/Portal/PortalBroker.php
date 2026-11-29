<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Portal;

use Closure;
use DOMDocument;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\Service\PortalRuntime;
use FreeSense\CaptivePortal\Service\ZoneNetwork;
use FreeSense\Network\Diagnostics\NeighborTable;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Config\ConfigurationStore;
use RuntimeException;
use Throwable;

/**
 * The only privileged part of the portal listener: one root process on a socket only the portal account can open. It takes
 * one bounded request per connection, checks the zone and that the client address belongs to the zone's network, looks the
 * MAC address up itself and runs the portal flow. The listener cannot name a MAC, a session of another address, or any
 * other operation.
 */
final readonly class PortalBroker {
	public const string SOCKET = '/var/run/freesense-portal/broker.sock';
	public const int MAX_REQUEST = 65536;
	public const int MAX_CHILDREN = 32;

	/**
	 * @param Closure():DOMDocument $document the saved configuration
	 * @param Closure():list<array<string,mixed>> $neighbors the ARP table
	 * @param Closure(string):string $deviceMac the MAC address of a firewall device
	 */
	public function __construct(private PortalController $controller, private Closure $document, private Closure $neighbors, private Closure $deviceMac) {}

	public static function forStore(ConfigurationStore $store): self {
		$runtime = PortalRuntime::forStore($store);
		return new self($runtime->controller, $store->document(...), static fn(): array => (new NeighborTable('arp'))->entries(),
			static function (string $device): string {
				return (new SnapshotCollector())->collect()->devices[$device]['mac'] ?? '';
			});
	}

	/** @param array<string,mixed> $message the request as the CGI entry describes it */
	public function handle(array $message): PortalReply {
		$text = static fn(string $name, int $limit): ?string => is_string($message[$name] ?? null) && strlen($message[$name]) <= $limit ? $message[$name] : null;
		$zone = $text('zone', 32);
		$ip = $text('ip', 15);
		$method = $text('method', 8);
		$host = $text('host', 262);
		$uri = $text('uri', 2048);
		if ($zone === null || $ip === null || !in_array($method, ['GET', 'HEAD', 'POST'], true) || $host === null || $uri === null
			|| !str_starts_with($uri, '/') || preg_match('/[\x00-\x20\x7F]/', $uri) === 1
			|| filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
			return PortalReply::text('Bad request.', 400);
		}
		$doc = ($this->document)();
		$element = PortalConfig::zones($doc)[$zone] ?? null;
		if ($element === null || !PortalConfig::has($element, 'enable')) return PortalReply::text('Internal error', 503);
		$filtering = !PortalConfig::has($element, 'nomacfilter');
		$interface = ZoneNetwork::holding($doc, $zone, $ip) ?? ($filtering ? null : ZoneNetwork::routed($doc, $zone));
		if ($interface === null) return PortalReply::text('This address is not served by the portal.', 403);
		$mac = null;
		foreach (($this->neighbors)() as $row) {
			if ($row['ip'] === $ip && $row['device'] === $interface['device'] && is_string($row['mac'])) $mac = strtolower($row['mac']);
		}
		$id = (int)PortalConfig::text($element, 'zoneid');
		$https = PortalConfig::has($element, 'httpslogin');
		$ports = ZoneNetwork::ports($id);
		$authority = $https ? PortalConfig::text($element, 'httpsname') . ':' . $ports['https'] : $interface['address'] . ':' . $ports['http'];
		// A request on the plain port while the zone uses HTTPS is sent to the HTTPS name.
		$secure = ($message['https'] ?? false) === true;
		$station = ($this->deviceMac)($interface['device']);
		$station = ($station === '' ? '' : "$station:") . (gethostname() ?: 'firewall');
		$fields = static fn(string $name): array => is_array($message[$name] ?? null) ? $message[$name] : [];
		return $this->controller->handle($doc, $zone, ['ip' => $ip, 'mac' => $mac, 'station' => $station], [
			'method' => $method === 'HEAD' ? 'GET' : $method, 'host' => $https && !$secure ? '' : $host, 'uri' => $uri, 'authority' => $authority,
			'https' => $https, 'get' => $fields('get'), 'post' => $fields('post'),
		]);
	}

	/** Accept one request per connection, each in its own process so a slow authentication server delays only its client. */
	public static function serve(ConfigurationStore $store, string $path = self::SOCKET): never {
		$previous = umask(0117);
		$server = @stream_socket_server('unix://' . $path, $code, $message);
		umask($previous);
		if ($server === false || !chgrp($path, 'fsportal') || !chmod($path, 0660)) throw new RuntimeException('The portal broker socket is unavailable.');
		$children = 0;
		while (true) {
			while ($children > 0 && pcntl_waitpid(-1, $status, $children >= self::MAX_CHILDREN ? 0 : WNOHANG) > 0) --$children;
			$client = @stream_socket_accept($server, 5);
			if ($client === false) continue;
			$pid = pcntl_fork();
			if ($pid > 0) {
				++$children;
				fclose($client);
				continue;
			}
			// The child (or, when no process can be started, this one) answers; database handles are opened after the fork.
			self::answer($store, $client);
			if ($pid === 0) exit(0);
		}
	}

	/** @param resource $client */
	private static function answer(ConfigurationStore $store, mixed $client): void {
		try {
			stream_set_timeout($client, 5);
			$line = stream_get_line($client, self::MAX_REQUEST, "\n");
			$message = is_string($line) ? json_decode($line, true, 8) : null;
			$reply = is_array($message) ? self::forStore($store)->handle($message) : PortalReply::text('Bad request.', 400);
		} catch (Throwable $error) {
			syslog(LOG_ERR, 'captive portal broker: ' . $error->getMessage());
			$reply = PortalReply::text('An error occurred.  Please check the system logs for more information.', 503);
		}
		$data = json_encode(['status' => $reply->status, 'headers' => $reply->headers, 'body' => base64_encode($reply->body)], JSON_THROW_ON_ERROR) . "\n";
		for ($offset = 0; $offset < strlen($data);) {
			$written = @fwrite($client, substr($data, $offset, 65536));
			if ($written === false || $written === 0) break;
			$offset += $written;
		}
		fclose($client);
	}
}
