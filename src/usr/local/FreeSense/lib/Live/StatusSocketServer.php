<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Live;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use RuntimeException;

/** Attach the common frame loop to either local credentials or the paired LAN authorization broker. */
final readonly class StatusSocketServer {
	private StatusConnections $connections;

	public function __construct(private StatusTickets $tickets, private string $origin,
		private int $port, private Closure $document, private Closure $sample,
		int $interval = 1, int $lifetime = 300, private ?Closure $system = null) {
		if (!StatusTickets::validOrigin($origin) || $port < 1 || $port > 65535) {
			throw new RuntimeException('Invalid local live service settings.');
		}
		$opening = fn (string $request): array => [...StatusWebSocket::opening($request, $this->origin, $this->port), '', $this->origin];
		$redeem = function (string $ticket): ?string {
			$binding = $this->tickets->redeem($ticket, $this->origin);
			return $binding !== null && self::permitted(($this->document)(), $binding, time()) ? $binding : null;
		};
		$this->connections = new StatusConnections($opening, $redeem, $this->poll(...), null, $interval, $lifetime);
	}

	public function run(): never {
		$listener = @stream_socket_server("tcp://127.0.0.1:{$this->port}");
		if ($listener === false) {
			throw new RuntimeException('Cannot bind the local live service.');
		}
		$this->connections->run($listener);
	}

	/** $redeem accepts (ticket, client, origin). $poll authorizes every handle and collects once for writable peers. */
	public static function serveLan(mixed $listener, callable $redeem, callable $poll, callable $release): never {
		(new StatusConnections(StatusWebSocket::lanOpening(...), $redeem(...), $poll(...), $release(...)))->run($listener);
	}

	private static function permitted(DOMDocument $document, string $binding, int $now): bool {
		return (new DOMXPath($document))->evaluate('boolean(/freesense/restapi/enable)')
			&& ApiIdentity::resume($document, $binding, $now)?->allows(ApiPermission::Interfaces) === true;
	}

	/** @param list<string> $wanted The types some writable peer subscribed to. */
	private function poll(array $handles, array $writable, int $now, array $wanted = LiveSubscription::DEFAULT): array {
		$doc = ($this->document)();
		$authorized = [];
		$grants = [];
		foreach ($handles as $binding) {
			if (self::permitted($doc, $binding, $now)) {
				$authorized[] = $binding;
				$grants[$binding] = LiveSubscription::granted(ApiIdentity::resume($doc, $binding, $now));
			}
		}
		$samples = [];
		$readers = array_intersect($authorized, $writable);
		foreach (LiveSubscription::TYPES as $type) {
			$allowed = array_filter($readers, static fn (string $binding): bool => in_array($type, $grants[$binding], true));
			if (in_array($type, $wanted, true) && $allowed !== []) {
				$samples[$type] = match ($type) {
					'interfaces' => ($this->sample)($doc),
					'system' => $this->system === null ? null : ($this->system)($now),
				};
			}
		}
		return ['authorized' => $authorized, 'grants' => $grants, 'samples' => $samples];
	}
}
