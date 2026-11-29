<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\WakeOnLan;

use Closure;
use DOMDocument;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use InvalidArgumentException;
use RuntimeException;

/** Send magic packets to the broadcast address of an assigned interface's live IPv4 subnet. */
final readonly class Waker {
	/** @var Closure(string,int,string):bool sends one datagram: destination, port, payload */
	private Closure $send;
	/** @var Closure():InterfaceSnapshot */
	private Closure $interfaces;

	public function __construct(?Closure $interfaces = null, ?Closure $send = null) {
		$this->interfaces = $interfaces ?? static fn(): InterfaceSnapshot => (new SnapshotCollector())->collect();
		$this->send = $send ?? self::transmit(...);
	}

	/** The broadcast address used for an interface; refused when it has no IPv4 address. */
	public function destination(DOMDocument $document, string $role): string {
		$binding = InterfaceBinding::selectableBindings($document)[$role]
			?? throw new RuntimeException('A valid interface must be specified.');
		$addresses = ($this->interfaces)()->devices[$binding->device]['inet'] ?? [];
		$configured = $binding->field('ipaddr') ?? '';
		$chosen = null;
		foreach ($addresses as $entry) {
			// A /32 (a virtual or point-to-point address) has no broadcast.
			if (($entry['prefix'] ?? 32) >= 32) continue;
			if ($entry['address'] === $configured) {
				$chosen = $entry;
				break;
			}
			$chosen ??= $entry;
		}
		if ($chosen === null) {
			throw new RuntimeException('The interface has no IPv4 address, so no magic packet can be sent on it.');
		}
		return MagicPacket::broadcast($chosen['address'], $chosen['prefix']);
	}

	public function wake(DOMDocument $document, string $role, string $mac): void {
		$payload = MagicPacket::payload($mac);
		if (!($this->send)($this->destination($document, $role), MagicPacket::PORT, $payload)) {
			throw new RuntimeException('The magic packet could not be sent. Check the system log.');
		}
		syslog(LOG_NOTICE, "Wake-on-LAN: sent a magic packet to $mac on $role.");
	}

	/**
	 * Wake every saved device; one that cannot be woken does not stop the others.
	 * @return array{sent:int,failed:list<string>}
	 */
	public function wakeAll(DOMDocument $document): array {
		$sent = 0;
		$failed = [];
		foreach (WakeDevices::all($document) as $row) {
			try {
				$this->wake($document, $row['interface'], WakeDevices::normalizeMac($row['mac']));
				$sent++;
			} catch (RuntimeException | InvalidArgumentException $error) {
				$failed[] = ($row['descr'] !== '' ? $row['descr'] : $row['mac']) . ': ' . $error->getMessage();
			}
		}
		return ['sent' => $sent, 'failed' => $failed];
	}

	private static function transmit(string $address, int $port, string $payload): bool {
		$context = stream_context_create(['socket' => ['so_broadcast' => true]]);
		$socket = @stream_socket_client("udp://$address:$port", $code, $text, 2, STREAM_CLIENT_CONNECT, $context);
		if ($socket === false) return false;
		try {
			return @fwrite($socket, $payload) === strlen($payload);
		} finally {
			fclose($socket);
		}
	}
}
