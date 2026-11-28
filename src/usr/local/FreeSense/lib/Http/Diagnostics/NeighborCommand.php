<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Diagnostics;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use Closure;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Diagnostics\NeighborTable;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\CommandOutput;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use RuntimeException;

/**
 * The write actions of the ARP and NDP pages: delete one neighbor entry, or clear the table.
 * Both run only after the caller's page grant is rechecked under the configuration lock.
 */
final readonly class NeighborCommand implements SystemCommand {
	public const string DELETE_ARP = 'deleteArpEntry';
	public const string CLEAR_ARP = 'clearArpTable';
	public const string DELETE_NDP = 'deleteNdpEntry';
	public const string CLEAR_NDP = 'clearNdpTable';

	/** @param Closure(list<string>,int):CommandOutput $command */
	private function __construct(public string $operation, private string $kind, private bool $single, private Closure $command, private NetworkFacts $facts) {}

	/** @return array<string,self> */
	public static function all(?Closure $command = null, NetworkFacts $facts = new SystemInfo()): array {
		$command ??= CommandOutput::read(...);
		return [self::DELETE_ARP => new self(self::DELETE_ARP, 'arp', true, $command, $facts), self::CLEAR_ARP => new self(self::CLEAR_ARP, 'arp', false, $command, $facts),
			self::DELETE_NDP => new self(self::DELETE_NDP, 'ndp', true, $command, $facts), self::CLEAR_NDP => new self(self::CLEAR_NDP, 'ndp', false, $command, $facts)];
	}

	public function path(): string {
		return '/api/v1/diagnostics/' . $this->kind . ($this->single ? '/delete' : '/clear');
	}

	public function permission(): ApiPermission {
		return $this->kind === 'arp' ? ApiPermission::EditArpTable : ApiPermission::EditNdpTable;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = !$this->single ? [] : ['ip' => ['type' => 'string', 'required' => true, 'maxBytes' => $this->kind === 'arp' ? 15 : 64,
			'format' => $this->kind === 'arp' ? 'ipv4' : 'printableLine']];
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	/** The address exactly as the kernel prints it: an IPv4 host, or an IPv6 host with an optional interface scope. */
	private function address(string $value): string {
		if ($this->kind === 'arp') {
			if (!TextFormat::Ipv4->accepts($value)) {
				throw new InvalidField('ip', 'Enter an IPv4 address.');
			}
			return $value;
		}
		[$host, $zone] = array_pad(explode('%', $value, 2), 2, null);
		if (!TextFormat::Ipv6->accepts($host) || IpLiteral::parse($host)?->version() !== 6 || ($zone !== null && !SnapshotCollector::validDevice($zone))) {
			throw new InvalidField('ip', 'Enter an IPv6 address, with its interface after a % sign for a link-local address.');
		}
		return $value;
	}

	private function gone(string $ip): bool {
		try {
			foreach ((new NeighborTable($this->kind, facts: $this->facts))->entries() as $row) {
				if ($row['ip'] === $ip) {
					return false;
				}
			}
			return true;
		} catch (RuntimeException) {
			return false;
		}
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$label = strtoupper($this->kind);
		try {
			$ip = $this->single ? $this->address($values['ip']) : null;
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the address.');
		}
		$store->withLockedDocument(static function (DOMDocument $document) use ($authorize): void {
			$authorize($document);
		});
		$argv = match (true) {
			$this->single && $this->kind === 'arp' => ['/usr/sbin/arp', '-d', $ip],
			$this->single => ['/usr/sbin/ndp', '-d', $ip],
			$this->kind === 'arp' => ['/usr/sbin/arp', '-d', '-a'],
			default => ['/usr/sbin/ndp', '-c'],
		};
		try {
			$result = ($this->command)($argv, 4096);
		} catch (RuntimeException) {
			throw new FormError(503, 'neighbor_unavailable', "The $label table could not be changed.");
		}
		if ($this->single && ($result->exitCode !== 0 || !str_contains($result->stdout, 'deleted'))) {
			// The kernel tools exit 0 or 1 for an address that is not in the table; only the table can tell that from a failure.
			throw $this->gone($ip) ? new FormError(404, 'neighbor_not_found', "$ip is no longer in the $label table.")
				: new FormError(503, 'neighbor_unavailable', "$ip could not be deleted.");
		}
		if ($result->exitCode !== 0) {
			throw new FormError(503, 'neighbor_unavailable', "The $label table could not be cleared.");
		}
		return ['message' => $this->single ? "The $label entry for $ip was deleted." : "The $label table was cleared."];
	}
}
