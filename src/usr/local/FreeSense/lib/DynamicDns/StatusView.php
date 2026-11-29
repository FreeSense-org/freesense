<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use DOMDocument;

/**
 * What the lists and the dashboard show for each client: cached addresses and whether they are current. Reading it asks no
 * remote service: the address is compared with the interface's own when that is public, else the last result decides.
 */
final readonly class StatusView {
	public function __construct(private UpdateState $state, private ?SourceAddresses $sources = null) {}

	/** @return list<array<string,mixed>> */
	public function dynamicDns(DOMDocument $document): array {
		$state = $this->state->all();
		$interfaces = RecordRules::interfaces($document);
		$rows = [];
		foreach (DynamicDnsClients::all($document) as $client) {
			$entry = $state[$client->stateKey()] ?? [];
			$family = ProviderCatalog::family($client->type());
			$cached = $entry[$family === 6 ? 'ipv6' : 'ipv4'][0] ?? null;
			$rows[] = ['index' => $client->index, 'enabled' => $client->enabled(),
				'interface' => $interfaces[$client->interface()] ?? $client->interface(),
				'service' => ProviderCatalog::label($client->type()), 'hostname' => $client->hostname(),
				'description' => $client->text('descr'), 'cached' => $cached,
				'state' => $this->judge($document, $entry, $cached, $client->interface(), $family, $client->checkIpMode()),
				'message' => $entry['message'] ?? '', 'updated' => $entry['updated'] ?? null];
		}
		return $rows;
	}

	/** @return list<array<string,mixed>> */
	public function rfc2136(DOMDocument $document): array {
		$state = $this->state->all();
		$interfaces = RecordRules::interfaces($document);
		$rows = [];
		foreach (Rfc2136Clients::all($document) as $client) {
			$entry = $state[$client->stateKey()] ?? [];
			$ipv4 = $entry['ipv4'][0] ?? null;
			$ipv6 = $entry['ipv6'][0] ?? null;
			$rows[] = ['index' => $client->index, 'enabled' => $client->enabled(),
				'interface' => $interfaces[$client->interface()] ?? $client->interface(), 'server' => $client->text('server'),
				'hostname' => $client->text('host'), 'description' => $client->text('descr'), 'cached' => $ipv4, 'cached6' => $ipv6,
				'state' => $this->judge($document, $entry, $ipv4 ?? $ipv6, $client->interface(), $ipv4 !== null ? 4 : 6,
					$client->flag('usepublicip') ? 'default' : 'never'),
				'message' => $entry['message'] ?? '', 'updated' => $entry['updated'] ?? null];
		}
		return $rows;
	}

	/** updated, failed or pending (nothing sent yet). */
	private function judge(DOMDocument $document, array $entry, ?string $cached, string $interface, int $family, string $mode): string {
		if (($entry['status'] ?? '') === 'fail') return 'failed';
		if ($cached === null) return 'pending';
		$current = $this->sources?->resolve($document, $interface, $family)->address;
		if ($current !== null && ($mode === 'never' || ($mode !== 'always' && PublicAddress::isPublic($current)))) {
			return $current === $cached ? 'updated' : 'failed';
		}
		return 'updated';
	}
}
