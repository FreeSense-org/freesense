<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Network\Gateways\GatewayGroupActivation;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\System\CommandOutput;
use Throwable;

/**
 * Gateway-group endpoint failover (1.2: a gateway event ran rc.ipsec, which reconfigured IPsec for the phase 1 entries on the
 * affected interface or gateway group, get_failover_interface() picking the live member). The gateway monitor calls follow()
 * after each health refresh; when the selected member of a group that an enabled phase 1 uses differs from the one IPsec was
 * last applied with, IPsec is applied again (`freesense-ipsec apply`, a separate process taking its own locks).
 */
final readonly class IpsecFailover {
	/** @param ?Closure():int $applyCommand runs the IPsec apply (default: the CLI) */
	public function __construct(private ConfigurationStore $store, private string $stateDirectory = IpsecApply::STATE, private ?Closure $applyCommand = null) {}

	/**
	 * The live member of each gateway group an enabled phase 1 uses, from the gateway monitor's decisions; groups without a
	 * decision are left out (IpsecEndpoints then uses the first tier).
	 * @return array<string,array{gateway:string,next_hop:string,local_address:string}>
	 */
	public static function liveSelection(ConfigurationStore $store, DOMDocument $document, int $now): array {
		$ipsec = new IpsecSection($document);
		$used = [];
		$endpoints = new IpsecEndpoints($document);
		foreach ($ipsec->phase1() as $p1) {
			$interface = IpsecSection::str($p1, 'interface');
			if (!IpsecSection::flag($p1, 'disabled') && $endpoints->isGroup($interface)) {
				$used[$interface] = true;
			}
		}
		if ($used === []) {
			return [];
		}
		try {
			$names = [];
			foreach (GatewayGroups::entries($document) as $id => $group) {
				$names[(string)$id] = $group->name;
			}
			$decisions = (new GatewayGroupActivation($store))->decisions($document, $now)['groups'] ?? [];
		} catch (Throwable) {
			return [];
		}
		return self::fromDecisions($decisions, $names, array_keys($used));
	}

	/**
	 * Pure mapping of GatewayGroupActivation::decisions() groups (id => state, members, paths) to the selection by group name.
	 * @param array<string,array<string,mixed>> $decisions @param array<string,string> $names id => name @param list<string> $used
	 * @return array<string,array{gateway:string,next_hop:string,local_address:string}>
	 */
	public static function fromDecisions(array $decisions, array $names, array $used): array {
		$live = [];
		foreach ($decisions as $id => $decision) {
			$name = $names[(string)$id] ?? null;
			if ($name === null || !in_array($name, $used, true) || ($decision['state'] ?? '') !== 'available') {
				continue;
			}
			$member = $decision['members'][0] ?? null;
			$path = is_string($member) ? ($decision['paths'][$member] ?? []) : [];
			if (!is_string($member)) {
				continue;
			}
			$live[$name] = ['gateway' => $member, 'next_hop' => is_string($path['gateway'] ?? null) ? $path['gateway'] : '',
				'local_address' => is_string($path['local_address'] ?? null) ? $path['local_address'] : ''];
		}
		ksort($live);
		return $live;
	}

	/** Record the selection IPsec was applied with (IpsecService callers). @param array<string,array<string,string>> $live */
	public function remember(array $live): void {
		if (is_dir($this->stateDirectory)) {
			PrivateFile::replace($this->stateDirectory . '/failover.json', json_encode($live, JSON_THROW_ON_ERROR));
		}
	}

	/** Called by the gateway monitor after a health refresh. @return string|null what was done */
	public function follow(int $now): ?string {
		if (!is_file($this->stateDirectory . '/applied.revision')) {
			return null;
		}
		$live = $this->store->withLockedDocument(fn(DOMDocument $doc): array => (new IpsecSection($doc))->enabled() ? self::liveSelection($this->store, $doc, $now) : []);
		$file = $this->stateDirectory . '/failover.json';
		$previous = is_file($file) ? json_decode((string)file_get_contents($file), true) : [];
		$changed = array_filter($live, static fn(array $member, string $group): bool => (($previous[$group]['gateway'] ?? null) !== $member['gateway']),
			ARRAY_FILTER_USE_BOTH);
		if ($changed === []) {
			return null;
		}
		$code = ($this->applyCommand ?? static fn(): int => CommandOutput::read(['/usr/local/sbin/freesense-ipsec', 'apply'], 65536)->exitCode)();
		return 'IPsec gateway group failover (' . implode(', ', array_map(static fn(string $g, array $m): string => "$g -> {$m['gateway']}", array_keys($changed), $changed))
			. '): ' . ($code === 0 ? 'reapplied' : 'reapply failed');
	}
}
