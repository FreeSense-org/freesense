<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRouteReceipt;
use FreeSense\Network\VirtualIp\VirtualIpReceipt;
use FreeSense\Network\VirtualIp\VirtualIpService;
use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\System\KernelBoot;
use InvalidArgumentException;
use RuntimeException;

/** Caller enters through ConfigurationStore::withLockedDocument. This owner approves choices, never PF or FIB changes. */
final readonly class GatewayGroupActivation {
	private GatewayGroupJournal $journal;
	private GatewayMonitor $monitor;

	public function __construct(private ConfigurationStore $store, string $monitorDirectory = GatewayMonitor::DIRECTORY,
		private SnapshotCollector $interfaces = new SnapshotCollector(), private GatewaySource $source = new GatewaySource(),
		private Closure $boot = KernelBoot::current(...)) {
		$this->journal = new GatewayGroupJournal($store->directory);
		$this->monitor = new GatewayMonitor($store,$monitorDirectory);
	}

	private static function view(array $record, ?GatewayGroupGeneration $saved): array {
		return ['revision'=>$record['revision'],'approved'=>$record['approved']->digest,'saved'=>$saved?->digest,
			'pending'=>$saved?->digest !== $record['approved']->digest,'can_rollback'=>$record['previous'] !== null];
	}

	private static function saved(DOMDocument $doc, string $revision): ?GatewayGroupGeneration {
		try {
			return GatewayGroupGeneration::candidate($doc,$revision);
		} catch (InvalidArgumentException|DomainException) {
			return null;
		}
	}

	public function status(DOMDocument $doc): array {
		return self::view($this->journal->read(),self::saved($doc,GatewayGroups::draft($doc)['revision']));
	}

	/** Check independent approvals for named gateways and the independently managed System default. */
	private function sources(DOMDocument $doc, GatewayGroupGeneration $generation, bool $live, bool $allowEarlierBoot = false): array {
		$found = ['gateways'=>[], 'virtual_ips'=>[]];
		if (!$generation->gateways) return $found;
		$named = array_diff_key($generation->gateways,['wan4'=>true,'wan6'=>true]);
		$epoch = $named || $generation->virtualIps ? ($this->boot)() : null;
		$receipt = $named ? (new StaticRouteReceipt($this->store->directory))->read() : null;
		$confirmed = $receipt !== null && (($receipt['boot'] === $epoch && $receipt['pending'] === null) || ($allowEarlierBoot && $receipt['boot'] !== $epoch))
			? array_column($receipt['active']['definitions']['gateways'],null,'id') : [];
		try {
			$links = RoutingLinks::fromDocument($doc);
		} catch (InvalidArgumentException) {
			return $found;
		}
		$devices = $live || $generation->virtualIps ? $this->interfaces->collect()->devices : [];
		// A selected default gateway owns the system default route; a built-in WAN gateway is then verified on-link only.
		$selection = DefaultGatewaySelection::read($doc);
		foreach ($generation->gateways as $id=>$expected) {
			$builtin = isset($links->defaults[$id]);
			$row = $builtin ? $links->defaults[$id] : ($confirmed[$id] ?? null);
			if (!($row['enabled'] ?? false) || ($row['monitor_disabled'] ?? false) !== $expected['monitor_disabled']) continue;
			if (($row['weight'] ?? 1) !== ($generation->weights[$id] ?? 1)) continue;
			$link = $expected['link'];
			if (!$builtin && ($receipt['active']['gateways'][$id] ?? null) !== $link) continue;
			try {
				$current = $links->gateway($row);
				if (!DynamicGateway::same($current,$link)) continue;
				$link = $current;
				// Only a static WAN default is expected to be the System default route.
				$verify = $builtin && !DynamicGateway::isDynamic($link) && $link['role'] === 'wan' && $selection[DefaultGatewaySelection::KEYS[IpLiteral::parse($link['gateway'])->version()]] === '';
				$found['gateways'][$id] = $live ? $this->source->resolve($link,$verify,$devices) : true;
			} catch (InvalidArgumentException|DomainException|RuntimeException) {
				// One stale member cannot substitute another device, or disqualify unrelated groups.
			}
		}
		if (!$generation->virtualIps) return $found;
		$vipReceipt = (new VirtualIpReceipt($this->store->directory))->read();
		if ($vipReceipt['boot'] !== $epoch) return $found;
		foreach ($generation->virtualIps as $id=>$expected) {
			$row = $vipReceipt['owned'][$id] ?? null;
			if ($row === null || ($vipReceipt['active'][$id] ?? null) !== $expected || array_diff_key($row,['hardware'=>true]) !== $expected
				|| !VirtualIpReceipt::sameInterface($row,$devices)) continue;
			$locations = VirtualIpService::locations($devices,$expected['address']);
			if (count($locations) === 1 && VirtualIpReceipt::recognizes([$expected],$locations[0][0],$locations[0][1])) $found['virtual_ips'][$id] = true;
		}
		return $found;
	}

	private function requireOwners(DOMDocument $doc, GatewayGroupGeneration $target, bool $allowEarlierBoot = false): void {
		$found = $this->sources($doc,$target,false,$allowEarlierBoot);
		if (array_diff_key($target->gateways,$found['gateways'])) throw new DomainException('Review and confirm the referenced gateways on their original interfaces first.');
		if (array_diff_key($target->virtualIps,$found['virtual_ips'])) throw new DomainException('Apply the selected virtual IP on its original interface before approving this group.');
	}

	/** Group approval and firewall operations share the ConfigurationStore writer lock. */
	private function update(string $revision, callable $select): array {
		return $this->journal->update($revision,function(GatewayGroupGeneration $approved,?GatewayGroupGeneration $previous) use($select): GatewayGroupGeneration {
			$target = $select($approved,$previous);
			if ($target->digest === $approved->digest) return $target;
			$firewall = (new ActivationJournal($this->store->directory))->read();
			foreach ([$firewall['current'], $firewall['pending']['target'] ?? null] as $entry) {
				$bound = $entry['candidate']->gatewayRoutes->approval ?? null;
				if ($bound === null) continue;
				$ids = array_keys($bound->groups);
				if (array_diff_key($bound->groups,$target->groups) || $target->referenced($ids)->digest !== $bound->digest) {
					throw new DomainException('Withdraw the affected firewall gateway rules and finish any pending firewall operation before changing their approved group.');
				}
			}
			return $target;
		});
	}

	public function apply(DOMDocument $doc, string $draftRevision, string $journalRevision): array {
		$saved = null;
		$updated = $this->update($journalRevision,function(GatewayGroupGeneration $approved) use($doc,$draftRevision,&$saved): GatewayGroupGeneration {
			$draft = GatewayGroups::draft($doc);
			if (!hash_equals($draft['revision'],$draftRevision)) throw new DomainException('Gateway group settings changed. Refresh before continuing.');
			// A pure removal may never rebind retained groups, even if the operator has other gateway drafts.
			$target = $approved->withdrawal($draft['groups']);
			if ($target === null) {
				$saved = GatewayGroupGeneration::candidate($doc,$draftRevision);
				$this->requireOwners($doc,$saved);
				return $saved;
			}
			$saved = self::saved($doc,$draftRevision);
			return $target;
		});
		return self::view($updated,$saved);
	}

	public function rollback(DOMDocument $doc, string $journalRevision): array {
		$updated = $this->update($journalRevision,function(GatewayGroupGeneration $current, ?GatewayGroupGeneration $previous) use ($doc): GatewayGroupGeneration {
			if ($previous === null) throw new DomainException('No previous gateway group approval is available.');
			$this->requireOwners($doc,$previous);
			return $previous;
		});
		return self::view($updated,self::saved($doc,GatewayGroups::draft($doc)['revision']));
	}

	/** Observed group choices have no default-route, policy-rule, state-killing or local-service fallback. */
	public function decisions(DOMDocument $doc, int $now): array {
		return $this->evaluate($doc,$now,$this->journal->read()['approved'],false);
	}

	/** Caller holds the config lock for this one journal read and native observation. */
	public function ruleSelection(DOMDocument $doc, int $now, array $ids, ?string $expectedApproval = null): array {
		$approval = $this->rebound($doc,$this->journal->read()['approved']->referenced($ids));
		if ($expectedApproval !== null && !hash_equals($approval->digest,$expectedApproval)) {
			throw new DomainException('The referenced approved groups changed. Review the firewall rule again.');
		}
		// Boot restores PF before the static-route owner. Its saved binding remains authoritative;
		// evaluate() still requires this boot and the native source before selecting a named member.
		$this->requireOwners($doc,$approval,true);
		$result = $this->evaluate($doc,$now,$approval,false,true);
		return ['approval'=>$approval,'groups'=>$result['groups']];
	}

	/** Status readers see one pending flag and only the last approved group membership. */
	public function operationalStatus(DOMDocument $doc, int $now): array {
		$generation = $this->journal->read()['approved'];
		try {
			$saved = self::saved($doc,GatewayGroups::draft($doc)['revision']);
		} catch (InvalidArgumentException|DomainException) {
			$saved = null;
		}
		return ['pending'=>$saved?->digest !== $generation->digest] + $this->evaluate($doc,$now,$generation,true);
	}

	/**
	 * Members a firewall rule keeps routing to although they cannot be verified live: unmonitored, or not yet reported
	 * on (1.2 keeps no verification, and a rule must not leave by the default route while the system starts).
	 */
	private function unreported(DOMDocument $doc, GatewayGroupGeneration $generation, array $observed, array $missing): array {
		if (!$missing) return [];
		$owned = $this->sources($doc,$generation,false,true)['gateways'];
		$devices = $this->interfaces->collect()->devices;
		$result = [];
		foreach ($missing as $id=>$entry) {
			$link = $entry['link'];
			if (!isset($owned[$id], $devices[$link['device']]) || !in_array($observed[$id]['health'] ?? '', ['pending','unmonitored'], true)
				|| !DynamicGateway::resolved($link) || !GatewaySource::acceptsSource($link,$link['primary'])) continue;
			$result[$id] = ['key'=>GatewayMonitor::identity($link),'source'=>$link['primary'],'destination'=>GatewaySource::destination($link)];
		}
		return $result;
	}

	/** An approval of a dynamic gateway follows the next hop its interface client provides now. */
	private function rebound(DOMDocument $doc, GatewayGroupGeneration $approval): GatewayGroupGeneration {
		try {
			return $approval->rebound(RoutingLinks::fromDocument($doc));
		} catch (InvalidArgumentException) {
			return $approval;
		}
	}

	private function evaluate(DOMDocument $doc, int $now, GatewayGroupGeneration $generation, bool $detailed, bool $rules = false): array {
		$report = $detailed ? new GatewayGroupStatus() : null;
		if (!$generation->groups) return $report?->data() ?? ['approved'=>$generation->digest,'groups'=>[]];
		$generation = $this->rebound($doc,$generation);
		$found = $this->sources($doc,$generation,true);
		$observed = $this->monitor->groupInputs($doc,$now,true,$detailed,$rules);
		if ($rules) $found['gateways'] += $this->unreported($doc,$generation,$observed,array_diff_key($generation->gateways,$found['gateways']));
		$reviewed = [];
		foreach ($found['gateways'] as $id=>$source) {
			$disabled = $generation->gateways[$id]['monitor_disabled'];
			if (!$disabled && ($observed[$id]['health'] ?? '') !== 'pending' && ($observed[$id]['source'] ?? null) !== $source['source']) continue;
			$reviewed[$id] = ['binding'=>$source['key'],'monitor_disabled'=>$disabled];
		}
		if ($report !== null) {
			foreach ($generation->gateways as $id=>$approved) {
				$report->gateway($id,$approved,$found['gateways'][$id] ?? null,$observed[$id] ?? null);
			}
		}
		$result = [];
		foreach ($generation->groups as $id=>$group) {
			$decision = $group->select($reviewed,$observed);
			if ($report !== null) {
				$report->group($group,$decision);
				continue;
			}
			$paths = [];
			foreach ($group->members as $member) {
				$gateway = $member['gateway'];
				if (!in_array($gateway,$decision['members'],true)) continue;
				$link = $generation->gateways[$gateway]['link'];
				$vip = $member['vip'] ?? null;
				$paths[$gateway] = ['device'=>$link['device'],'gateway'=>$found['gateways'][$gateway]['destination'],
					'source'=>$found['gateways'][$gateway]['source'],'local_address'=>$vip === null ? $link['primary']
						: (isset($found['virtual_ips'][$vip]) ? $generation->virtualIps[$vip]['address'] : null)];
			}
			$result[$id] = $decision + ['paths'=>$paths];
		}
		return $report?->data() ?? ['approved'=>$generation->digest,'groups'=>$result];
	}
}
