<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Aliases\HostnameAliases;
use FreeSense\Firewall\Aliases\PortAliasBindings;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;
use FreeSense\Firewall\Automatic\HostDefaults;
use FreeSense\Firewall\Automatic\IpsecPolicy;
use FreeSense\Firewall\Automatic\Ipv6Blocking;
use FreeSense\Firewall\Automatic\LeaseReturn;
use FreeSense\Firewall\Automatic\LoginProtection;
use FreeSense\Firewall\Automatic\ManagementPermit;
use FreeSense\Firewall\Automatic\NeighborDiscovery;
use FreeSense\Firewall\Automatic\OpenVpnPolicy;
use FreeSense\Firewall\Automatic\PppServerPolicy;
use FreeSense\Firewall\Automatic\ReservedNetworks;
use FreeSense\Firewall\Automatic\RouterAdvertisementPermit;
use FreeSense\Firewall\BroadcastLinks;
use FreeSense\Firewall\ForwardPolicy;
use FreeSense\Firewall\GatewayRuleRoutes;
use FreeSense\Firewall\GroupLinks;
use FreeSense\Firewall\IngressLinks;
use FreeSense\Firewall\InterfaceSelectors;
use FreeSense\Firewall\MulticastLinks;
use FreeSense\Firewall\Nat\OneToOneMappings;
use FreeSense\Firewall\Nat\OneToOnePolicy;
use FreeSense\Firewall\Nat\OutboundMappings;
use FreeSense\Firewall\Nat\OutboundNat;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Firewall\PacketTagPolicy;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\RuleDescription;
use DOMDocument;
use DomainException;
use FreeSense\Firewall\PfOptions\PfOptions;
use FreeSense\Firewall\Automatic\ApiListenerPermits;
use FreeSense\Firewall\Aliases\UrlTables;
use FreeSense\Firewall\PfOptions\PfOptionsConfig;
use FreeSense\Network\Gateways\GatewayLoadBalancing;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\WanAddress;
use FreeSense\Network\Interfaces\WanLease;
use InvalidArgumentException;

/* Compose translation before filtering using a single configuration generation. */
final readonly class SavedCandidate {
	public array $rules;
	public array $tables;
	public string $text;
	public int $tagGuards;
	public int $oneToOneLines;
	public ?array $leaseTuple;
	public ?string $leaseLabel;
	private array $approvedRules;
	private array $validated;

	private function __construct(public string $ruleRevision, public string $natRevision, public ?string $lanDevice,
		array $rules, public ?OutboundNat $translation, public ?string $dhcpDevice, public ?NeighborDiscovery $discovery,
		private array $aliases, public ?ForwardPolicy $forwards, public ?MulticastLinks $multicast,
		public ?ManagementPermit $management, public ?BroadcastLinks $broadcast, public ?IngressLinks $ingress,
		?array $validated = null, ?array $leaseTuple = null, public bool $leaseClosed = false,
		public ?RouterAdvertisementPermit $advertisement = null, public ?GroupLinks $groups = null, private array $portSets = [],
		public ?OneToOnePolicy $oneToOne = null, public ?GatewayRuleRoutes $gatewayRoutes = null, public ?HostnameAliases $hostnames = null, public int $sourceTrackingTimeout = 0,
		public DefaultRuleLogging $logging = new DefaultRuleLogging(), public PfOptions $pfOptions = new PfOptions(),
			public ?ReservedNetworks $reserved = null, public ?Ipv6Blocking $ipv6 = null,
		public ?IpsecPolicy $ipsec = null, public ?OpenVpnPolicy $openvpn = null, public ?LoginProtection $loginProtection = null, public ?PppServerPolicy $pppServers = null,
		public ?HostDefaults $host = null, public ?ApiListenerPermits $apiListeners = null) {
		if ($lanDevice === null && $rules !== []) {
			throw new InvalidArgumentException('Rules require a resolved LAN device.');
		}
		if ($translation !== null && $translation->device === $lanDevice) {
			throw new InvalidArgumentException('NAT requires a distinct WAN device.');
		}
		if ($dhcpDevice !== null && (!InterfaceBinding::validDevice($dhcpDevice) || $dhcpDevice === $lanDevice
			|| ($translation !== null && $translation->device !== $dhcpDevice))) {
			throw new InvalidArgumentException('The WAN DHCP client requires its own assigned device.');
		}
		if ($discovery !== null && ($discovery->lanDevice !== $lanDevice
			|| ($translation !== null && $translation->device !== $discovery->wanDevice)
			|| ($dhcpDevice !== null && $dhcpDevice !== $discovery->wanDevice))) {
			throw new InvalidArgumentException('Neighbor discovery must use the assigned LAN and WAN.');
		}
		if ($forwards !== null) {
			$forwards->requirePolicyLinks($lanDevice, $translation, $dhcpDevice, $discovery);
		}
		$wanDevice = $translation?->device ?? $dhcpDevice ?? $discovery?->wanDevice ?? $forwards?->input['wan_device'];
		$oneToOne?->requirePolicyLinks($lanDevice, $wanDevice, $translation, $dhcpDevice, $forwards);
		$wanDevice ??= $oneToOne?->links->input['wan_device'];
		$multicast?->requirePolicyLinks($lanDevice, $wanDevice);
		$broadcast?->requirePolicyLinks($lanDevice, $wanDevice);
		$broadcast?->requireCompatible($multicast);
		$ingress?->requirePolicyLinks($lanDevice, $wanDevice, $multicast, $broadcast);
		$groups?->requirePolicyLinks($lanDevice, $wanDevice, [$ingress?->input ?? [], $multicast?->input ?? [], $broadcast?->input ?? []]);
		$advertisement?->requirePolicyLinks($lanDevice, $discovery);
		if ($management !== null && $management->input['device'] !== $lanDevice) {
			throw new InvalidArgumentException('The HTTPS permit requires the confirmed LAN device.');
		}
		if ($validated === null) {
			// Journal input crosses a validation boundary independently of the current configuration.
			$validated = PolicyPreview::parseRules($rules);
			$rules = array_map(static fn(PolicyRule $rule): array => $rule->compiledRecord(), $validated);
			RuleDescription::trackers($rules);
		}
		if (GatewayRuleRoutes::references($validated) !== ($gatewayRoutes?->keys() ?? [])) {
			throw new InvalidArgumentException('The rule gateway bindings must match exactly the enabled group references.');
		}
		if ($hostnames !== null) {
			$owners = $aliases + ($forwards?->selectors->tables->members ?? []) + ($translation?->tables->members ?? []);
			foreach ($hostnames->tables as $name=>$members) {
				if (($owners[$name] ?? null) !== $members) throw new InvalidArgumentException('Hostname observations do not match the confirmed address tables.');
			}
		}
		$tables = new AliasTables($aliases, $rules, $portSets);
		$this->tables = $tables->combinedNative($forwards?->selectors->tables, $translation?->tables);
		$needsLease = $dhcpDevice !== null && array_any($validated, LeaseReturn::applies(...));
		if ($needsLease !== ($leaseTuple !== null) || ($leaseClosed && !$needsLease)) {
			throw new InvalidArgumentException('Only a DHCP WAN pass can own a confirmed lease return path, and it requires one.');
		}
		$lease = $leaseTuple === null ? null : new LeaseReturn($leaseTuple, $ruleRevision, $tables);
		if ($lease !== null && ($lease->tuple['device'] !== $dhcpDevice || isset($ingress?->input['wan']['inet'])
			|| ($ingress?->input['wan']['device'] ?? null) !== $dhcpDevice)) {
			throw new InvalidArgumentException('The DHCP lease must own the selected WAN device and its IPv4 return path.');
		}
		$this->leaseTuple = $lease?->tuple;
		$this->leaseLabel = $lease?->label;
		$this->approvedRules = $rules;
		$this->validated = $validated;
		$tags = PacketTagPolicy::forRules($validated, $forwards?->proofs() ?? []);
		// The automatic non-quick passes come before the user rules (1.2 order), so a floating block decides after them.
		$withFloating = array_any($validated, static fn(PolicyRule $rule): bool => $rule->floating !== null);
		$automatic = ($withFloating ? $forwards?->egressPasses($tags) ?? '' : '') . ($ipsec?->internalPass($logging) ?? '')
			. ($host?->passes($logging) ?? '');
		$filter = $lanDevice === null ? $logging->base() . ($ipv6 === null ? '' : $ipv6->render($logging) . "\n") . $automatic
			: (new PolicyPreview())->renderRules($validated, $lanDevice, $tables, $discovery, $multicast, $management,
				$broadcast, $ingress, $lease, $leaseClosed, $advertisement, $groups, $tags, $gatewayRoutes, $logging, $reserved, $ipv6, $openvpn,
				$automatic);
		// REST API listener permits; the blocks inserted next come before them.
		if ($apiListeners !== null) $filter = $apiListeners->insertInto($filter, $logging);
		// Login protection blocks sshguard's addresses before every permit (externally owned <sshguard> table).
		if ($loginProtection !== null) $filter = $loginProtection->insertInto($filter, $logging);
		// The automatic 1.2 defaults (HostDefaults): link-local and port 0 blocks after the loopback pass.
		if ($host !== null) $filter = $host->insertInto($filter, $logging);
		$bidirectional = $oneToOne?->render($tags) ?? '';
		$this->oneToOneLines = substr_count($bidirectional, "\n");
		$this->tagGuards = $tags?->guardCount() ?? 0;
		if ($leaseClosed) {
			foreach ($validated as $index => $rule) {
				if (LeaseReturn::applies($rule)) {
					$rules[$index]['action'] = 'block';
				}
			}
		}
		$this->rules = $rules;
		// A bound dhclient renews from its current address before falling back to broadcast.
		$log = $logging->passModifier();
		$renew = $dhcpDevice === null ? '' :
			"pass out$log quick on $dhcpDevice inet proto udp from ($dhcpDevice) port 68 to any port 67 keep state (if-bound)\n";
		// A skipped row or an all-down pass can have the same native filter as another review.
		// Bind the input digest into the checked text even when PF has no routing clause to evaluate.
		$review = $gatewayRoutes === null ? '' : $gatewayRoutes->comment($rules);
		$options = ($sourceTrackingTimeout === 0 ? '' : "set timeout src.track $sourceTrackingTimeout\n") . $pfOptions->render();
		// Bind the reviewed default-pass setting even when no automatic permit currently exists.
		$logReview = $logging->pass ? "# FreeSense log default passes\n" : '';
		$this->text = $options . $logReview . $review . ($hostnames?->comment() ?? '') . AliasTables::renderNative($this->tables)
			. $pfOptions->renderScrub() . ($translation?->render() ?? '') . ($ipsec?->translation() ?? '') . ($openvpn?->translation() ?? '')
			. ($pppServers?->translation() ?? '') . ($forwards?->redirects ?? '') . ($forwards?->reflect($pfOptions->reflection) ?? '')
			. $bidirectional . ($oneToOne?->reflect($pfOptions->reflection) ?? '')
				. $pfOptions->filterText(($openvpn?->filter() ?? '') . $filter . ($forwards?->filterPasses($tags, !$withFloating) ?? '')
				. ($ipsec?->filter($logging) ?? '') . $renew);
		if (strlen($this->text) > FsFilterSyntax::MAX_RULE_BYTES) {
			throw new InvalidArgumentException('The combined native ruleset exceeds the policy size limit.');
		}
	}

	public static function fromDocument(DOMDocument $doc, bool $includeManagement = true, ?WanLease $lease = null,
		?callable $observe = null, ?callable $selectGroups = null, ?callable $lookup = null, ?callable $vhidLive = null): self {
		return self::compileDocument($doc, $includeManagement, $lease, $observe, null, $selectGroups, $lookup, $vhidLive);
	}

	/** Compare saved policy with this effective generation, independent of a new IPv4 lease observation. */
	public function matchesSavedPolicy(DOMDocument $doc): bool {
		try {
			return $this->text === self::compileDocument($doc, true, null, null, $this, null)->text;
		} catch (DomainException) {
			return false;
		}
	}

	private static function compileDocument(DOMDocument $doc, bool $includeManagement, ?WanLease $lease, ?callable $observe,
		?self $compare, ?callable $selectGroups, ?callable $lookup = null, ?callable $vhidLive = null): self {
		[$revision, $rules, $validated, $ingress] = StoredPolicy::forCompilation($doc);
		[$rules, $validated] = (new UrlTables())->withoutOpenInversions($doc, $rules, $validated);
		$lan = InterfaceBinding::forRole($doc, 'lan');
		$outbound = OutboundMappings::draft($doc);
		$mode = $outbound['mode'];
		$wan = WanAddress::validatedSettings($doc);
		$dhcpDevice = $wan !== null && $wan[1] === 'dhcp' ? $wan[0] : null;
		$tuple = $compare === null ? self::leaseForRules($doc, $dhcpDevice, $validated, $lease, $observe) : $compare->leaseTuple;
		$expanded = AliasCatalog::Addresses->forRules($doc, $rules);
		$nat = OutboundNat::plan($doc, $mode, $lan, $outbound['mappings']);
		$forwards = PortForwards::active($doc);
		$all = $expanded + ($nat['addresses'] ?? []) + ($forwards['aliases']['addresses'] ?? []);
		$hostnames = self::resolvedAliases($all, $lookup, $compare);
		return new self($revision, $outbound['revision'], $lan->device,
			$rules, OutboundNat::fromPlan($nat, $hostnames), $dhcpDevice,
			NeighborDiscovery::fromDocument($doc), $hostnames?->bind($expanded) ?? $expanded, ForwardPolicy::fromPlan($forwards, $hostnames),
			MulticastLinks::fromDocument($doc, $rules), $includeManagement ? ManagementPermit::fromDocument($doc) : null,
			BroadcastLinks::fromDocument($doc, $rules), IngressLinks::fromContext($ingress, $rules, allowLease: $tuple !== null),
			$validated, $tuple, $compare?->leaseClosed ?? false, RouterAdvertisementPermit::fromDocument($doc), GroupLinks::fromDocument($doc, $rules),
			self::portSets($doc, $rules), OneToOneMappings::active($doc),
			$compare?->gatewayRoutes ?? GatewayRuleRoutes::forRules($doc,$validated,$selectGroups), $hostnames,
			sourceTrackingTimeout: GatewayLoadBalancing::draft($doc)['source_tracking_timeout'], logging: DefaultRuleLogging::fromDocument($doc),
				pfOptions: PfOptionsConfig::compiled($doc), reserved: ReservedNetworks::fromDocument($doc), ipv6: Ipv6Blocking::fromDocument($doc),
			ipsec: IpsecPolicy::fromDocument($doc), openvpn: OpenVpnPolicy::fromDocument($doc), pppServers: PppServerPolicy::fromDocument($doc),
			loginProtection: LoginProtection::fromDocument($doc), host: HostDefaults::fromDocument($doc, $vhidLive), apiListeners: ApiListenerPermits::fromDocument($doc));
	}

	private static function resolvedAliases(array $expanded, ?callable $lookup, ?self $compare = null): ?HostnameAliases {
		$sources = HostnameAliases::sources($expanded);
		if (!$sources) return null;
		if ($compare !== null) {
			if ($compare->hostnames?->sources !== $sources) throw new DomainException('The configured hostname alias sources changed.');
			$dns = $compare->hostnames;
		} else {
			$dns = HostnameAliases::resolve($sources, lookup: $lookup);
		}
		return $dns;
	}

	private static function portSets(DOMDocument $doc, array $records): array {
		return PortAliasBindings::required($records) ? AliasCatalog::Ports->forRules($doc, $records) : [];
	}

	public static function observeLease(DOMDocument $doc): WanLease {
		$device = IngressLinks::managedDhcpWan($doc) ?? throw new DomainException('A managed DHCP WAN lease is required.');
		$devices = (new SnapshotCollector())->collect()->devices;
		InterfaceBinding::requireLinkFlags($devices, $device);
		return WanAddress::assertReady($doc, $devices)
			?? throw new DomainException('A managed DHCP WAN lease is required.');
	}

	private static function leaseForRules(DOMDocument $doc, ?string $device, array $validated, ?WanLease $lease, ?callable $observe): ?array {
		if ($device === null || !array_any($validated, LeaseReturn::applies(...))) {
			return null;
		}
		$lease ??= ($observe ?? self::observeLease(...))($doc);
		if (!$lease instanceof WanLease || $lease->expiresAt <= time() || $lease->device !== $device) {
			throw new DomainException('An unexpired lease on the assigned WAN is required to review its IPv4 pass rules.');
		}
		return LeaseReturn::observed($lease);
	}

	/** Render an unsaved list through the same filter compiler, without opening a configuration transaction. */
	public static function previewRules(DOMDocument $doc, array $records, ?callable $observe = null, ?callable $selectGroups = null, ?callable $lookup = null): string {
		$device = InterfaceBinding::forRole($doc, 'lan')->device;
		$records = InterfaceSelectors::resolve($doc, $records);
		$rules = PolicyPreview::parseRules($records);
		$context = IngressLinks::editContext($doc);
		$tuple = self::leaseForRules($doc, isset($context['wan']['lease4']) ? $context['wan']['device'] : null, $rules, null, $observe);
		$expanded = AliasCatalog::Addresses->forRules($doc, $records);
		$dns = self::resolvedAliases($expanded,$lookup);
		$tables = new AliasTables($dns?->bind($expanded) ?? $expanded, $records, self::portSets($doc, $records));
		$lease = null;
		if ($tuple !== null) {
			$normalized = array_map(static fn(PolicyRule $rule): array => $rule->compiledRecord(), $rules);
			$saved = StoredPolicy::fromDocument($doc);
			$revision = StoredPolicy::enabledRules($saved['rules']) === $normalized ? $saved['revision']
				: hash('sha256', "freesense-lease-preview-v1\n" . json_encode($normalized, JSON_THROW_ON_ERROR));
			$lease = new LeaseReturn($tuple, $revision, $tables);
		}
		$routes = GatewayRuleRoutes::forRules($doc,$rules,$selectGroups);
		return ($routes?->comment($records) ?? '') . ($dns?->comment() ?? '') . $tables->declarations() . (new PolicyPreview())->renderRules($rules, $device, $tables,
			links: MulticastLinks::fromDocument($doc, $records), broadcast: BroadcastLinks::fromDocument($doc, $records),
			ingress: IngressLinks::fromContext($context, $records, allowLease: $lease !== null), lease: $lease, groups: GroupLinks::fromDocument($doc, $records),
			gateways: $routes, logging: DefaultRuleLogging::fromDocument($doc), reserved: ReservedNetworks::fromDocument($doc), ipv6: Ipv6Blocking::fromDocument($doc));
	}

	/** Renewal of the same tuple extends the deadline without changing the reviewed generation. */
	public function matchesLease(?WanLease $lease): bool {
		return $lease !== null && $lease->expiresAt > time() && $this->leaseTuple === LeaseReturn::observed($lease);
	}

	public function closedLeasePolicy(): self {
		if ($this->leaseClosed || $this->leaseTuple === null) {
			return $this;
		}
		return new self($this->ruleRevision, $this->natRevision, $this->lanDevice, $this->approvedRules, $this->translation,
			$this->dhcpDevice, $this->discovery, $this->aliases, $this->forwards, $this->multicast, $this->management,
			$this->broadcast, $this->ingress, $this->validated, $this->leaseTuple, leaseClosed: true, advertisement: $this->advertisement,
				groups: $this->groups, portSets: $this->portSets, oneToOne: $this->oneToOne, gatewayRoutes: $this->gatewayRoutes,
				hostnames: $this->hostnames, sourceTrackingTimeout: $this->sourceTrackingTimeout, logging: $this->logging,
				pfOptions: $this->pfOptions, reserved: $this->reserved, ipv6: $this->ipv6, ipsec: $this->ipsec, openvpn: $this->openvpn,
				loginProtection: $this->loginProtection, pppServers: $this->pppServers, host: $this->host, apiListeners: $this->apiListeners);
	}

	/** Recompile the approved input with a new selection from the same gateway group owners. */
	public function withGatewayRoutes(GatewayRuleRoutes $routes): self {
		if ($this->gatewayRoutes === null || $this->gatewayRoutes->authorityDigest() !== $routes->authorityDigest()) {
			throw new DomainException('Gateway group approval changed. Review the firewall policy again.');
		}
		// Health refresh may change the active members, never the reviewed sticky setting.
		$routes = $routes->withSticky($this->gatewayRoutes->sticky)->withSkipDown($this->gatewayRoutes->skipDown);
		if ($routes->input() === $this->gatewayRoutes->input()) return $this;
		return new self($this->ruleRevision,$this->natRevision,$this->lanDevice,$this->approvedRules,$this->translation,
			$this->dhcpDevice,$this->discovery,$this->aliases,$this->forwards,$this->multicast,$this->management,
			$this->broadcast,$this->ingress,$this->validated,$this->leaseTuple,$this->leaseClosed,$this->advertisement,
			$this->groups,$this->portSets,$this->oneToOne,$routes,$this->hostnames, sourceTrackingTimeout: $this->sourceTrackingTimeout,
				logging: $this->logging, pfOptions: $this->pfOptions, reserved: $this->reserved, ipv6: $this->ipv6, ipsec: $this->ipsec,
				openvpn: $this->openvpn, loginProtection: $this->loginProtection, pppServers: $this->pppServers, host: $this->host, apiListeners: $this->apiListeners);
	}

	public function permitsCarp(): bool {
		return $this->host?->input['carp'] ?? false;
	}

	/** The same approved input with only the CARP pass added; nothing else is read from the saved draft. */
	public function withCarpPermit(): self {
		if ($this->permitsCarp()) return $this;
		$host = $this->host?->withCarp()
			?? throw new ActivationConflict('Apply the firewall policy before using a CARP address.');
		return new self($this->ruleRevision,$this->natRevision,$this->lanDevice,$this->approvedRules,$this->translation,
			$this->dhcpDevice,$this->discovery,$this->aliases,$this->forwards,$this->multicast,$this->management,
			$this->broadcast,$this->ingress,$this->validated,$this->leaseTuple,$this->leaseClosed,$this->advertisement,
			$this->groups,$this->portSets,$this->oneToOne,$this->gatewayRoutes,$this->hostnames, sourceTrackingTimeout: $this->sourceTrackingTimeout,
				logging: $this->logging, pfOptions: $this->pfOptions, reserved: $this->reserved, ipv6: $this->ipv6, ipsec: $this->ipsec,
				openvpn: $this->openvpn, loginProtection: $this->loginProtection, pppServers: $this->pppServers, host: $host, apiListeners: $this->apiListeners);
	}

	/** Refresh only the literal answers of hostnames explicitly included in the previous filter approval. */
	public function withHostnames(HostnameAliases $after): self {
		if ($this->hostnames?->sources !== $after->sources) throw new DomainException('The approved hostname alias definitions changed.');
		if ($this->hostnames->answers === $after->answers) return $this;
		$translation = OutboundNat::fromPlan($this->translation?->input(), $after);
		$forwards = ForwardPolicy::fromPlan($this->forwards?->input, $after);
		return new self($this->ruleRevision,$this->natRevision,$this->lanDevice,$this->approvedRules,$translation,
			$this->dhcpDevice,$this->discovery,$after->bind($this->aliases),$forwards,$this->multicast,$this->management,
			$this->broadcast,$this->ingress,$this->validated,$this->leaseTuple,$this->leaseClosed,$this->advertisement,
			$this->groups,$this->portSets,$this->oneToOne,$this->gatewayRoutes,$after, sourceTrackingTimeout: $this->sourceTrackingTimeout,
				logging: $this->logging, pfOptions: $this->pfOptions, reserved: $this->reserved, ipv6: $this->ipv6, ipsec: $this->ipsec,
				openvpn: $this->openvpn, loginProtection: $this->loginProtection, pppServers: $this->pppServers, host: $this->host, apiListeners: $this->apiListeners);
	}

	/** @return list<string> the downloaded tables a pass rule inverts: without their members it would pass everything */
	public function openInversions(): array {
		return array_values(array_intersect($this->urlTables(), array_merge([], ...array_map(UrlTables::invertedPasses(...), $this->rules))));
	}

	/** @return list<string> the aliases whose downloaded tables these rules reference */
	public function urlTables(): array {
		return array_map(strval(...), UrlTables::referenced($this->aliases));
	}

	public function input(): array {
		$input = ['lan' => $this->lanDevice, 'rules' => $this->approvedRules, 'nat' => $this->translation?->input()];
		if ($this->dhcpDevice !== null) {
			$input['dhcp'] = $this->dhcpDevice;
		}
		if ($this->discovery !== null) {
			$input['nd6'] = $this->discovery->input();
		}
		if ($this->portSets !== []) {
			$input['port_sets'] = $this->portSets;
		}
		if ($this->oneToOne !== null) {
			$input['one_to_one'] = $this->oneToOne->input;
		}
		if ($this->hostnames !== null) $input['hostname_aliases'] = $this->hostnames->input();
		if ($this->aliases !== []) {
			$input['tables'] = $this->aliases;
		}
		if ($this->forwards !== null) {
			$input['forwards'] = $this->forwards->input;
		}
		if ($this->multicast !== null) {
			$input['multicast'] = $this->multicast->input;
		}
		if ($this->management !== null) {
			$input['management'] = $this->management->input;
		}
		if ($this->broadcast !== null) {
			$input['broadcast'] = $this->broadcast->input;
		}
		if ($this->ingress !== null) {
			$input['ingress'] = $this->ingress->input;
		}
		if ($this->gatewayRoutes !== null) $input['gateway_routes'] = $this->gatewayRoutes->input();
		if ($this->groups !== null) {
			$input['groups'] = $this->groups->input;
		}
		if ($this->advertisement !== null) {
			$input['router_advertisement'] = $this->advertisement->input;
		}
		if ($this->leaseTuple !== null) {
			$input['lease'] = $this->leaseTuple;
			if ($this->leaseClosed) {
				$input['lease_closed'] = true;
			}
		}
		if ($this->logging->input()) $input['default_logging'] = $this->logging->input();
		if ($this->sourceTrackingTimeout > 0) $input['source_tracking_timeout'] = $this->sourceTrackingTimeout;
		if (!$this->pfOptions->isDefault()) $input['pf_options'] = $this->pfOptions->input();
		if ($this->reserved !== null) $input['reserved_networks'] = $this->reserved->input;
		if ($this->ipv6 !== null) $input['ipv6_blocked'] = $this->ipv6->input();
		if ($this->ipsec !== null) $input['ipsec'] = $this->ipsec->input;
		if ($this->openvpn !== null) $input['openvpn'] = $this->openvpn->input;
		if ($this->pppServers !== null) $input['ppp_servers'] = $this->pppServers->input;
		if ($this->loginProtection !== null) $input['login_protection'] = $this->loginProtection->input;
		if ($this->host !== null) $input['host_defaults'] = $this->host->input;
		if ($this->apiListeners !== null) $input['api_listeners'] = $this->apiListeners->input;
		return $input;
	}

	/** Restore only the bounded compiler input, independent of changes to the current configuration. */
	public static function fromInput(string $rulesRevision, string $natRevision, array $input): self {
		if (!preg_match('/\A[a-f0-9]{64}\z/', $rulesRevision) || !preg_match('/\A[a-f0-9]{64}\z/', $natRevision)
			|| array_diff(array_keys($input), ['lan', 'rules', 'nat', 'dhcp', 'nd6', 'tables', 'forwards', 'multicast', 'management',
				'broadcast', 'ingress', 'lease', 'lease_closed', 'router_advertisement', 'groups', 'port_sets', 'one_to_one', 'gateway_routes',
					'hostname_aliases', 'source_tracking_timeout', 'default_logging', 'pf_options', 'reserved_networks', 'ipv6_blocked', 'ipsec',
					'openvpn', 'login_protection', 'ppp_servers', 'host_defaults', 'api_listeners']) !== []
			|| (array_key_exists('source_tracking_timeout',$input) && (!GatewayLoadBalancing::validTimeout($input['source_tracking_timeout']) || $input['source_tracking_timeout'] === 0))
			|| (array_key_exists('groups', $input) && (!is_array($input['groups']) || $input['groups'] === []))
			|| (array_key_exists('lease', $input) && !is_array($input['lease']))
			|| (array_key_exists('lease_closed', $input) && $input['lease_closed'] !== true)
			|| (array_key_exists('ingress', $input) && (!is_array($input['ingress']) || $input['ingress'] === []))
			|| (array_key_exists('broadcast', $input) && (!is_array($input['broadcast']) || $input['broadcast'] === []))
			|| (array_key_exists('multicast', $input) && (!is_array($input['multicast']) || $input['multicast'] === []))
			|| (array_key_exists('port_sets', $input) && (!is_array($input['port_sets']) || $input['port_sets'] === []))
			|| (array_key_exists('hostname_aliases', $input) && !is_array($input['hostname_aliases']))
			|| (array_key_exists('tables', $input) && (!is_array($input['tables']) || $input['tables'] === []))
			|| !array_key_exists('lan', $input) || !array_key_exists('nat', $input)
			|| (array_key_exists('dhcp', $input) && !is_string($input['dhcp']))
			|| !is_array($input['rules'] ?? null) || ($input['lan'] !== null && !is_string($input['lan']))) {
			throw new InvalidArgumentException('Invalid saved firewall compiler input.');
		}
		return new self($rulesRevision, $natRevision, $input['lan'], $input['rules'],
			OutboundNat::fromInput($input['nat']), $input['dhcp'] ?? null,
			array_key_exists('nd6', $input) ? NeighborDiscovery::fromInput($input['nd6']) : null, $input['tables'] ?? [],
			array_key_exists('forwards', $input) ? ForwardPolicy::fromInput($input['forwards']) : null,
			MulticastLinks::fromInput($input['multicast'] ?? [], $input['rules']),
			array_key_exists('management', $input) ? ManagementPermit::fromInput($input['management']) : null,
			BroadcastLinks::fromInput($input['broadcast'] ?? [], $input['rules']), IngressLinks::fromInput($input['ingress'] ?? [], $input['rules']),
			leaseTuple: $input['lease'] ?? null, leaseClosed: $input['lease_closed'] ?? false,
			advertisement: array_key_exists('router_advertisement', $input) ? RouterAdvertisementPermit::fromInput($input['router_advertisement']) : null,
			groups: GroupLinks::fromInput($input['groups'] ?? [], $input['rules']), portSets: $input['port_sets'] ?? [],
			oneToOne: array_key_exists('one_to_one', $input) ? OneToOnePolicy::fromInput($input['one_to_one']) : null,
			gatewayRoutes: array_key_exists('gateway_routes',$input) ? GatewayRuleRoutes::fromInput($input['gateway_routes']) : null,
			hostnames: array_key_exists('hostname_aliases',$input) ? HostnameAliases::fromInput($input['hostname_aliases']) : null,
			sourceTrackingTimeout: $input['source_tracking_timeout'] ?? 0,
			logging: array_key_exists('default_logging',$input) ? DefaultRuleLogging::fromInput($input['default_logging']) : new DefaultRuleLogging(),
			pfOptions: array_key_exists('pf_options',$input) ? PfOptions::fromInput($input['pf_options']) : new PfOptions(),
			reserved: array_key_exists('reserved_networks',$input) ? ReservedNetworks::fromInput($input['reserved_networks']) : null,
			ipv6: array_key_exists('ipv6_blocked',$input) ? Ipv6Blocking::fromInput($input['ipv6_blocked']) : null,
			ipsec: array_key_exists('ipsec',$input) ? IpsecPolicy::fromInput($input['ipsec']) : null,
			openvpn: array_key_exists('openvpn',$input) ? OpenVpnPolicy::fromInput($input['openvpn']) : null,
			loginProtection: array_key_exists('login_protection',$input) ? LoginProtection::fromInput($input['login_protection']) : null,
			pppServers: array_key_exists('ppp_servers',$input) ? PppServerPolicy::fromInput($input['ppp_servers']) : null,
			host: array_key_exists('host_defaults',$input) ? HostDefaults::fromInput($input['host_defaults']) : null,
			apiListeners: array_key_exists('api_listeners',$input) ? ApiListenerPermits::fromInput($input['api_listeners']) : null);
	}

	/** Journaled permissions tied to a logical interface must still belong to that assignment before replay. */
	public function requireAssignments(DOMDocument $doc): void {
		$this->gatewayRoutes?->individual?->requireAssignments($doc);
		$this->oneToOne?->links->requireAssignments($doc);
		if ($this->translation !== null && $this->translation->mode !== 'automatic') {
			$lan = InterfaceBinding::forRole($doc, 'lan');
			$wan = InterfaceBinding::forRole($doc, 'wan');
			if ($lan->device !== $this->lanDevice || $wan->device !== $this->translation->device
				|| $lan->configuredIpv4Network() !== $this->translation->network) {
				throw new DomainException('The confirmed outbound mappings require their original LAN and WAN bindings.');
			}
		}
		$this->multicast?->requireAssignments($doc);
		$this->broadcast?->requireAssignments($doc);
		$this->management?->requireAssignments($doc);
		$this->advertisement?->requireAssignments($doc);
		$this->reserved?->requireAssignments($doc);
		$this->groups?->requireAssignments($doc, $this->approvedRules);
		if (array_any($this->approvedRules, static fn(array $rule): bool => !isset($rule['traffic']) || $rule['traffic'] === 'floating')) {
			$context = IngressLinks::editContext($doc);
			if ($this->leaseTuple !== null && !isset($context['wan']['lease4'])) {
				throw new DomainException('The confirmed DHCP return path requires the original managed WAN assignment.');
			}
			$confirmed = IngressLinks::fromContext($context, $this->approvedRules, allowLease: $this->leaseTuple !== null);
			$usesLan = array_any($this->approvedRules, static fn(array $rule): bool => (!isset($rule['traffic']) && !isset($rule['interface']))
				|| in_array('lan', $rule['interfaces'] ?? [], true));
			if ($confirmed?->input !== $this->ingress?->input || ($usesLan && ($context['lan']['device'] ?? null) !== $this->lanDevice)) {
				throw new DomainException('The assigned ingress interface or return gateway differs from the reviewed policy.');
			}
		}
	}
}
