<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Firewall\Activation;

use FreeSense\Firewall\Aliases\AliasTables;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;
use FreeSense\Firewall\Automatic\Ipv6Blocking;
use FreeSense\Firewall\Automatic\LeaseReturn;
use FreeSense\Firewall\Automatic\LocalBroadcastRule;
use FreeSense\Firewall\Automatic\ManagementPermit;
use FreeSense\Firewall\Automatic\NeighborDiscovery;
use FreeSense\Firewall\Automatic\OpenVpnPolicy;
use FreeSense\Firewall\Automatic\ReservedNetworks;
use FreeSense\Firewall\Automatic\RouterAdvertisementPermit;
use FreeSense\Firewall\BroadcastLinks;
use FreeSense\Firewall\GatewayRuleRoutes;
use FreeSense\Firewall\GroupLinks;
use FreeSense\Firewall\IngressLinks;
use FreeSense\Firewall\MulticastLinks;
use FreeSense\Firewall\PacketTagPolicy;
use FreeSense\Firewall\Nat\Nat64;
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\RuleFamily;
use FreeSense\Firewall\RuleOptions;
use FreeSense\Firewall\Schedules\RuleSchedules;
use FreeSense\Firewall\Shaper\ShaperPolicy;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/* Render ordered transit and local multicast permissions on their assigned links. */
final class PolicyPreview {
	public const int MAX_RULES = 5000;
	public const string DEFAULT_DENY = 'block drop all';
	public const string LOOPBACK = 'pass quick on lo0 all';

	public function render(array $rules, string $device, array $aliases = [], ?MulticastLinks $links = null,
		?BroadcastLinks $broadcast = null, ?IngressLinks $ingress = null): string {
		$validated = self::parseRules($rules);
		$tables = new AliasTables($aliases, $rules);
		return $tables->declarations() . $this->renderRules($validated, $device, $tables, links: $links, broadcast: $broadcast, ingress: $ingress);
	}

	public static function parseRules(array $records): array {
		self::validateList($records);
		$rules = [];
		foreach ($records as $index => $record) {
			$id = null;
			if (is_array($record) && isset($record['description']) && array_key_exists('id', $record)) {
				if (!is_string($record['id']) || $record['description'] === '') { throw new InvalidArgumentException('Invalid described rule identifier.'); }
				$id = $record['id'];
				unset($record['id']);
			}
			array_push($rules, ...PolicyRule::fromRecord($record, $index + 1, id: $id)->expand());
		}
		return $rules;
	}

	/** @param list<PolicyRule> $rules */
	public function renderRules(array $rules, ?string $device, AliasTables $tables, ?NeighborDiscovery $discovery = null,
		?MulticastLinks $links = null, ?ManagementPermit $management = null, ?BroadcastLinks $broadcast = null,
		?IngressLinks $ingress = null, ?LeaseReturn $lease = null, bool $leaseClosed = false,
		?RouterAdvertisementPermit $advertisement = null, ?GroupLinks $groups = null, ?PacketTagPolicy $tags = null, ?GatewayRuleRoutes $gateways = null,
		DefaultRuleLogging $logging = new DefaultRuleLogging(), ?ReservedNetworks $reserved = null, ?Ipv6Blocking $ipv6 = null,
		?OpenVpnPolicy $vpn = null, string $automaticPasses = '', array $closedSchedules = [],
		string $portal = '', ?ShaperPolicy $shaper = null, bool $floatingIpsec = false, string $packageBlocks = ''): string {
		if ($device !== null && !InterfaceBinding::validDevice($device)) {
			throw new InvalidArgumentException('Invalid LAN device.');
		}
		// Input is capped in logical records. A validated dual-family record occupies two adjacent objects here.
		$count = count($rules);
		if ($count > self::MAX_RULES && $count <= 2 * self::MAX_RULES) {
			foreach ($rules as $index => $rule) {
				if ($rule instanceof PolicyRule && $rule->mate !== null && ($rules[$index + 1] ?? null) === $rule->mate) $count--;
			}
		}
		if ($count > self::MAX_RULES || !array_is_list($rules)) {
			throw new InvalidArgumentException('Expected an ordered list of up to ' . self::MAX_RULES . ' firewall rules.');
		}
		$tags ??= PacketTagPolicy::forRules($rules);
		// Local services reach each other over loopback (the WebUI proxy, resolver and monitors); the default block must not cut them off.
		$lines = [$logging->deny(), self::LOOPBACK];
		// 1.2 "virusprot overload table": hosts that exceeded a connection rate are blocked before every permit.
		if (array_any($rules, static fn($rule): bool => $rule instanceof PolicyRule && ($rule->options?->overloads() ?? false))) {
			$lines[] = 'block drop in' . ($logging->block ? ' log' : '') . ' quick from <' . RuleOptions::OVERLOAD_TABLE . '> to any label "fs:virusprot"';
		}
		if ($ipv6 !== null) {
			// Allow IPv6 is off: after the loopback pass, every other IPv6 packet is blocked before any permit.
			$lines[] = $ipv6->render($logging);
		}
		// A WebUI with the anti-lockout rule disabled adds no line of its own.
		if ($management !== null && ($permit = rtrim($management->render($logging), "\n")) !== '') {
			$lines[] = $permit;
		}
		if ($discovery !== null) {
			$lines[] = rtrim($discovery->render($logging), "\n");
		}
		if ($advertisement !== null) {
			$lines[] = rtrim($advertisement->render($logging), "\n");
		}
		// Blocks that Optional Packages ask for (PackageHook) follow the anti-lockout and neighbour permits above, so they cannot cut
		// the administrator off, and precede everything else: an address a package lists is dropped before any user rule.
		if ($packageBlocks !== '') {
			array_push($lines, ...explode("\n", rtrim($packageBlocks, "\n")));
		}
		if ($reserved !== null) {
			// The pinned order: the permits above, then the reserved-network blocks, then every user rule.
			$lines[] = rtrim($reserved->render(), "
");
		}
		// Captive portal blocks come after the permits above and before every user and floating rule.
		if ($portal !== '') {
			array_push($lines, ...explode("\n", rtrim($portal, "\n")));
		}
		// NAT64: the parts of the well-known prefix that stand for non-global IPv4 addresses are never translated (1.2).
		$translated = array_column(array_map(static fn($rule): array => $rule instanceof PolicyRule && $rule->nat64 !== null
			? ['destination' => $rule->destination] : [], $rules), 'destination');
		array_push($lines, ...Nat64::blocks($translated, $logging->block ? ' log' : ''));
		$egress = [];
		$groupBytes = 0;
		$floating = [];
		$fixedLines = count($lines);
		$roles = $device === null ? [] : ['lan' => $device];
		foreach ($ingress?->input ?? [] as $role => $binding) {
			$roles[$role] = $binding['device'];
		}
		foreach ($groups?->input ?? [] as $members) {
			$roles += $members;
		}
		$withFloating = array_any($rules, static fn($rule): bool => $rule instanceof PolicyRule && $rule->floating !== null);
		$state = $withFloating || $tags !== null ? 'if-bound' : 'floating';
		$out = $withFloating ? 'out' : 'out quick';
		foreach ($groups?->order($rules) ?? $rules as $rule) {
			if (!$rule instanceof PolicyRule) {
				throw new InvalidArgumentException('Expected a validated firewall rule.');
			}
			$description = $rule->description?->suffix ?? '';
			// Outside its schedule a pass or block rule is not loaded at all (1.2).
			if ($rule->schedule !== null && isset($closedSchedules[$rule->schedule])) {
				continue;
			}
			// Every state of a scheduled pass carries the schedule's label, so that it ends with the window.
			$scheduled = $rule->schedule === null || $rule->action !== 'pass' ? '' : ' label "' . RuleSchedules::label($rule->schedule) . '"';
			if ($rule->floating !== null) {
				$start = count($floating);
				$route = '';
				$exempt = [];
				$routed = $rule->routingTarget();
				if ($routed !== null) {
					if ($gateways === null) throw new InvalidArgumentException('Missing approved gateway group selections.');
					$route = $gateways->routeTo($routed, $rule->nat64 === null ? $rule->family : RuleFamily::Ipv4, $rule->gatewayUnavailable);
					if ($route === null) continue;
					$exempt = $vpn?->negate($rule->family->value) ?? [];
				}
				$translation = $rule->nat64 === null ? '' : Nat64::translation($rule->nat64);
				foreach ($rule->floating->lines($rule, $tables, $roles, $groups?->input ?? [], $tags, $route, $translation, $exempt,
					$shaper?->clause($rule->shaping) ?? '') as $line) {
					$line .= $scheduled . $description;
					$groupBytes += strlen($line) + 1;
					if ($groupBytes > FsFilterSyntax::MAX_RULE_BYTES) {
						throw new InvalidArgumentException('Expanded floating rules exceed the native policy size limit.');
					}
					$floating[] = $line;
				}
				if (count($floating) !== $start && $rule->action === 'pass' && $rule->floating->direction !== 'out' && $rule->nat64 === null) {
					$family = $rule->family->value;
					$stateless = $rule->options?->stateless() ?? false;
					self::forward($egress, $tags, $family, $stateless ? PacketTagPolicy::FLOATING_STATELESS : PacketTagPolicy::FLOATING, 'out',
						$stateless ? '' : 'if-bound', '', $rule->options?->forwarding() ?? []);
				}
				continue;
			}
			if ($rule->local !== null) {
				if ($rule->local instanceof LocalBroadcastRule) {
					$lines[] = $rule->local->render($rule, $broadcast ?? throw new InvalidArgumentException('Missing broadcast link bindings.')) . $description;
					continue;
				}
				if ($links === null) {
					throw new InvalidArgumentException('Local multicast rules require their configured interface bindings.');
				}
				$lines[] = $rule->local->render($rule, $links) . $description;
				continue;
			}
			$role = $rule->interface;
			$binding = $ingress?->input[$role] ?? null;
			$members = $groups?->input[$role] ?? null;
			if ($members === []) {
				continue;
			}
			$devices = in_array($role, [IngressLinks::OPENVPN, IngressLinks::PPPOE, IngressLinks::L2TP], true) ? [$role] : ($role === IngressLinks::IPSEC ? ['enc0']
				: ($members ?? [$binding['device'] ?? ($role === 'lan' && $device !== null ? $device
					: throw new InvalidArgumentException($role === 'lan' ? 'A rule is on the LAN, and no LAN interface is assigned.'
						: 'Missing selected ingress interface.'))]));
			if ($members === null && isset($binding['tunnel']) && $rule->family === RuleFamily::Ipv6) {
				// The 6rd/6to4 tunnel of the role (1.2 alias `WAN = { em0 wan_stf }`): IPv6 rules also apply to traffic arriving on it.
				$devices[] = $binding['tunnel'];
			}
			// A match rule never ends the evaluation, so it is not quick.
			$direction = 'in' . ($rule->log ? ' log' : '') . ($rule->action === 'match' ? '' : ' quick');
			$family = $rule->family->value;
			$tag = $members === null ? 'FS_' . strtoupper($role) . '_PASS' : 'FS_G_' . substr($role, 6);
			$gateway = $binding[$family] ?? null;
			$bound = $lease !== null && LeaseReturn::applies($rule);
			$routeTo = '';
			$target = $rule->routingTarget();
			if ($target !== null) {
				if ($gateways === null) throw new InvalidArgumentException('Missing approved gateway group selections.');
				$routeTo = $gateways->routeTo($target,$rule->nat64 === null ? $rule->family : RuleFamily::Ipv4,$rule->gatewayUnavailable);
				if ($routeTo === null) continue;
			}
			$label = '';
			if ($bound) {
				if ($lease->tuple['device'] !== $devices[0] || $gateway !== null) {
					throw new InvalidArgumentException('The confirmed WAN lease differs from the selected rule interface.');
				}
				$gateway = $lease->tuple['gateway'];
				$tag = $lease->tag;
				$label = " label \"$lease->label\"";
			}
			// PF expands interface sets. Emit the concrete rules so the canonical parser can verify each line.
			$selectors = $rule->matches($tables);
			$pass = $rule->action === 'pass' && !($bound && $leaseClosed);
			// The IPsec tab may need floating states (VTI and transport tunnels).
			$ruleState = $floatingIpsec && $role === IngressLinks::IPSEC ? 'floating' : $state;
			// Without state the way out is passed without state too, under a proof of its own.
			$stateless = $pass && ($rule->options?->stateless() ?? false);
			if ($stateless) {
				$tag .= '_NOSTATE';
			}
			$variants = $tags?->variants($rule, $pass ? $tag : null, $rule->action === 'match') ?? [$pass ? " tag $tag" : ''];
			// A NAT64 pass leaves as IPv4 through the translation itself: it needs no IPv6 departure pass.
			if ($pass && $rule->nat64 === null) {
				self::forward($egress, $tags, $family, $tag, $out, $stateless ? '' : $ruleState, $label, $rule->options?->forwarding() ?? []);
			}
			foreach ($devices as $on) {
				// A PPP WAN (pppoe0, l2tp1, ...) is point-to-point: its only next hop is the current PPP peer, so `reply-to pppoe0` returns
				// replies to that peer (multi-WAN, as 1.2 did with the peer address) without binding a dynamic address into the policy.
				// pfctl accepts the bare interface form only; `(pppoe0)` without an address is a syntax error.
				$ppp = $gateway === null && $members === null && $binding !== null && preg_match('/\A(?:pppoe|pptp|l2tp|ppp)[0-9]{1,4}\z/', $on) === 1;
				$route = $target !== null ? $routeTo : ($gateway === null ? ($ppp ? " reply-to $on" : '') : " reply-to ($on $gateway)");
				// The translated packets of NAT64 are IPv4: an IPv6 reply-to would misroute them (1.2).
				if ($target === null && ($rule->options?->disablesReplyTo() || $rule->nat64 !== null)) {
					$route = '';
				}
				// The queues and limiters of the rule (1.2) sit with its other filter options.
				$options = ($rule->options?->matches() ?? '') . ($shaper?->clause($rule->shaping) ?? '');
				foreach ($selectors as $selector) {
					$match = "$direction on $on";
					if ($bound && $leaseClosed) {
						$head = "block drop $match $selector$options";
						$tail = " label \"closed_$lease->label\"";
					} elseif ($rule->action === 'pass') {
						// PF evaluates a forwarded packet on both legs. Carry ingress approval to egress.
						$head = "pass $match$route $selector$options";
						$tail = ($rule->options?->state($ruleState, $rule->lineProtocol($selector)) ?? " keep state ($ruleState)") . $label
							. ($rule->nat64 === null ? '' : Nat64::translation($rule->nat64));
					} elseif ($rule->action === 'match') {
						$head = "match $match $selector$options";
						$tail = '';
					} else {
						$name = $members === null ? $role : 'g_' . substr($role, 6);
						$blockLabel = $role === 'lan' ? '' : " label \"fs12_ingress_$name\"";
						$head = ($rule->action === 'reject' ? 'block return' : 'block drop') . " $match $selector$options";
						$tail = $blockLabel;
					}
					// 1.2 negate rule: a policy-routed pass to "any" first passes VPN destinations without the gateway (filter.inc NEGATE_ROUTE).
					$negate = [];
					if ($rule->action === 'pass' && $target !== null && $vpn !== null && str_contains($selector, ' to any')) {
						foreach ($vpn->negate($family) as $network) {
							$negate[] = "pass $match " . preg_replace('/ to any(?= |$)/', ' to ' . $network, $selector, 1) . $options;
						}
					}
					foreach ($variants as $variant) {
						foreach ($negate as $exempt) {
							$exemptLine = $exempt . $variant . ($rule->options?->state($state, $rule->lineProtocol($selector)) ?? " keep state ($state)")
								. $label . $scheduled . $description;
							$lines[] = $tags?->countLine($exemptLine) ?? $exemptLine;
						}
						$line = $head . $variant . $tail . $scheduled . $description;
						if ($members !== null || $rule->portAliases) {
							$groupBytes += strlen($line) + 1;
							if ($groupBytes > FsFilterSyntax::MAX_RULE_BYTES) {
								throw new InvalidArgumentException('Expanded interface group or port alias rules exceed the native policy size limit.');
							}
						}
						$lines[] = $tags?->countLine($line) ?? $line;
					}
				}
			}
		}
		$egress = self::forwardLines($egress, $tags);
		// The automatic non-quick passes (the firewall's own traffic, enc0) precede every user rule, as in 1.2: a later
		// floating block wins over them.
		$automatic = $automaticPasses === '' ? [] : explode("\n", rtrim($automaticPasses, "\n"));
		if ($withFloating) {
			// Tagged forwarding is a baseline on the outgoing interface. Later floating decisions can override it.
			array_splice($lines, $fixedLines, 0, array_merge(array_values($egress), $automatic, $floating));
		} else {
			array_splice($lines, $fixedLines, 0, $automatic);
			array_push($lines, ...array_values($egress));
		}
		return ($tags?->guards() ?? '') . implode("\n", $lines) . "\n";
	}

	/** One forwarding pass per family and ingress proof; it repeats the options any of its rules needs on the way out. */
	private static function forward(array &$egress, ?PacketTagPolicy $tags, string $family, string $proof, string $direction, string $state, string $label,
		array $options): void {
		$key = "$family $proof";
		// An empty state policy: this proof's packets pass without state.
		$egress[$key] ??= ['family' => $family, 'proof' => $proof, 'direction' => $direction, 'state' => $state, 'label' => $label, 'options' => []];
		$egress[$key]['options'] += $options;
	}

	/** @return array<string,string> */
	private static function forwardLines(array $egress, ?PacketTagPolicy $tags): array {
		return array_map(static function (array $pass) use ($tags): string {
			['family' => $family, 'proof' => $proof, 'direction' => $direction, 'state' => $state, 'label' => $label, 'options' => $options] = $pass;
			$match = (isset($options['allow-opts']) ? ' allow-opts' : '') . (isset($options['flags any']) ? ' flags any' : '');
			$kept = $state === '' ? ' no state' : ' keep state (' . implode(', ', [$state, ...array_values(array_filter(['sloppy', 'no-sync'],
				static fn(string $word): bool => isset($options[$word])))]) . ')';
			if ($tags === null) {
				return "pass $direction $family all$match tagged $proof$kept$label";
			}
			$lines = [];
			foreach ($tags->permissions($proof) as $test) {
				$lines[] = $tags->countLine("pass $direction $family all$match{$test['release']}$kept$label");
			}
			return implode("\n", $lines);
		}, $egress);
	}

	public static function validateList(array $rules): void {
		if (!array_is_list($rules) || count($rules) > self::MAX_RULES) {
			throw new InvalidArgumentException('Expected an ordered list of up to ' . self::MAX_RULES . ' firewall rules.');
		}
	}

}
