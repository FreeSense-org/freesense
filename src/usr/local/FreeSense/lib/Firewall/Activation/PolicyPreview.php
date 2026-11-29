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
use FreeSense\Firewall\PolicyRule;
use FreeSense\Firewall\RuleFamily;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/* Render ordered transit and local multicast permissions on their assigned links. */
final class PolicyPreview {
	public const int MAX_RULES = 1000;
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
			$rules[] = PolicyRule::fromRecord($record, $index + 1, id: $id);
		}
		return $rules;
	}

	/** @param list<PolicyRule> $rules */
	public function renderRules(array $rules, string $device, AliasTables $tables, ?NeighborDiscovery $discovery = null,
		?MulticastLinks $links = null, ?ManagementPermit $management = null, ?BroadcastLinks $broadcast = null,
		?IngressLinks $ingress = null, ?LeaseReturn $lease = null, bool $leaseClosed = false,
		?RouterAdvertisementPermit $advertisement = null, ?GroupLinks $groups = null, ?PacketTagPolicy $tags = null, ?GatewayRuleRoutes $gateways = null,
		DefaultRuleLogging $logging = new DefaultRuleLogging(), ?ReservedNetworks $reserved = null, ?Ipv6Blocking $ipv6 = null,
		?OpenVpnPolicy $vpn = null, string $automaticPasses = ''): string {
		if (!InterfaceBinding::validDevice($device)) {
			throw new InvalidArgumentException('Invalid LAN device.');
		}
		self::validateList($rules);
		$tags ??= PacketTagPolicy::forRules($rules);
		// Local services reach each other over loopback (the WebUI proxy, resolver and monitors); the default block must not cut them off.
		$lines = [$logging->deny(), self::LOOPBACK];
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
		if ($reserved !== null) {
			// The pinned order: the permits above, then the reserved-network blocks, then every user rule.
			$lines[] = rtrim($reserved->render(), "
");
		}
		$egress = [];
		$groupBytes = 0;
		$floating = [];
		$fixedLines = count($lines);
		$roles = ['lan' => $device];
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
			if ($rule->floating !== null) {
				$start = count($floating);
				foreach ($rule->floating->lines($rule, $tables, $roles, $groups?->input ?? [], $tags) as $line) {
					$line .= $description;
					$groupBytes += strlen($line) + 1;
					if ($groupBytes > FsFilterSyntax::MAX_RULE_BYTES) {
						throw new InvalidArgumentException('Expanded floating rules exceed the native policy size limit.');
					}
					$floating[] = $line;
				}
				if (count($floating) !== $start && $rule->action === 'pass' && $rule->floating->direction !== 'out') {
					$family = $rule->family->value;
					self::forward($egress, $tags, $family, 'FS_FLOAT_PASS', 'out', 'if-bound', '');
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
				: ($members ?? [$binding['device'] ?? ($role === 'lan' ? $device : throw new InvalidArgumentException('Missing selected ingress interface.'))]));
			if ($members === null && isset($binding['tunnel']) && $rule->family === RuleFamily::Ipv6) {
				// The 6rd/6to4 tunnel of the role (1.2 alias `WAN = { em0 wan_stf }`): IPv6 rules also apply to traffic arriving on it.
				$devices[] = $binding['tunnel'];
			}
			$direction = $rule->log ? 'in log quick' : 'in quick';
			$family = $rule->family->value;
			$tag = $members === null ? 'FS_' . strtoupper($role) . '_PASS' : 'FS_G_' . substr($role, 6);
			$gateway = $binding[$family] ?? null;
			$bound = $lease !== null && LeaseReturn::applies($rule);
			$routeTo = '';
			$target = $rule->routingTarget();
			if ($target !== null) {
				if ($gateways === null) throw new InvalidArgumentException('Missing approved gateway group selections.');
				$routeTo = $gateways->routeTo($target,$rule->family,$rule->gatewayUnavailable);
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
			$variants = $tags?->variants($rule, $pass ? $tag : null) ?? [$pass ? " tag $tag" : ''];
			if ($pass) {
				self::forward($egress, $tags, $family, $tag, $out, $state, $label);
			}
			foreach ($devices as $on) {
				// A PPP WAN (pppoe0, l2tp1, ...) is point-to-point: its only next hop is the current PPP peer, so `reply-to pppoe0` returns
				// replies to that peer (multi-WAN, as 1.2 did with the peer address) without binding a dynamic address into the policy.
				// pfctl accepts the bare interface form only; `(pppoe0)` without an address is a syntax error.
				$ppp = $gateway === null && $members === null && $binding !== null && preg_match('/\A(?:pppoe|pptp|l2tp|ppp)[0-9]{1,4}\z/', $on) === 1;
				$route = $target !== null ? $routeTo : ($gateway === null ? ($ppp ? " reply-to $on" : '') : " reply-to ($on $gateway)");
				foreach ($selectors as $selector) {
					$match = "$direction on $on";
					if ($bound && $leaseClosed) {
						$head = "block drop $match $selector";
						$tail = " label \"closed_$lease->label\"";
					} elseif ($rule->action === 'pass') {
						// PF evaluates a forwarded packet on both legs. Carry ingress approval to egress.
						$head = "pass $match$route $selector";
						$tail = " keep state ($state)$label";
					} else {
						$name = $members === null ? $role : 'g_' . substr($role, 6);
						$blockLabel = $role === 'lan' ? '' : " label \"fs12_ingress_$name\"";
						$head = ($rule->action === 'reject' ? 'block return' : 'block drop') . " $match $selector";
						$tail = $blockLabel;
					}
					// 1.2 negate rule: a policy-routed pass to "any" first passes VPN destinations without the gateway (filter.inc NEGATE_ROUTE).
					$negate = [];
					if ($rule->action === 'pass' && $target !== null && $vpn !== null && str_contains($selector, ' to any')) {
						foreach ($vpn->negate($family) as $network) {
							$negate[] = "pass $match " . preg_replace('/ to any(?= |$)/', ' to ' . $network, $selector, 1);
						}
					}
					foreach ($variants as $variant) {
						foreach ($negate as $exempt) {
							$exemptLine = $exempt . $variant . " keep state ($state)$label" . $description;
							$lines[] = $tags?->countLine($exemptLine) ?? $exemptLine;
						}
						$line = $head . $variant . $tail . $description;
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

	private static function forward(array &$egress, ?PacketTagPolicy $tags, string $family, string $proof, string $direction, string $state, string $label): void {
		$key = "$family $proof";
		if (isset($egress[$key])) { return; }
		if ($tags === null) {
			$egress[$key] = "pass $direction $family all tagged $proof keep state ($state)$label";
			return;
		}
		$lines = [];
		foreach ($tags->permissions($proof) as $test) {
			$lines[] = $tags->countLine("pass $direction $family all{$test['release']} keep state ($state)$label");
		}
		$egress[$key] = implode("\n", $lines);
	}

	public static function validateList(array $rules): void {
		if (!array_is_list($rules) || count($rules) > self::MAX_RULES) {
			throw new InvalidArgumentException('Expected an ordered list of up to ' . self::MAX_RULES . ' firewall rules.');
		}
	}

}
