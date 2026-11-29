<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMDocument;
use DomainException;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Firewall\GatewayRuleRoutes;
use FreeSense\Firewall\IndividualGatewayRoutes;
use FreeSense\Network\Gateways\GatewayGroupGeneration;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Gateways\GatewaySource;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\PortAliasBindings;
use FreeSense\Firewall\Nat\OneToOneMappings;
use FreeSense\Firewall\Nat\OutboundMappings;
use FreeSense\Firewall\Nat\PortForwards;
use FreeSense\Management\WebUiResolution;
use FreeSense\Management\WebUiSettings;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\Network\Interfaces\InterfaceGroups;
use FreeSense\Network\Interfaces\WanLease;
use FreeSense\System\Admin\AntiLockoutGuard;
use InvalidArgumentException;
use RuntimeException;

/** Ask the owners that will read an imported document at runtime whether they accept it, without touching the system. */
final class NativeValidation {
	/** Compile the alias catalogs, filter and NAT policy. Live inputs (DHCP lease, DNS) are replaced by documentation addresses. */
	public static function error(DOMDocument $doc): ?string {
		try {
			$rules = StoredPolicy::fromDocument($doc)['rules'];
			AliasCatalog::Addresses->draft($doc);
			AliasCatalog::Ports->draft($doc);
			AliasCatalog::Addresses->validateRules($doc, $rules);
			if (PortAliasBindings::required($rules)) {
				AliasCatalog::Ports->validateRules($doc, $rules);
			}
			InterfaceGroups::catalog($doc);
			OutboundMappings::draft($doc);
			PortForwards::draft($doc);
			OneToOneMappings::draft($doc);
			StaticRouting::definitions($doc);
			GatewayGroups::entries($doc);
			// Both refuse a whole section over one unknown element.
			ResolverSettings::fromDocument($doc);
			ScopeSettings::all($doc);
			// A file without a usable management interface (the LAN, or the only interface) has no policy to compile; it cannot
			// replace an appliance's configuration (managementError).
			try {
				ApplianceTopology::of($doc)->management($doc);
			} catch (InvalidArgumentException) {
				return null;
			}
			SavedCandidate::fromDocument($doc, observe: self::lease(...), selectGroups: self::routes(...),
				lookup: static fn(array $names): array => array_fill_keys($names, [4 => ['192.0.2.1'], 6 => []]));
			return null;
		} catch (InvalidArgumentException | DomainException | RuntimeException $error) {
			return $error->getMessage();
		}
	}

	/** A stand-in for the approvals and health readings of policy routed rules: every referenced gateway as saved and usable. */
	private static function routes(DOMDocument $doc, array $ids): GatewayRuleRoutes {
		$groups = $direct = [];
		foreach ($ids as $id) {
			str_starts_with($id, 'gateway:') ? $direct[] = substr($id, 8) : $groups[] = $id;
		}
		$approval = $groups === [] ? GatewayGroupGeneration::empty()
			: GatewayGroupGeneration::candidate($doc, GatewayGroups::draft($doc)['revision'])->referenced($groups);
		$decisions = [];
		foreach ($approval->groups as $id => $group) {
			$tier = min(array_column($group->members, 'tier'));
			$paths = [];
			foreach ($group->members as $member) {
				if ($member['tier'] === $tier) {
					$link = $approval->gateways[$member['gateway']]['link'];
					$paths[$member['gateway']] = ['device' => $link['device'], 'gateway' => GatewaySource::destination($link), 'source' => $link['primary']];
				}
			}
			$decisions[$id] = ['state' => 'available', 'tier' => $tier, 'members' => array_keys($paths), 'paths' => $paths];
		}
		$individual = null;
		if ($direct !== []) {
			$links = RoutingLinks::fromDocument($doc);
			$rows = $links->defaults + array_column(StaticRouting::definitions($doc)['gateways'], null, 'id');
			$bindings = $readings = [];
			sort($direct, SORT_STRING);
			foreach ($direct as $id) {
				$link = $links->gateway($rows[$id] ?? throw new InvalidArgumentException('A rule names a gateway that does not exist.'));
				$bindings[$id] = ['link' => $link, 'monitor_disabled' => false];
				$readings[$id] = ['state' => 'ready', 'source' => $link['primary']];
			}
			$individual = IndividualGatewayRoutes::fromInput(['bindings' => $bindings, 'readings' => $readings]);
		}
		return GatewayRuleRoutes::fromSelection($approval, $decisions, $individual);
	}

	/** A stand-in for the DHCP WAN lease the running firewall observes. */
	private static function lease(DOMDocument $doc): WanLease {
		$device = trim((new \DOMXPath($doc))->evaluate('string(/freesense/interfaces/wan/if)'));
		$text = "lease {\n  interface \"$device\";\n  fixed-address 198.18.0.2;\n  option subnet-mask 255.255.255.0;\n"
			. "  option routers 198.18.0.1;\n  expire 4 2099/01/01 00:00:00;\n}\n";
		return WanLease::observation($text, $device, '198.18.0.2', 24, '198.18.0.1', time())
			?? throw new InvalidArgumentException('The DHCP WAN interface cannot be used by the firewall.');
	}

	/** An imported appliance must stay manageable: an administrator password and an interface the WebUI can listen on. */
	public static function managementError(DOMDocument $doc): ?string {
		$port = trim((new \DOMXPath($doc))->evaluate('string(/freesense/' . WebUiSettings::SECTION . '/port)'));
		$state = WebUiSettings::prerequisites($doc, $port === '' ? WebUiSettings::DEFAULT_PORT : (int)$port);
		if (!$state instanceof WebUiResolution) {
			return (new WebUiResolution($state, null, WebUiSettings::DEFAULT_PORT))->explain();
		}
		if ((new \DOMXPath($doc))->query('/freesense/system/webgui/noantilockout')->length > 0 && !(new AntiLockoutGuard())->permitsManagement($doc)) {
			return 'The anti-lockout rule is disabled and no imported rule of the management interface permits the WebUI.';
		}
		return null;
	}
}
