<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\Gateways\DynamicGateway;
use FreeSense\Network\Gateways\DynamicGatewaySettings;
use FreeSense\Network\Gateways\GatewayGroup;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Gateways\GatewayMonitorSettings;
use FreeSense\Network\Routing\RouteGateway;
use FreeSense\Network\Routing\RoutingLinks;
use FreeSense\Network\Routing\StaticRoute;
use FreeSense\Network\Routing\StaticRouting;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use DomainException;

/**
 * `gateways` and `staticroutes` become the 2.0 static routing catalog, gateway groups and default gateway selection. The
 * names firewall rules use are recorded in the context. The routes and group approvals are applied at the next start
 * (ImportedRouting). Runs after the interfaces and before the rules.
 */
final class RoutingConverter implements SectionConverter {
	private const array KNOWN = ['interface', 'gateway', 'name', 'weight', 'ipprotocol', 'descr', 'disabled', 'nonlocalgateway', 'monitor', 'monitor_disable',
		'action_disable', 'force_down', 'dpinger_dont_add_static_route', 'gw_down_kill_states', 'defaultgw', 'latencylow', 'latencyhigh',
		'losslow', 'losshigh', 'interval', 'loss_interval', 'time_period', 'alert_interval', 'data_payload'];
	private const array NUMBERS = ['latencylow', 'latencyhigh', 'losslow', 'losshigh', 'interval', 'loss_interval', 'time_period',
		'alert_interval', 'data_payload'];

	public function sections(): array {
		return ['gateways', 'staticroutes', 'static_routing', 'gateway_groups'];
	}

	public function convert(ImportContext $context): void {
		foreach (['static_routing', 'gateway_groups'] as $foreign) {
			if ($context->section($foreign) !== null) {
				$context->unsupported("The section \"$foreign\" is not part of a 1.2 configuration and is not imported.");
			}
		}
		foreach ($context->entries('gateways/gateway_item') as $index => $item) {
			$this->gateway($context, $item, $index);
		}
		$this->automatic($context);
		foreach ($context->entries('gateways/gateway_group') as $index => $group) {
			$this->group($context, $group, $index);
		}
		$this->defaults($context);
		foreach ($context->entries('staticroutes/route') as $index => $route) {
			$this->route($context, $route, $index);
		}
	}

	private function gateway(ImportContext $context, DOMElement $item, int $index): void {
		$name = ImportContext::text($item, 'name');
		$role = ImportContext::text($item, 'interface');
		$address = ImportContext::text($item, 'gateway');
		$family = ImportContext::text($item, 'ipprotocol') === 'inet6' ? 6 : 4;
		if (ImportContext::has($item, 'disabled')) {
			$context->note('Disabled gateways are not carried over.');
			return;
		}
		if ($address === 'dynamic' || $address === '') {
			$this->dynamic($context, $item, $name, $role, $family);
			return;
		}
		$wan = ImportContext::find($context->target->documentElement, 'interfaces/wan');
		foreach (ImportContext::children($item) as $child) {
			if (!in_array($child->tagName, self::KNOWN, true) && ImportContext::populated($child)) {
				$context->unsupported("Gateway \"$name\": the setting \"{$child->tagName}\" is not applied.");
			}
		}
		// The WAN's own gateway is the built-in System default.
		if ($role === 'wan' && $address === ImportContext::text($wan, $family === 4 ? 'upstream4' : 'upstream6')) {
			$context->gateways[$name] = 'wan' . $family;
			$this->wanDefault($context, $item, $name, $address);
			return;
		}
		$id = self::id('gateway', $index);
		$row = ['id' => $id, 'enabled' => true, 'name' => $name, 'role' => $role, 'address' => $address];
		if (ImportContext::text($item, 'descr') !== '') {
			$row['description'] = ImportContext::plain(ImportContext::text($item, 'descr'), 128);
		}
		$row += self::monitoring($item);
		if (ImportContext::has($item, 'nonlocalgateway')) {
			$row['nonlocal'] = true;
		}
		try {
			$stored = RouteGateway::row($row);
			$node = $this->record($context, 'gateway', $stored);
			$document = $this->document($context);
			StaticRouting::definitions($document);
			RoutingLinks::fromDocument($document)->gateway($stored);
			$context->gateways[$name] = $id;
		} catch (InvalidArgumentException | InvalidField | DomainException $error) {
			if (isset($node)) {
				$node->remove();
			}
			$context->unsupported("Gateway \"$name\" is not imported: " . rtrim($error->getMessage(), '.') . '.');
		}
	}

	/** @return array<string,mixed> the monitoring settings and weight of a 1.2 gateway, in 2.0 row keys */
	private static function monitoring(DOMElement $item): array {
		$row = [];
		if (ImportContext::text($item, 'monitor') !== '') {
			$row['monitor'] = ImportContext::text($item, 'monitor');
		}
		foreach (['monitor_disable' => 'monitor_disabled', 'action_disable' => 'action_disable', 'force_down' => 'force_down',
			'dpinger_dont_add_static_route' => 'dpinger_dont_add_static_route'] as $legacy => $field) {
			if (ImportContext::has($item, $legacy)) {
				$row[$field] = true;
			}
		}
		if (in_array(ImportContext::text($item, 'gw_down_kill_states'), ['none', 'down'], true)) {
			$row['gw_down_kill_states'] = ImportContext::text($item, 'gw_down_kill_states');
		}
		foreach ([...self::NUMBERS, 'weight'] as $key) {
			$value = ImportContext::text($item, $key);
			if (ctype_digit($value)) {
				$row[$key] = (int)$value;
			}
		}
		return $row;
	}

	/** The WAN gateway's weight, monitoring settings and description stay in its 1.2 item (DynamicGatewaySettings::wan()). */
	private function wanDefault(ImportContext $context, DOMElement $item, string $name, string $address): void {
		if (DynamicGatewaySettings::wan($this->document($context), str_contains($address, ':') ? 6 : 4) !== []) {
			return;
		}
		$row = self::monitoring($item);
		try {
			if (isset($row['weight'])) {
				RouteGateway::weight($row['weight']);
			}
			$stored = GatewayMonitorSettings::row(array_diff_key($row, ['weight' => true]), (string)inet_ntop((string)inet_pton($address)));
			if (isset($stored['monitor'])) {
				RoutingLinks::fromDocument($this->document($context))->requireNotLocal($stored['monitor'], 'monitor');
			}
		} catch (InvalidArgumentException | InvalidField $error) {
			$context->unsupported("Gateway \"$name\": its monitor settings are not applied: " . rtrim($error->getMessage(), '.') . '.');
			return;
		}
		// A plain item says nothing the built-in gateway does not.
		if ($stored !== [] || ($row['weight'] ?? 1) > 1 || ImportContext::text($item, 'descr') !== '') {
			$context->targetSection('gateways')->appendChild($context->target->importNode($item, true));
		}
	}

	/** 1.2 interface types whose gateway the client provides, by family. */
	private const array DYNAMIC = [4 => ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'], 6 => ['dhcp6', 'slaac', '6rd', '6to4']];

	private static function mode(ImportContext $context, string $role, int $family): ?string {
		$interface = ImportContext::find($context->target->documentElement, 'interfaces/' . $role);
		$mode = ImportContext::text($interface, $family === 4 ? 'ipaddr' : 'ipaddrv6');
		return ImportContext::has($interface, 'enable') && in_array($mode, self::DYNAMIC[$family], true) ? $mode : null;
	}

	/** A saved dynamic gateway keeps its name and monitor settings and is the interface's built-in gateway. */
	private function dynamic(ImportContext $context, DOMElement $item, string $name, string $role, int $family): void {
		if (self::mode($context, $role, $family) === null) {
			$context->note("Gateway \"$name\" has no interface that provides it and is not carried over.");
			return;
		}
		foreach (ImportContext::children($item) as $child) {
			if (!in_array($child->tagName, self::KNOWN, true) && ImportContext::populated($child)) {
				$context->unsupported("Gateway \"$name\": the setting \"{$child->tagName}\" is not applied.");
			}
		}
		$node = $context->targetSection('gateways')->appendChild($context->target->importNode($item, true));
		try {
			$saved = DynamicGatewaySettings::read($this->document($context), $name);
			GatewayMonitorSettings::row(array_intersect_key($saved, array_flip(GatewayMonitorSettings::KEYS)),
				DynamicGateway::unspecified($family));
		} catch (InvalidArgumentException | InvalidField $error) {
			$node->remove();
			$context->unsupported("Gateway \"$name\": its monitor settings are not applied: " . rtrim($error->getMessage(), '.') . '.');
		}
		$context->gateways[$name] = $role . $family;
	}

	/** The gateways 1.2 provided for dynamic interfaces without a saved entry: `<INTERFACE>_<TYPE>`. */
	private function automatic(ImportContext $context): void {
		$section = ImportContext::find($context->target->documentElement, 'interfaces');
		$disabled = [];
		foreach ($context->entries('gateways/gateway_item') as $item) {
			if (ImportContext::has($item, 'disabled')) {
				$disabled[ImportContext::text($item, 'name')] = true;
			}
		}
		foreach ($section === null ? [] : ImportContext::children($section) as $interface) {
			$role = $interface->tagName;
			foreach ([4, 6] as $family) {
				$mode = self::mode($context, $role, $family);
				if ($mode === null) {
					continue;
				}
				$description = ImportContext::text($interface, 'descr');
				$name = strtoupper(($description !== '' ? $description : $role) . '_' . $mode);
				if (!isset($context->gateways[$name]) && !isset($disabled[$name])) {
					$context->gateways[$name] = $role . $family;
				}
			}
		}
	}

	private function group(ImportContext $context, DOMElement $group, int $index): void {
		$name = ImportContext::text($group, 'name');
		$id = self::id('gateway-group', $index);
		$members = [];
		try {
			foreach (ImportContext::children($group, 'item') as $item) {
				[$gateway, $tier, $vip] = array_pad(explode('|', trim($item->textContent)), 3, '');
				if ($vip !== '' && $vip !== 'address') {
					throw new InvalidArgumentException('a member uses a virtual IP');
				}
				$members[] = ['gateway' => $context->gateways[$gateway] ?? throw new InvalidArgumentException("its member \"$gateway\" was not imported"),
					'tier' => (int)$tier];
			}
			$fields = ['id' => $id, 'name' => $name, 'trigger' => ImportContext::text($group, 'trigger') ?: 'down', 'members' => $members];
			if (ImportContext::text($group, 'descr') !== '') {
				$fields['description'] = ImportContext::plain(ImportContext::text($group, 'descr'), 128);
			}
			if (ImportContext::text($group, 'keep_failover_states') !== '') {
				$fields['keep_failover_states'] = ImportContext::text($group, 'keep_failover_states');
			}
			$valid = GatewayGroup::fromFields($fields);
			$node = $context->element($context->targetSection('gateway_groups'), 'group');
			foreach ($valid->fields() as $key => $value) {
				if ($key !== 'members') {
					$context->element($node, $key, (string)$value);
				}
			}
			foreach ($valid->members as $member) {
				$entry = $context->element($node, 'member');
				foreach ($member as $key => $value) {
					$context->element($entry, $key, (string)$value);
				}
			}
			$document = $this->document($context);
			GatewayGroups::review($document, GatewayGroups::entries($document)[$id]);
			$context->gatewayGroups[$name] = $id;
		} catch (InvalidArgumentException | InvalidField | DomainException $error) {
			if (isset($node)) {
				$section = $node->parentNode;
				$node->remove();
				if (ImportContext::children($section) === []) {
					$section->remove();
				}
			}
			$context->unsupported("Gateway group \"$name\" is not imported: " . rtrim($error->getMessage(), '.') . '.');
		}
	}

	private function defaults(ImportContext $context): void {
		foreach (DefaultGatewaySelection::KEYS as $key) {
			$name = ImportContext::text($context->section('gateways'), $key);
			// The WAN's own gateway is what Automatic selects.
			if ($name === '' || in_array($context->gateways[$name] ?? null, ['wan4', 'wan6'], true)) {
				continue;
			}
			if ($name === '-') {
				$this->noDefault($context, $key === 'defaultgw4' ? 4 : 6);
				continue;
			}
			if (!isset($context->gateways[$name]) && !isset($context->gatewayGroups[$name])) {
				$this->refusedDefault($context, $name, 'it was not imported');
				continue;
			}
			$node = $context->element($context->targetSection('gateways'), $key, $name);
			try {
				DefaultGatewaySelection::owned($this->document($context), $key === 'defaultgw4' ? 4 : 6);
			} catch (InvalidArgumentException $error) {
				$node->remove();
				$this->refusedDefault($context, $name, $error->getMessage());
			}
		}
	}

	/** Leaving a selection out means Automatic, which may send traffic somewhere the operator did not choose. */
	private function refusedDefault(ImportContext $context, string $name, string $why): void {
		$context->lost(ImportContext::ROUTING, "The default gateway selection \"$name\" cannot be applied (" . rtrim($why, '.')
			. '): 2.0 would choose Automatic. In 1.2, select Automatic or a gateway that can be imported.');
	}

	/** 1.2 "None" keeps the appliance without a default route; 2.0 has no such choice. */
	private function noDefault(ImportContext $context, int $family): void {
		$field = $family === 4 ? 'upstream4' : 'upstream6';
		$interfaces = ImportContext::find($context->target->documentElement, 'interfaces');
		$routed = array_any($interfaces === null ? [] : ImportContext::children($interfaces),
			static fn(DOMElement $interface): bool => ImportContext::has($interface, 'enable') && (ImportContext::text($interface, $field) !== ''
				|| self::mode($context, $interface->tagName, $family) !== null));
		if (!$routed || ($family === 6 && !ImportContext::has($context->section('system'), 'ipv6allow'))) {
			$context->note("The IPv$family default gateway is \"None\" in 1.2; there is no gateway that 2.0 would use instead.");
			return;
		}
		$context->lost(ImportContext::ROUTING, "The IPv$family default gateway is \"None\" in 1.2, which 2.0 does not have: the appliance would get a "
			. 'default route it did not have. In 1.2, select Automatic if that is wanted.');
	}

	private function route(ImportContext $context, DOMElement $route, int $index): void {
		$network = ImportContext::text($route, 'network');
		$gateway = ImportContext::text($route, 'gateway');
		$enabled = !ImportContext::has($route, 'disabled');
		$label = "Static route to $network via $gateway";
		try {
			$id = $context->gateways[$gateway] ?? throw new InvalidArgumentException('its gateway was not imported');
			foreach ($this->networks($context, $network) as $number => $destination) {
				$row = ['id' => self::id('route', $index) , 'destination' => $destination, 'gateway' => $id, 'enabled' => $enabled];
				if ($number > 0) {
					$row['id'] = self::id("route-$number", $index);
				}
				if (ImportContext::text($route, 'descr') !== '') {
					$row['description'] = ImportContext::plain(ImportContext::text($route, 'descr'), 128);
				}
				$node = $this->record($context, 'route', StaticRoute::row($row));
				try {
					StaticRouting::definitions($this->document($context));
				} catch (InvalidArgumentException | InvalidField $error) {
					$node->remove();
					throw $error;
				}
			}
		} catch (InvalidArgumentException | InvalidField | DomainException $error) {
			$text = "$label is not imported: " . rtrim($error->getMessage(), '.') . '.';
			if (!$enabled) {
				$context->note("Disabled: $text");
			} elseif (str_starts_with($gateway, 'Null')) {
				$context->lost(ImportContext::ROUTING, "$text It discards traffic that would otherwise leave through the default gateway. In 1.2, replace it with a block rule.");
			} else {
				$context->unsupported($text);
			}
		}
	}

	/** @return list<string> the destinations of a route: one network, or the networks of a 1.2 alias */
	private function networks(ImportContext $context, string $network): array {
		if (str_contains($network, '/')) {
			return [StaticRoute::destination((string)AliasConverter::address($network)) ?? throw new InvalidArgumentException('the destination is not a routable network')];
		}
		foreach ($context->entries('aliases/alias') as $alias) {
			if (ImportContext::text($alias, 'name') === $network) {
				$result = [];
				foreach (preg_split('/\s+/', ImportContext::text($alias, 'address'), -1, PREG_SPLIT_NO_EMPTY) as $member) {
					$literal = AliasConverter::address($member);
					$result[] = $literal === null ? null : StaticRoute::destination(str_contains($literal, '/') ? $literal
						: $literal . (str_contains($literal, ':') ? '/128' : '/32'));
				}
				if ($result !== [] && !in_array(null, $result, true)) {
					return $result;
				}
			}
		}
		throw new InvalidArgumentException('the destination is neither a network nor an alias of addresses');
	}

	private function record(ImportContext $context, string $name, array $fields): DOMElement {
		$node = $context->element($context->targetSection('static_routing'), $name);
		foreach ($fields as $key => $value) {
			$context->element($node, $key, is_bool($value) ? ($value ? '1' : '0') : (string)$value);
		}
		return $node;
	}

	private function document(ImportContext $context): \DOMDocument {
		return ConfigurationDocument::parse((string)$context->target->saveXML());
	}

	private static function id(string $kind, int $index): string {
		return substr(hash('sha256', "freesense-import-1.2\0$kind\0$index"), 0, 32);
	}
}
