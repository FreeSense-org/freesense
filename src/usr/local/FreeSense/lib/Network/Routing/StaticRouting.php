<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\Network\Gateways\DefaultGatewaySelection;
use FreeSense\Network\Gateways\DynamicGateway;
use FreeSense\Network\Gateways\GatewayGroups;
use FreeSense\Network\Gateways\GatewayMonitorSettings;
use FreeSense\Network\IpLiteral;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Named next hops and the explicit destinations which reference them. The native receipt owns activation. */
final class StaticRouting {
	public const int MAX_GATEWAYS = 64;
	public const int MAX_ROUTES = 256;

	public static function rowFields(array $input, array $required): array {
		if (array_diff($required, array_keys($input)) || array_diff(array_keys($input), [...$required, 'description'])) {
			throw new InvalidArgumentException('Unexpected routing record fields.');
		}
		if (!is_string($input['id']) || !TextFormat::Identifier128->accepts($input['id'])) throw new InvalidField('id','Select a valid routing record.');
		if (!is_bool($input['enabled'])) throw new InvalidField('enabled','Choose whether this entry is enabled.');
		$description = $input['description'] ?? '';
		if (!is_string($description) || strlen($description) > 128 || !TextFormat::PrintableLine->accepts($description)) {
			throw new InvalidField('description','Enter one line of up to 128 bytes.');
		}
		return ['enabled'=>$input['enabled']] + ($description === '' ? [] : ['description'=>$description]);
	}

	/** Validate all stored fields independently before using a saved configuration or a native receipt. */
	public static function normalize(array $definitions): array {
		if (array_keys($definitions) !== ['gateways','routes']) throw new InvalidArgumentException('Invalid static routing catalog.');
		$normalized = ['gateways'=>[], 'routes'=>[]];
		$ids = $names = $hops = $destinations = [];
		foreach (['gateways'=>self::MAX_GATEWAYS,'routes'=>self::MAX_ROUTES] as $area=>$max) {
			if (!is_array($definitions[$area]) || !array_is_list($definitions[$area]) || count($definitions[$area]) > $max) {
				throw new InvalidArgumentException('Static routing catalog exceeds its row limit.');
			}
			foreach ($definitions[$area] as $record) {
				if (!is_array($record)) throw new InvalidArgumentException('Invalid routing record.');
				$row = $area === 'gateways' ? RouteGateway::row($record) : StaticRoute::row($record);
				if (isset($ids[$row['id']])) throw new InvalidField('id','Routing identifiers must be unique.');
				$ids[$row['id']] = true;
				if ($area === 'gateways') {
					$name = strtolower($row['name']);
					$hop = $row['role'] . '/' . $row['address'];
					if (isset($names[$name])) throw new InvalidField('name','This gateway name is already in use.');
					if (isset($hops[$hop])) throw new InvalidField('address','This next hop is already registered on the interface.');
					$names[$name] = $hops[$hop] = true;
				} elseif ($row['enabled']) {
					if (isset($destinations[$row['destination']])) throw new InvalidField('destination','An enabled static route already owns this exact destination.');
					$destinations[$row['destination']] = true;
				}
				$normalized[$area][] = $row;
			}
		}
		return $normalized;
	}

	private static function section(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="static_routing"]');
		if ($nodes->length > 1) throw new InvalidArgumentException('Duplicate static routing catalog.');
		return $nodes->item(0);
	}

	public static function definitions(DOMDocument $doc): array {
		$section = self::section($doc);
		$definitions = ['gateways'=>[],'routes'=>[]];
		foreach ($section === null ? [] : XmlFields::elements($section) as $record) {
			$area = match ($record->tagName) {
				'gateway'=>'gateways', 'route'=>'routes', default=>throw new InvalidArgumentException('Invalid static routing entry.'),
			};
			if (count($definitions[$area]) >= ($area==='gateways' ? self::MAX_GATEWAYS : self::MAX_ROUTES)) {
				throw new InvalidArgumentException('Static routing catalog exceeds its row limit.');
			}
			$row = [];
			foreach (XmlFields::elements($record) as $node) {
				$key = $node->tagName;
				if (array_key_exists($key,$row)) throw new InvalidArgumentException('Duplicate static routing field.');
				$text = XmlFields::text($node);
				if ($key === 'weight') {
					if (!preg_match('/\A[1-9][0-9]?\z/',$text)) throw new InvalidField('weight','Invalid stored gateway weight.');
					$row[$key] = (int)$text;
					continue;
				}
				if ($area === 'gateways' && isset(GatewayMonitorSettings::LIMITS[$key])) {
					if (!preg_match('/\A(?:0|[1-9][0-9]{0,8})\z/',$text)) throw new InvalidField($key,'Invalid stored gateway monitoring value.');
					$row[$key] = (int)$text;
					continue;
				}
				$row[$key] = in_array($key, ['enabled','nonlocal',...GatewayMonitorSettings::FLAGS], true) ? match ($text) {
					'1'=>true, '0'=>false, default=>throw new InvalidArgumentException('Invalid routing enable flag.'),
				} : $text;
			}
			$definitions[$area][] = $row;
		}
		return self::normalize($definitions);
	}

	private static function revision(array $definitions, RoutingLinks $links): string {
		return hash('sha256',"freesense-static-routing-v1\n".json_encode([$definitions,$links->context()], JSON_THROW_ON_ERROR));
	}

	public static function draft(DOMDocument $doc): array {
		$definitions = self::definitions($doc);
		$links = RoutingLinks::fromDocument($doc);
		$choices = [];
		foreach ([...array_values($links->defaults), ...$definitions['gateways']] as $gateway) {
			$address = in_array($gateway['address'], ['0.0.0.0', '::'], true) ? 'dynamic' : $gateway['address'];
			$choices[$gateway['id']] = $gateway['name'] . ' · ' . $address . ($gateway['enabled'] ? '' : ' (disabled)');
		}
		return ['revision'=>self::revision($definitions,$links)] + $definitions
			+ ['gatewayChoices'=>$choices,'defaultGateways'=>array_values($links->defaults),'roles'=>$links->roles(),
				'defaultSelection'=>DefaultGatewaySelection::read($doc)];
	}

	/** Resolve both the reviewed gateway identities and the route targets against one interface snapshot. */
	public static function plan(DOMDocument $doc, ?array $definitions = null): array {
		return self::resolve(RoutingLinks::fromDocument($doc),
			$definitions === null ? self::definitions($doc) : self::normalize($definitions));
	}

	public static function approved(DOMDocument $doc, ?array $definitions = null): array {
		return self::plan($doc,$definitions)['routes'];
	}

	public static function gatewayBindings(DOMDocument $doc, array $definitions): array {
		return self::plan($doc,$definitions)['gateways'];
	}

	/** Check references even for disabled rows, without requiring an unused gateway to be online. */
	public static function requireReferences(array $definitions, ?array $defaultIds = null): void {
		$named = array_column($definitions['gateways'], null, 'id');
		foreach ($definitions['routes'] as $row) {
			$id = $row['gateway'];
			$gateway = $named[$id] ?? null;
			if ($gateway === null && !($defaultIds === null ? DynamicGateway::builtinId($id) : in_array($id, $defaultIds, true))) {
				throw new InvalidField('gateway','The selected gateway is unavailable or still referenced by a saved route.');
			}
			$ipv6 = $gateway === null ? str_ends_with($id, '6') : str_contains($gateway['address'], ':');
			if ($ipv6 !== str_contains($row['destination'], ':')) {
				throw new InvalidField('gateway','The destination and gateway must use the same address family.');
			}
			if ($row['enabled'] && $gateway !== null && !$gateway['enabled']) {
				throw new InvalidField('gateway','An enabled route requires an enabled gateway.');
			}
		}
	}

	private static function resolve(RoutingLinks $links, array $definitions): array {
		self::requireReferences($definitions, array_keys($links->defaults));
		$bindings = [];
		foreach ($links->defaults as $id=>$builtin) $bindings[$id] = $links->gateway($builtin);
		foreach ($definitions['gateways'] as $row) {
			if ($row['enabled']) {
				if (isset($row['monitor'])) $links->requireNotLocal($row['monitor'],'monitor');
				$bindings[$row['id']] = $links->gateway($row);
				foreach ($links->defaults as $builtin) {
					if ($row['role'] === $builtin['role'] && $row['address'] === $builtin['address']) {
						throw new InvalidField('address','This interface already provides that default gateway as a route choice.');
					}
				}
			}
		}
		$target = [];
		foreach ($definitions['routes'] as $row) {
			// A route through a dynamic gateway without a next hop is installed once its lease or link provides one.
			if (!$row['enabled'] || (isset($bindings[$row['gateway']]) && !DynamicGateway::resolved($bindings[$row['gateway']]))) continue;
			$links->requireRemote($row['destination']);
			$target[$row['id']] = ['destination'=>$row['destination']] + $bindings[$row['gateway']];
		}
		ksort($bindings, SORT_STRING);
		ksort($target, SORT_STRING);
		return ['routes'=>$target,'gateways'=>$bindings];
	}

	public static function saveGateway(DOMDocument $doc,string $revision,?string $id,array $fields): array {
		return self::change($doc,$revision,'gateways',$id,$fields);
	}
	public static function saveRoute(DOMDocument $doc,string $revision,?string $id,array $fields): array {
		return self::change($doc,$revision,'routes',$id,$fields);
	}
	public static function removeGateway(DOMDocument $doc,string $revision,string $id): array {
		return self::change($doc,$revision,'gateways',$id,null);
	}
	public static function removeRoute(DOMDocument $doc,string $revision,string $id): array {
		return self::change($doc,$revision,'routes',$id,null);
	}

	/** Save the default gateway choice under the same reviewed revision as the gateway list. */
	public static function saveDefaults(DOMDocument $doc,string $revision,array $input): array {
		$definitions = self::definitions($doc);
		$links = RoutingLinks::fromDocument($doc);
		if (!hash_equals(self::revision($definitions,$links),$revision)) throw new DomainException('Routing settings or interface bindings changed. Review the current configuration.');
		DefaultGatewaySelection::write($doc,DefaultGatewaySelection::normalize($doc,$definitions,$input));
		return ['revision'=>self::revision($definitions,$links)];
	}

	private static function change(DOMDocument $doc,string $revision,string $area,?string $id,?array $fields): array {
		$before = self::definitions($doc);
		$links = RoutingLinks::fromDocument($doc);
		if (!hash_equals(self::revision($before,$links),$revision)) throw new DomainException('Routing settings or interface bindings changed. Review the current configuration.');
		$next = $before;
		if ($id === null) {
			$id = bin2hex(random_bytes(16));
			$index = count($next[$area]);
		} else {
			$index = array_search($id,array_column($next[$area],'id'),true);
			if ($index === false) throw new InvalidField('id','The routing entry no longer exists.');
		}
		if ($area === 'gateways' && isset($before[$area][$index])) {
			$old = $before[$area][$index];
			$retire = $fields !== null && ($fields['enabled'] ?? true) === false;
			if ($fields === null || $retire || ($fields['name'] ?? $old['name']) !== $old['name']) {
				DefaultGatewaySelection::requireUnused($doc,$old['name'],$fields === null ? 'id' : ($retire ? 'enabled' : 'name'));
			}
		}
		if ($fields === null) array_splice($next[$area], $index, 1);
		else {
			if (array_key_exists('id',$fields)) throw new InvalidField('id','The entry identifier cannot change.');
			if ($area === 'gateways' && isset($before[$area][$index]['monitor_disabled']) && !array_key_exists('monitor_disabled', $fields)) {
				$fields['monitor_disabled'] = true;
			}
			if ($area === 'gateways' && !array_key_exists('weight',$fields) && isset($before[$area][$index]['weight'])) {
				$fields['weight'] = $before[$area][$index]['weight'];
			}
			$next[$area][$index] = ['id'=>$id] + $fields;
		}
		$next = self::normalize($next);
		if ($area === 'gateways') {
			GatewayGroups::requireGatewayChange($doc,$id,$before['gateways'][$index] ?? null,$fields === null ? null : $next['gateways'][$index]);
		}
		if ($area === 'gateways' && $fields !== null && ($before[$area][$index]['name'] ?? null) !== $next[$area][$index]['name']) {
			// A change to the host's service-name database must not invalidate an existing route receipt.
			AliasGraph::requireName($next[$area][$index]['name']);
		}
		if ($fields === null || ($fields['enabled'] ?? null) === false) {
			// Withdraw a broken route before retiring its gateway even if that interface has already disappeared.
			if ($area === 'gateways') {
				foreach ($next['routes'] as $route) {
					if ($route['gateway'] !== $id) continue;
					if ($fields === null || $route['enabled']
						|| IpLiteral::parse($route['destination'])->version() !== IpLiteral::parse($next['gateways'][$index]['address'])->version()) {
						throw new InvalidField('gateway','This gateway is still referenced by a route. Review that route first.');
					}
				}
			} elseif ($fields !== null) {
				$row = $next['routes'][$index];
				$choices = $links->defaults + array_column($next['gateways'],null,'id');
				$gateway = $choices[$row['gateway']] ?? null;
				if (!$gateway || IpLiteral::parse($row['destination'])->version() !== IpLiteral::parse($gateway['address'])->version()) {
					throw new InvalidField('gateway','Select a configured gateway of the destination address family.');
				}
			}
		} else {
			self::resolve($links,$next);
		}
		if ($next !== $before) {
			$section = $doc->createElement('static_routing');
			foreach ($next as $group=>$rows) foreach ($rows as $row) {
				$node = $section->appendChild($doc->createElement($group === 'gateways' ? 'gateway' : 'route'));
				foreach ($row as $key=>$value) {
					$text = is_bool($value) ? ($value ? '1' : '0') : $value;
					$node->appendChild($doc->createElement($key))->appendChild($doc->createTextNode((string)$text));
				}
			}
			$old = self::section($doc);
			if ($old === null) $doc->documentElement->appendChild($section);
			else $old->parentNode->replaceChild($section,$old);
		}
		return ['revision'=>self::revision($next,$links),'id'=>$id];
	}
}
