<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Network\Gateways\Uplinks;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Store ordered mappings separately from the independent filter rules that approve traffic. */
final class OneToOneMappings {
	public const int MAX = 1024;

	private static function section(DOMDocument $doc): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="one_to_one"]');
		if ($nodes->length > 1) throw new InvalidArgumentException('Expected one 1:1 mapping catalog.');
		return $nodes->item(0);
	}

	private static function rows(?DOMElement $section): array {
		$rows = [];
		foreach ($section === null ? [] : XmlFields::elements($section) as $entry) {
			if ($entry->tagName !== 'mapping' || count($rows) >= self::MAX) throw new InvalidArgumentException('Unexpected 1:1 mapping entry.');
			$row = [];
			foreach (XmlFields::elements($entry) as $field) {
				$key = $field->tagName;
				if (array_key_exists($key, $row)) throw new InvalidArgumentException('Repeated 1:1 mapping field.');
				$value = XmlFields::text($field);
				$row[$key] = !in_array($key, ['enabled', 'no_binat', 'internal_not', 'destination_not'], true) ? $value
					: match ($value) {'true'=>true,'false'=>false,default=>null};
			}
			$rows[] = $row;
		}
		return self::normalize($rows);
	}

	public static function normalize(array $rows): array {
		if (!array_is_list($rows) || count($rows) > self::MAX) throw new InvalidField('mappings', 'Supply at most ' . self::MAX . ' ordered 1:1 mappings.');
		$saved = [];
		foreach ($rows as $row) {
			if (!is_array($row)) throw new InvalidField('mappings', 'Supply a list of mapping objects.');
			$item = OneToOneMapping::fromFields($row)->fields;
			if (isset($saved[$item['id']])) throw new InvalidField('id', 'Mapping IDs must be unique.');
			$saved[$item['id']] = $item;
		}
		return array_values($saved);
	}

	/** Literal memberships of the destination aliases. */
	private static function aliases(DOMDocument $doc, array $rows, ?AliasGraph $graph = null): array {
		$records = array_map(static fn(array $row): array => ['source' => 'any', 'destination' => $row['destination']], $rows);
		if (!AliasGraph::references($records)) {
			return [];
		}
		$sets = $graph?->forRules($records) ?? AliasCatalog::Addresses->forRules($doc, $records);
		foreach ($sets as $name => $members) {
			if (array_any($members, static fn(string $member): bool => IpLiteral::parse($member) === null)) {
				throw new InvalidField('destination', "A 1:1 destination alias holds addresses and networks only, not $name.");
			}
		}
		return $sets;
	}

	private static function snapshot(DOMDocument $doc, array $rows): array {
		$input = [StaticNatLinks::revisionInput($doc), $rows];
		$aliases = self::aliases($doc, $rows);
		if ($aliases) {
			$input[] = $aliases;
		}
		return ['revision'=>hash('sha256', "freesense-one-to-one-v1\n" . json_encode($input, JSON_THROW_ON_ERROR)), 'mappings'=>$rows];
	}

	public static function draft(DOMDocument $doc): array {
		return self::snapshot($doc, self::rows(self::section($doc)));
	}

	/** The saved links of the enabled mappings: devices of the named interfaces and the static LAN and WAN IPv4 prefixes. */
	private static function links(DOMDocument $doc, array $rows): array {
		$lan = InterfaceBinding::forRole($doc, 'lan');
		$wan = InterfaceBinding::forRole($doc, 'wan');
		$input = ['lan_device' => $lan->device, 'wan_device' => $wan->device];
		foreach (['lan' => $lan, 'wan' => $wan] as $role => $binding) {
			try {
				$input[$role . '_cidr'] = implode('/', $binding->configuredStaticIpv4());
			} catch (InvalidArgumentException) {
				// A dynamic or missing IPv4 address: PF follows the interface.
			}
		}
		$devices = [];
		foreach ($rows as $row) {
			foreach (OneToOneMapping::fromFields($row)->roles() as $role) {
				try {
					$devices[$role] = InterfaceBinding::forRole($doc, $role)->device;
				} catch (InvalidArgumentException) {
					throw new InvalidField('interface', 'A mapping names an interface that is not assigned.');
				}
			}
		}
		ksort($devices, SORT_STRING);
		$networks = Uplinks::internalNetworks($doc);
		$uplinks = Uplinks::devices($doc);
		$reflect = [];
		foreach (InterfaceBinding::selectableBindings($doc) as $role => $binding) {
			if ($role !== 'wan' && !isset($uplinks[$role])) {
				$has6 = !in_array(strtolower(trim($binding->field('ipaddrv6') ?? '')), ['', 'none'], true);
				if (isset($networks[$role]) || $has6) {
					$reflect[$role] = [$binding->device, $networks[$role] ?? '', $has6];
				}
			}
		}
		return $input + ($devices === [] ? [] : ['devices' => $devices]) + ($reflect === [] ? [] : ['reflect' => array_values($reflect)]);
	}

	public static function applyRows(DOMDocument $doc, array $rows): ?OneToOnePolicy {
		$enabled = array_values(array_filter($rows, static fn(array $row): bool => $row['enabled']));
		if (!$enabled) {
			return null;
		}
		$aliases = self::aliases($doc, $enabled);
		return OneToOnePolicy::fromInput(self::links($doc, $enabled) + ($aliases ? ['aliases' => $aliases] : []) + ['entries'=>$enabled]);
	}

	public static function active(DOMDocument $doc): ?OneToOnePolicy {
		return self::applyRows($doc, self::rows(self::section($doc)));
	}

	public static function checkCatalog(DOMDocument $doc, AliasGraph $graph): void {
		self::aliases($doc, self::rows(self::section($doc)), $graph);
	}

	public static function replace(DOMDocument $doc, string $revision, array $rows): array {
		if (!preg_match('/\A[a-f0-9]{64}\z/', $revision)) throw new InvalidField('revision', 'Supply the current 1:1 mapping revision.');
		$current = self::draft($doc);
		if ($current['revision'] !== $revision) throw new DomainException('The 1:1 mappings or interface assignments changed.');
		$rows = self::normalize($rows);
		self::aliases($doc, $rows);
		$policy = self::applyRows($doc, $rows);
		if ($policy !== null) {
			foreach (VirtualIps::choices($doc) as $vip) {
				$policy->requireLocalAddress(InterfaceBinding::forRole($doc, $vip['role'])->device, $vip['address']);
			}
		}
		if ($current['mappings'] === $rows) return $current;
		$replacement = $doc->createElement('one_to_one');
		foreach ($rows as $row) {
			$entry = $replacement->appendChild($doc->createElement('mapping'));
			foreach ($row as $key => $value) {
				$text = is_bool($value) ? ($value ? 'true' : 'false') : $value;
				$entry->appendChild($doc->createElement($key))->appendChild($doc->createTextNode($text));
			}
		}
		$section = self::section($doc);
		if ($section === null) $doc->documentElement->appendChild($replacement);
		else $section->parentNode->replaceChild($replacement, $section);
		return self::snapshot($doc, $rows);
	}
}
