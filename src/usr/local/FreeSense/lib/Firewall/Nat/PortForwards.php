<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\Firewall\Aliases\AliasCatalog;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Firewall\Aliases\ForwardAliases;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Interfaces\LanAddress;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Own the ordered port_forwards section and resolve its saved LAN and WAN independently of live PF. */
final class PortForwards {
	public const int MAX_FORWARDS = 64;

	private static function section(DOMDocument $doc): ?DOMElement {
		$sections = (new DOMXPath($doc))->query('/freesense/*[local-name()="port_forwards"]');
		if ($sections->length > 1) {
			throw new InvalidArgumentException('Expected only one port forward catalog.');
		}
		return $sections->item(0);
	}

	private static function stored(?DOMElement $section): array {
		$rows = [];
		foreach ($section === null ? [] : XmlFields::elements($section) as $entry) {
			if ($entry->tagName !== 'forward' || count($rows) >= self::MAX_FORWARDS) {
				throw new InvalidArgumentException('Unexpected or excessive saved port forwards.');
			}
			$fields = [];
			foreach (XmlFields::elements($entry) as $field) {
				$key = $field->tagName;
				if (array_key_exists($key, $fields)) {
					throw new InvalidArgumentException('Repeated port forward field.');
				}
				$value = XmlFields::text($field);
				$fields[$key] = match ($key) {
					'enabled' => match ($value) { 'true' => true, 'false' => false, default => null },
					'public_port', 'public_port_end', 'target_port', 'source_port', 'source_port_end' =>
						preg_match('/\A[1-9][0-9]{0,4}\z/', $value) === 1 ? (int)$value : null,
					default => $value,
				};
			}
			$rows[] = $fields;
		}
		return self::normalize($rows);
	}

	private static function normalize(array $rows): array {
		if (!array_is_list($rows) || count($rows) > self::MAX_FORWARDS) {
			throw new InvalidField('forwards', 'Submit an ordered list of at most 64 port forwards.');
		}
		$normalized = $seen = [];
		foreach ($rows as $row) {
			if (!is_array($row)) {
				throw new InvalidField('forwards', 'Each port forward must be an object.');
			}
			$forward = PortForward::fromFields($row);
			if (isset($seen[$forward->id])) {
				throw new InvalidField('id', 'A port forward identifier occurs more than once.');
			}
			$seen[$forward->id] = $forward;
			$normalized[] = $forward->fields();
		}
		return $normalized;
	}

	private static function checkTargets(array $rows, string $lanCidr): void {
		$network = LanAddress::network($lanCidr);
		[$router] = explode('/', $lanCidr, 2);
		foreach ($rows as $row) {
			if ($row['enabled'] && ($row['target'] === $router || !LanAddress::isHostOnNetwork($row['target'], $network))) {
				throw new InvalidField('target', 'Select a usable host on the saved LAN other than the router.');
			}
		}
	}

	/** Validate the closed rows of a candidate using its saved LAN binding during replay. */
	public static function validateRows(array $rows, string $lanCidr, array $sets = []): array {
		$normalized = self::normalize($rows);
		ForwardAliases::fromInput($sets, $normalized)->checkReservations($normalized);
		self::checkTargets($normalized, $lanCidr);
		return $normalized;
	}

	private static function snapshot(DOMDocument $doc, array $rows, ForwardAliases $aliases): array {
		$inputs = [StaticNatLinks::revisionInput($doc), $rows];
		if ($aliases->input) {
			$inputs[] = $aliases->input;
		}
		$ips = array_column($rows, 'public_vip') ? self::publicAddresses($rows, VirtualIps::choices($doc, 'wan', 4)) : [];
		if ($ips) $inputs[] = $ips;
		$encoded = json_encode($inputs, JSON_THROW_ON_ERROR);
		return ['revision' => hash('sha256', "freesense-port-forwards-v1\n" . $encoded), 'forwards' => $rows] + ($ips ? ['public_vips'=>$ips] : []);
	}

	private static function publicAddresses(array $rows, array $vips): array {
		$selected = [];
		foreach (array_unique(array_column($rows, 'public_vip')) as $id) {
			$vip = $vips[$id] ?? null;
			if (($vip['role'] ?? null) !== 'wan' || str_contains($vip['address'], ':')) {
				throw new InvalidField('public_vip', 'Select a configured IPv4 WAN IP Alias.');
			}
			$selected[$id] = $vip['address'];
		}
		ksort($selected, SORT_STRING);
		return $selected;
	}

	public static function requirePublicIps(DOMDocument $doc, array $proposed): void {
		$rows = self::stored(self::section($doc));
		if (!array_column($rows, 'public_vip')) return;
		$old = self::publicAddresses($rows, VirtualIps::choices($doc, 'wan', 4));
		$new = self::publicAddresses($rows, array_column($proposed, null, 'id'));
		if ($new !== $old) throw new InvalidField('address', 'A saved port forward still references this WAN address.');
	}

	public static function draft(DOMDocument $doc): array {
		$rows = self::stored(self::section($doc));
		$aliases = ForwardAliases::fromDocument($doc, $rows);
		$aliases->checkReservations($rows);
		return self::snapshot($doc, $rows, $aliases);
	}

	/** Return only the enabled policy and its required bindings. Disabled drafts survive readdressing. */
	public static function active(DOMDocument $doc): ?array {
		$rows = self::stored(self::section($doc));
		$aliases = ForwardAliases::fromDocument($doc, $rows);
		$aliases->checkReservations($rows);
		$enabled = array_values(array_filter($rows, static fn (array $row): bool => $row['enabled']));
		if ($enabled === []) {
			return null;
		}
		$bindings = StaticNatLinks::fromDocument($doc)->input;
		self::checkTargets($enabled, $bindings['lan_cidr']);
		$sets = $rows === $enabled ? $aliases->input : ForwardAliases::fromDocument($doc, $enabled)->input;
		$public = array_column($enabled, 'public_vip') ? self::publicAddresses($enabled, VirtualIps::choices($doc, 'wan', 4)) : [];
		return $bindings + ['entries' => $enabled] + ($sets ? ['aliases' => $sets] : []) + ($public ? ['public_vips'=>$public] : []);
	}

	/** Refuse catalog edits which invalidate an enabled or disabled NAT reservation. */
	public static function checkCatalog(DOMDocument $doc, AliasCatalog $kind, AliasGraph $proposed): void {
		$rows = self::stored(self::section($doc));
		if ($rows !== []) {
			ForwardAliases::fromDocument($doc, $rows, $kind, $proposed)->checkReservations($rows);
		}
	}

	/** Compare and edit inside the caller's ConfigurationStore::editDocument transaction. */
	public static function replace(DOMDocument $doc, string $revision, array $rows): array {
		if (preg_match('/\A[a-f0-9]{64}\z/', $revision) !== 1) {
			throw new InvalidField('revision', 'Expected a port forward revision.');
		}
		$section = self::section($doc);
		$current = self::draft($doc);
		if (!hash_equals($current['revision'], $revision)) {
			throw new DomainException('Port forwards or their interface assignments changed. Refresh before saving.');
		}
		$rows = self::normalize($rows);
		$local = array_column(VirtualIps::choices($doc, 'lan', 4), 'address');
		if (array_intersect($local, array_column($rows, 'target'))) throw new InvalidField('target', 'The redirect target must be a LAN host distinct from a firewall IP Alias.');
		if (array_column($rows, 'public_vip')) self::publicAddresses($rows, VirtualIps::choices($doc, 'wan', 4));
		$aliases = ForwardAliases::fromDocument($doc, $rows);
		$aliases->checkReservations($rows);
		if (in_array(true, array_column($rows, 'enabled'), true)) {
			self::checkTargets($rows, StaticNatLinks::fromDocument($doc)->input['lan_cidr']);
		}
		if ($rows === $current['forwards']) {
			return $current;
		}
		$replacement = $doc->createElement('port_forwards');
		foreach ($rows as $row) {
			$entry = $replacement->appendChild($doc->createElement('forward'));
			foreach ($row as $key => $value) {
				$entry->appendChild($doc->createElement($key, is_bool($value) ? ($value ? 'true' : 'false') : (string)$value));
			}
		}
		if ($section === null) {
			$doc->documentElement->appendChild($replacement);
		} else {
			$doc->documentElement->replaceChild($replacement, $section);
		}
		return self::snapshot($doc, $rows, $aliases);
	}
}
