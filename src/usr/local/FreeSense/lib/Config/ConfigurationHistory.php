<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Config;

use RuntimeException;

/* Keep distinct previous configurations and one reserve slot for an interrupted save. */
final class ConfigurationHistory {
	public const int DEFAULT_LIMIT = 30;
	public const int MAX_LIMIT = 100;
	private const int MAX_ARCHIVE_BYTES = 24 * 1024 * 1024;
	public const array NETWORK_SECTIONS = [
		'interfaces'=>'Interfaces', 'vlans'=>'VLANs', 'qinqs'=>'QinQs', 'gifs'=>'GIFs', 'gres'=>'GREs', 'vxlans'=>'VXLANs', 'bridges'=>'Bridges', 'laggs'=>'LAGGs', 'interface_groups'=>'Interface groups', 'virtualip'=>'Virtual IPs', 'virtualip_carp_maintenancemode'=>'CARP maintenance mode',
		'static_routing'=>'Routing', 'gateway_groups'=>'Gateway Groups', 'firewall'=>'Firewall rules', 'nat'=>'NAT', 'aliases'=>'Aliases',
		'unbound'=>'DNS Resolver', 'dhcpd'=>'DHCP',
	];

	private function __construct(private array $entries, private ?int $limit = null) {}

	public static function read(string $path): self {
		if (is_link($path)) {
			throw new RuntimeException('Unsafe configuration history file.');
		}
		if (!file_exists($path)) {
			return new self([]);
		}
		if (!is_file($path) || (fileperms($path) & 0777) !== 0600) {
			throw new RuntimeException('Configuration history requires a private regular file.');
		}
		$data = file_get_contents($path, length: self::MAX_ARCHIVE_BYTES + 1);
		$legacyPrefix = is_string($data) && str_starts_with($data, '[');
		if ($legacyPrefix && strlen($data) > self::MAX_ARCHIVE_BYTES) {
			// Existing local archives had no byte cap. Keep them readable until their next write.
			$data = file_get_contents($path);
		}
		if ($data === false || (!$legacyPrefix && strlen($data) > self::MAX_ARCHIVE_BYTES)) {
			throw new RuntimeException('Configuration history exceeds the storage limit.');
		}
		$archive = json_decode($data, flags: JSON_THROW_ON_ERROR);
		$previousFormat = is_array($archive);
		if (!$previousFormat && (!$archive instanceof \stdClass
			|| !property_exists($archive, 'limit') || !property_exists($archive, 'entries') || count(get_object_vars($archive)) !== 2)) {
			throw new RuntimeException('Invalid configuration history format.');
		}
		$limit = $previousFormat ? null : $archive->limit;
		$entries = $previousFormat ? $archive : $archive->entries;
		if (($limit !== null && (!is_int($limit) || $limit < 0 || $limit > self::MAX_LIMIT))
			|| !is_array($entries) || !array_is_list($entries)
			|| count($entries) > ($limit ?? self::DEFAULT_LIMIT) + 1) {
			throw new RuntimeException('Invalid configuration history.');
		}
		foreach ($entries as &$entry) {
			if (!$entry instanceof \stdClass || !is_string($entry->xml ?? null) || !is_int($entry->time ?? null)
				|| ($entry->sha256 ?? null) !== hash('sha256', $entry->xml)) {
				throw new RuntimeException('Configuration history verification failed.');
			}
			ConfigurationDocument::parse($entry->xml);
			$entry = get_object_vars($entry);
			// An attribution that does not verify is dropped, the backup itself stays usable.
			$note = ['user' => $entry['user'] ?? null, 'description' => $entry['description'] ?? null];
			unset($entry['user'], $entry['description']);
			if (ChangeAttribution::valid($note)) $entry += $note;
		}
		unset($entry);
		return new self($entries, $limit);
	}

	/** @param array{user:string,description:string}|null $note who made this configuration and what they did */
	public function remember(string $xml, ?array $note = null): ?string {
		$limit = $this->limit ?? self::DEFAULT_LIMIT;
		if ($limit === 0) {
			return null;
		}
		$hash = hash('sha256', $xml);
		$known = array_values(array_filter($this->entries, static fn(array $entry): bool => $entry['sha256'] === $hash))[0] ?? [];
		$entries = array_filter($this->entries, static fn(array $entry): bool => $entry['sha256'] !== $hash);
		if ($note !== null && !ChangeAttribution::valid($note)) $note = null;
		$note ??= isset($known['user']) ? ['user' => $known['user'], 'description' => $known['description']] : null;
		array_unshift($entries, ['sha256' => $hash, 'time' => time(), 'xml' => $xml] + ($note ?? []));
		return $this->encode(array_slice($entries, 0, $limit + 1), $this->limit);
	}

	public function retention(): array {
		return ['limit' => $this->limit, 'defaultLimit' => self::DEFAULT_LIMIT, 'maximumLimit' => self::MAX_LIMIT,
			'editRevision' => hash('sha256', 'configuration-history-limit/' . ($this->limit ?? 'default'))];
	}

	public function withLimit(string $current, ?int $limit): string {
		if ($limit !== null && ($limit < 0 || $limit > self::MAX_LIMIT)) {
			throw new \InvalidArgumentException('Invalid configuration history limit.');
		}
		$entries = array_slice(array_values($this->previous($current)), 0, $limit ?? self::DEFAULT_LIMIT);
		return $this->encode($entries, $limit);
	}

	private function encode(array $entries, ?int $limit): string {
		$prefix = '{"limit":' . ($limit ?? 'null') . ',"entries":[';
		$remaining = self::MAX_ARCHIVE_BYTES - strlen($prefix) - 2;
		$rows = [];
		foreach ($entries as $entry) {
			// An unusually large snapshot can be skipped while retaining earlier usable backups.
			if (strlen($entry['xml']) > $remaining) {
				continue;
			}
			$row = json_encode($entry, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
			$length = strlen($row) + ($rows === [] ? 0 : 1);
			if ($length <= $remaining) {
				$rows[] = $row;
				$remaining -= $length;
			}
		}
		return $prefix . implode(',', $rows) . ']}';
	}

	/** Map short content identifiers to timestamps without exposing the configuration. */
	public function descriptions(string $current): array {
		$result = [];
		foreach ($this->previous($current) as $id => $entry) {
			$result[$id] = gmdate('Y-m-d H:i:s \U\T\C', $entry['time']);
		}
		return $result;
	}

	/** The attribution of each visible revision that has one: id => [user, description]. */
	public function notes(string $current): array {
		$result = [];
		foreach ($this->previous($current) as $id => $entry) {
			if (isset($entry['user'])) $result[$id] = ['user' => $entry['user'], 'description' => $entry['description']];
		}
		return $result;
	}

	/** Return the serialized size of each visible, validated revision. */
	public function sizes(string $current): array {
		return array_map(static fn(array $entry): int => strlen($entry['xml']), $this->previous($current));
	}

	public function without(string $current, string $id): string {
		$visible = $this->previous($current);
		if (!isset($visible[$id])) {
			throw new \OutOfBoundsException('The selected revision is no longer in configuration history.');
		}
		$hash = $visible[$id]['sha256'];
		$entries = array_values(array_filter($this->entries, static fn(array $entry): bool => $entry['sha256'] !== $hash));
		return $this->encode($entries, $this->limit);
	}

	public function select(string $current, string $id): string {
		$entries = $this->previous($current);
		if (!isset($entries[$id])) {
			throw new RuntimeException('Selected configuration is unavailable.');
		}
		return $entries[$id]['xml'];
	}

	/** Return only known section labels and change types, keeping all content in the store. */
	public function compare(string $current, string $id, string $against = 'current'): array {
		$entries = $this->previous($current);
		if (!isset($entries[$id]) || ($against !== 'current' && !isset($entries[$against]))) {
			throw new \OutOfBoundsException('Selected configuration is unavailable.');
		}
		$order = array_keys($entries);
		if ($against !== 'current' && array_search($against, $order, true) >= array_search($id, $order, true)) {
			throw new \DomainException('Choose an older revision first and a newer revision second.');
		}
		$before = self::sections($entries[$id]['xml']);
		$after = self::sections($against === 'current' ? $current : $entries[$against]['xml']);
		$changes = [];
		foreach (array_keys($before + $after) as $name) {
			if (($before[$name] ?? null) === ($after[$name] ?? null)) continue;
			$changes[] = ['section' => $name, 'change' => !isset($before[$name]) ? 'added' : (!isset($after[$name]) ? 'removed' : 'changed')];
		}
		return $changes;
	}

	private static function sections(string $xml): array {
		$doc = ConfigurationDocument::parse($xml);
		$labels = self::NETWORK_SECTIONS + ['system'=>'System',
			'restapi'=>'Management credentials', 'installedpackages'=>'Optional Packages'];
		$groups = [];
		foreach ($doc->documentElement->childNodes as $node) {
			if ($node instanceof \DOMElement) {
				$groups[($node->namespaceURI === null ? ($labels[$node->tagName] ?? null) : null) ?? 'Other settings'][] = $node->C14N();
			}
		}
		return $groups;
	}

	private function previous(string $current): array {
		$limit = $this->limit ?? self::DEFAULT_LIMIT;
		if ($limit === 0) {
			return [];
		}
		$currentHash = hash('sha256', $current);
		$result = [];
		foreach ($this->entries as $entry) {
			if ($entry['sha256'] === $currentHash) {
				continue;
			}
			$id = 'cfg-' . substr($entry['sha256'], 0, 16);
			if (isset($result[$id])) {
				throw new RuntimeException('Ambiguous configuration history identifier.');
			}
			$result[$id] = $entry;
			if (count($result) === $limit) {
				break;
			}
		}
		return $result;
	}
}

