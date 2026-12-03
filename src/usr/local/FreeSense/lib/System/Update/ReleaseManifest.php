<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use JsonException;

/**
 * `v2/releases/<build id>.json` as a value: the three repository layers, the minimum updater, whether the release needs a restart
 * and carries security fixes, and the short change lines. `parse` checks structure and addresses only (https, ending in `/`,
 * naming the layer's digest); whether the layers fit each other and this device is `refusals`. The signature is checked by the
 * caller before `parse` is reached.
 */
final readonly class ReleaseManifest {
	public const string SCHEMA = 'freesense.v2-release/v1';
	public const string ID = '/\A[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,4}(?:-[A-Za-z0-9][A-Za-z0-9.]{0,63})?\z/D';
	public const string VERSION = '/\A[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}\z/D';
	public const int MAX_BYTES = 262144;
	public const int MAX_CHANGES = 100;

	public const string REFUSE_UPDATER = 'This release needs a newer updater. Update the updater first.';
	public const string REFUSE_BASE_ABI = 'This release does not fit the base system it ships with (base ABI).';
	public const string REFUSE_PLATFORM_ABI = 'This release does not fit the Optional Packages it ships with (platform ABI).';

	/**
	 * @param array{0:int,1:int} $baseAbiRange the base ABI range the System layer accepts
	 * @param array{0:string,1:string} $platformAbiRange the platform ABI range the Optional layer accepts
	 * @param list<string> $changes
	 * @param array<string,string> $sources
	 */
	private function __construct(public string $id, public int $created, public string $train, public ReleaseLayer $base, public ReleaseLayer $system,
		public ReleaseLayer $optional, public int $baseAbi, public array $baseAbiRange, public string $platformAbi, public array $platformAbiRange,
		public string $minimumUpdater, public bool $rebootRequired, public bool $security, public array $changes, public array $sources) {}

	/** @throws UpdateRefused */
	public static function parse(string $json): self {
		$bad = static fn(): UpdateRefused => new UpdateRefused('The release information is not valid.', UpdateRefused::SCHEMA);
		if (strlen($json) > self::MAX_BYTES) {
			throw $bad();
		}
		try {
			$data = json_decode($json, true, 12, JSON_THROW_ON_ERROR);
		} catch (JsonException) {
			throw $bad();
		}
		$created = is_array($data) ? UpdateTime::parse($data['created'] ?? null) : null;
		if (!is_array($data) || ($data['schema'] ?? null) !== self::SCHEMA || !is_string($data['id'] ?? null) || preg_match(self::ID, $data['id']) !== 1
			|| $created === null || !is_string($data['train'] ?? null) || preg_match(self::VERSION, $data['train']) !== 1
			|| !is_string($data['minimum_updater'] ?? null) || preg_match(self::VERSION, $data['minimum_updater']) !== 1
			|| !is_bool($data['reboot_required'] ?? null) || !is_bool($data['security'] ?? null)) {
			throw $bad();
		}
		$layers = [];
		foreach (ReleaseLayer::NAMES as $name) {
			$row = $data[$name] ?? null;
			if (!is_array($row) || !is_string($row['digest'] ?? null) || preg_match('/\A[0-9a-f]{64}\z/', $row['digest']) !== 1
				|| !is_string($row['url'] ?? null) || !self::layerUrl($row['url'], $name, $row['digest'])
				|| (isset($row['version']) && (!is_string($row['version']) || preg_match('/\A[A-Za-z0-9][A-Za-z0-9._+~,-]{0,63}\z/', $row['version']) !== 1))) {
				throw $bad();
			}
			$layers[$name] = new ReleaseLayer($name, $row['digest'], $row['url'], $row['version'] ?? null);
		}
		$abi = $data['base']['abi'] ?? null;
		$baseRange = $data['system']['requires']['base_abi'] ?? null;
		$platform = $data['system']['platform_abi'] ?? null;
		$platformRange = $data['optional']['requires']['platform_abi'] ?? null;
		$integers = static fn(mixed $range): bool => is_array($range) && array_is_list($range) && count($range) === 2 && is_int($range[0]) && is_int($range[1]) && $range[0] <= $range[1];
		$versions = static fn(mixed $range): bool => is_array($range) && array_is_list($range) && count($range) === 2 && is_string($range[0]) && is_string($range[1])
			&& preg_match(self::VERSION, $range[0]) === 1 && preg_match(self::VERSION, $range[1]) === 1 && version_compare($range[0], $range[1]) <= 0;
		if (!is_int($abi) || !$integers($baseRange) || !is_string($platform) || preg_match(self::VERSION, $platform) !== 1 || !$versions($platformRange)) {
			throw $bad();
		}
		$changes = $data['changes'] ?? [];
		if (!is_array($changes) || !array_is_list($changes) || count($changes) > self::MAX_CHANGES) {
			throw $bad();
		}
		foreach ($changes as $line) {
			if (!is_string($line) || strlen($line) > 300 || preg_match('/[\x00-\x1f\x7f]/', $line) === 1) {
				throw $bad();
			}
		}
		$sources = [];
		foreach (is_array($data['sources'] ?? null) ? $data['sources'] : [] as $key => $value) {
			if (is_string($key) && is_string($value) && preg_match('/\A[a-z_]{1,32}\z/', $key) === 1 && preg_match('/\A[A-Za-z0-9._-]{1,64}\z/', $value) === 1) {
				$sources[$key] = $value;
			}
		}
		return new self($data['id'], $created, $data['train'], $layers['base'], $layers['system'], $layers['optional'], $abi, [$baseRange[0], $baseRange[1]],
			$platform, [$platformRange[0], $platformRange[1]], $data['minimum_updater'], $data['reboot_required'], $data['security'], array_values($changes), $sources);
	}

	/** An https address ending in `/` whose path names the layer and its digest: `.../v2/<layer>/<digest>/<arch>/`. */
	private static function layerUrl(string $url, string $layer, string $digest): bool {
		return preg_match('#\Ahttps://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?/(?:[A-Za-z0-9._-]+/)*v2/' . $layer . '/' . $digest . '/[A-Za-z0-9_-]{1,16}/\z#', $url) === 1;
	}

	/** @return list<ReleaseLayer> base, system, optional: the order they are installed in */
	public function layers(): array {
		return [$this->base, $this->system, $this->optional];
	}

	/**
	 * Why this device must not install the release, as fixed sentences (empty when it may): the updater is older than the release needs,
	 * or the layers do not fit each other.
	 * @return list<string>
	 */
	public function refusals(string $updaterVersion): array {
		$reasons = [];
		if (version_compare($updaterVersion, $this->minimumUpdater) < 0) {
			$reasons[] = self::REFUSE_UPDATER;
		}
		if ($this->baseAbi < $this->baseAbiRange[0] || $this->baseAbi > $this->baseAbiRange[1]) {
			$reasons[] = self::REFUSE_BASE_ABI;
		}
		if (version_compare($this->platformAbi, $this->platformAbiRange[0]) < 0 || version_compare($this->platformAbi, $this->platformAbiRange[1]) > 0) {
			$reasons[] = self::REFUSE_PLATFORM_ABI;
		}
		return $reasons;
	}
}
