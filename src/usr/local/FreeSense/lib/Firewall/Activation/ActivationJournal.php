<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use FreeSense\Firewall\Aliases\AddressAliases;
use FreeSense\Config\PrivateFile;
use InvalidArgumentException;
use RuntimeException;

/* Private, durable PF generations. Callers hold the ConfigurationStore lock. */
final class ActivationJournal {
	private const int MAX_BYTES = 33554432;
	private readonly string $path;
	private ?string $validatedBytes = null;
	private array $validatedState = [];

	public function __construct(string $directory) {
		$this->path = $directory . '/firewall-generations.json';
	}

	public function read(): array {
		clearstatcache(true, $this->path);
		if (is_link($this->path)) {
			throw new RuntimeException('The firewall journal cannot be a symbolic link.');
		}
		if (!file_exists($this->path)) {
			return ['format' => 3, 'current' => null, 'previous' => null, 'pending' => null];
		}
		if (!is_file($this->path) || (fileperms($this->path) & 0777) !== 0600) {
			throw new RuntimeException('The firewall journal must be a private regular file.');
		}
		$json = file_get_contents($this->path, length: self::MAX_BYTES + 1);
		if ($json === false || strlen($json) > self::MAX_BYTES) {
			throw new RuntimeException('Could not read the complete firewall journal.');
		}
		// Saved candidates are immutable. Reuse their validation only for identical journal bytes.
		if ($json === $this->validatedBytes) {
			return $this->validatedState;
		}
		$state = json_decode($json, true, 16, JSON_THROW_ON_ERROR);
		if (!is_array($state) || !in_array($state['format'] ?? null, [1, 2, 3, 4], true) || !array_key_exists('current', $state)
			|| !array_key_exists('previous', $state) || !array_key_exists('pending', $state)) {
			throw new RuntimeException('Invalid firewall journal header.');
		}
		foreach (['current', 'previous'] as $key) {
			if ($state[$key] !== null) {
				$state[$key] = self::generation($state[$key], $state['format']);
			}
		}
		if ($state['pending'] !== null) {
			$pending = $state['pending'];
			if (!is_array($pending) || !in_array($pending['operation'] ?? null, ['apply', 'rollback', 'restore', 'withdraw', 'reopen','reroute','resolve','carp','schedule','service'], true)) {
				throw new RuntimeException('Invalid pending firewall operation.');
			}
			self::validateNative($pending['before'] ?? null, $state['format']);
			$before = $pending['before'];
			$current = $state['current'];
			// The recorded fail-closed fallback is the one other predecessor a generation may replace.
			if (!($pending['fallback'] ?? false) && ($before['enabled'] || !$before['empty'])
				&& ($current === null || !FsFilterFingerprint::same($before, self::effectiveNative($current)))) {
				throw new RuntimeException('Pending operation lacks a confirmed native predecessor.');
			}
			$target = self::generation($pending['target'] ?? null, $state['format']);
			$closing = $pending['closing'] ?? false;
			if (!is_bool($closing) || ($closing && (!($target['withdrawn'] ?? false) || $state['format'] < 4))) {
				throw new RuntimeException('Invalid interrupted lease withdrawal.');
			}
			if ($pending['operation'] === 'resolve') {
				$beforeCandidate = $current['candidate'] ?? null;
				$afterCandidate = $target['candidate'];
				if ($beforeCandidate?->hostnames === null || $afterCandidate->hostnames === null || $beforeCandidate->hostnames->sources !== $afterCandidate->hostnames->sources
					|| $beforeCandidate->withHostnames($afterCandidate->hostnames)->input() !== $afterCandidate->input()
					|| $beforeCandidate->ruleRevision !== $afterCandidate->ruleRevision || $beforeCandidate->natRevision !== $afterCandidate->natRevision
					|| ($target['withdrawn'] ?? false) !== (($closing || ($current['withdrawn'] ?? false)))) {
					throw new RuntimeException('A hostname refresh must preserve the previously approved firewall and exact DNS names.');
				}
			}
			if ($pending['operation'] === 'service' && (($current['candidate'] ?? null) === null
				|| !ServiceRules::retainsApproval($current['candidate'], $target['candidate']))) {
				throw new RuntimeException('A service change may only replace service rules of the previously confirmed firewall.');
			}
			if ($pending['operation'] === 'carp') {
				$beforeCandidate = $current['candidate'] ?? null;
				$afterCandidate = $target['candidate'];
				if ($beforeCandidate === null || !$afterCandidate->permitsCarp() || $beforeCandidate->withCarpPermit()->input() !== $afterCandidate->input()
					|| $beforeCandidate->ruleRevision !== $afterCandidate->ruleRevision || $beforeCandidate->natRevision !== $afterCandidate->natRevision) {
					throw new RuntimeException('A CARP admission may only add the CARP pass to the previously confirmed firewall.');
				}
			}
			if ($pending['operation'] === 'schedule') {
				$beforeCandidate = $current['candidate'] ?? null;
				$afterCandidate = $target['candidate'];
				$same = $beforeCandidate?->schedules !== null && $afterCandidate->schedules !== null
					&& $beforeCandidate->schedules->definitions === $afterCandidate->schedules->definitions
					&& $beforeCandidate->ruleRevision === $afterCandidate->ruleRevision && $beforeCandidate->natRevision === $afterCandidate->natRevision;
				if ($same) {
					$expected = $beforeCandidate->withSchedules($afterCandidate->schedules);
					// A window that opens may take the newest health of the already approved gateway groups with it.
					if ($afterCandidate->gatewayRoutes !== null && $expected->gatewayRoutes !== null) {
						$expected = $expected->withGatewayRoutes($afterCandidate->gatewayRoutes);
					}
					$same = $expected->input() === $afterCandidate->input();
				}
				if (!$same) {
					throw new RuntimeException('A schedule switch must retain the previously confirmed firewall and its approved time ranges.');
				}
			}
			if ($pending['operation'] === 'reroute') {
				$beforeCandidate = $current['candidate'] ?? null;
				$afterCandidate = $target['candidate'];
				if ($beforeCandidate?->gatewayRoutes === null || $afterCandidate->gatewayRoutes === null
					|| $beforeCandidate->withGatewayRoutes($afterCandidate->gatewayRoutes)->input() !== $afterCandidate->input()
					|| $beforeCandidate->ruleRevision !== $afterCandidate->ruleRevision || $beforeCandidate->natRevision !== $afterCandidate->natRevision) {
					throw new RuntimeException('Gateway transition must retain the previously confirmed firewall and exact group approval.');
				}
			}
			if (in_array($pending['operation'], ['withdraw', 'reopen'], true)) {
				if ($current === null || !isset($current['closed_native'], $target['closed_native'])
					|| $target['withdrawn'] !== ($closing || $pending['operation'] === 'withdraw')
					|| $target['sha256'] !== $current['sha256'] || $target['candidate']->input() !== $current['candidate']->input()
					|| !FsFilterFingerprint::same($target['native'], $current['native'])
					|| !FsFilterFingerprint::same($target['closed_native'], $current['closed_native'])) {
					throw new RuntimeException('The pending lease transition differs from the approved generation.');
				}
			}
			$state['pending']['target'] = $target;
		}
		$state['format'] = max(3, $state['format']);
		$this->validatedBytes = $json;
		$this->validatedState = $state;
		return $state;
	}

	public function write(array $state): void {
		if (isset($state['current']['closed_native']) || isset($state['previous']['closed_native']) || isset($state['pending']['target']['closed_native'])) {
			$state['format'] = 4;
		}
		foreach (['current', 'previous'] as $key) {
			if ($state[$key] !== null) {
				$state[$key] = self::encode($state[$key]);
			}
		}
		if ($state['pending'] !== null) {
			$state['pending']['target'] = self::encode($state['pending']['target']);
		}
		$json = json_encode($state, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
		if (strlen($json) > self::MAX_BYTES) {
			throw new RuntimeException('The firewall journal exceeds its size limit.');
		}
		PrivateFile::replace($this->path, $json);
		clearstatcache(true, $this->path);
	}

	/** The approved digest remains stable across automatic withdrawal and reacquisition. */
	public static function effectiveNative(array $entry): array {
		return ($entry['withdrawn'] ?? false) ? $entry['closed_native'] : $entry['native'];
	}

	public static function effectiveCandidate(array $entry): SavedCandidate {
		return ($entry['withdrawn'] ?? false) ? $entry['candidate']->closedLeasePolicy() : $entry['candidate'];
	}

	private static function encode(array $entry): array {
		$entry['input'] = $entry['candidate']->input();
		$entry['input_sha256'] = self::inputHash($entry['input']);
		unset($entry['candidate']);
		return $entry;
	}

	private static function inputHash(array $input): string {
		return hash('sha256', json_encode($input, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
	}

	private static function generation(mixed $entry, int $format): array {
		if (!is_array($entry) || !self::digest($entry['sha256'] ?? null)
			|| !self::digest($entry['rules'] ?? null) || !self::digest($entry['nat'] ?? null)) {
			throw new RuntimeException('Firewall generation integrity check failed.');
		}
		self::validateNative($entry['native'] ?? null, $format);
		if ($entry['native']['empty']) {
			throw new RuntimeException('Invalid confirmed firewall generation.');
		}
		$lease = [];
		if (array_key_exists('closed_native', $entry) || array_key_exists('withdrawn', $entry)) {
			if ($format < 4 || !is_bool($entry['withdrawn'] ?? null)) {
				throw new RuntimeException('Invalid confirmed DHCP firewall phase.');
			}
			self::validateNative($entry['closed_native'] ?? null, $format);
			if (!$entry['closed_native']['enabled'] || $entry['closed_native']['empty']) {
				throw new RuntimeException('Invalid withdrawn DHCP firewall generation.');
			}
			$lease = ['closed_native' => $entry['closed_native'], 'withdrawn' => $entry['withdrawn']];
		}
		try {
			if ($format === 1 && count($entry) === 5 && is_string($entry['text'] ?? null)) {
				$candidate = FormatOneGeneration::restore($entry['text'], $entry['rules'], $entry['nat']);
			} elseif ($format >= 2 && count($entry) === 6 + count($lease) && is_array($entry['input'] ?? null)
				&& self::inputHash($entry['input']) === ($entry['input_sha256'] ?? null)) {
				$candidate = SavedCandidate::fromInput($entry['rules'], $entry['nat'], $entry['input']);
			} else {
				throw new RuntimeException('Invalid firewall compiler input in journal.');
			}
		} catch (InvalidArgumentException $invalid) {
			throw new RuntimeException('Invalid firewall compiler input in journal.', previous: $invalid);
		}
		// PF is off exactly when the confirmed settings disable all packet filtering.
		if ($entry['native']['enabled'] === $candidate->pfOptions->filterDisabled) {
			throw new RuntimeException('Invalid confirmed firewall generation.');
		}
		// Open and withdrawn rules differ, unless every pass that needs the lease is outside its schedule.
		if ($lease !== [] && FsFilterFingerprint::same($lease['closed_native'], $entry['native']) && !$candidate->leaseScheduledOff()) {
			throw new RuntimeException('Invalid withdrawn DHCP firewall generation.');
		}
		if ($candidate->leaseClosed || ($candidate->leaseTuple !== null) !== ($lease !== [])
			|| ($lease !== [] && ($lease['closed_native']['tables'] ?? []) !== FsFilterFingerprint::tablesFor($candidate->closedLeasePolicy()))
			|| ($entry['native']['source_tracking_timeout'] ?? 0) !== $candidate->sourceTrackingTimeout
			|| ($lease !== [] && ($lease['closed_native']['source_tracking_timeout'] ?? 0) !== $candidate->sourceTrackingTimeout)
			|| hash('sha256', $candidate->text) !== $entry['sha256']
			|| ($entry['native']['tables'] ?? []) !== FsFilterFingerprint::tablesFor($candidate)
			|| ($entry['native']['ether_sha256'] ?? null) !== (($candidate->portal?->etherRows() ?? []) === [] ? null : FsFilterFingerprint::ethernet($candidate->portal->etherRows()))) {
			throw new RuntimeException('Firewall generation integrity check failed.');
		}
		return ['sha256' => $entry['sha256'], 'rules' => $entry['rules'], 'nat' => $entry['nat'],
			'native' => $entry['native'], 'candidate' => $candidate] + $lease;
	}

	private static function validateNative(mixed $snapshot, int $format): void {
		if (!is_array($snapshot) || !is_bool($snapshot['enabled'] ?? null) || !is_bool($snapshot['empty'] ?? null)
			|| array_diff(array_keys($snapshot), ['enabled', 'empty', 'filter_sha256', 'nat_sha256', 'tables', 'source_tracking_timeout', 'ether_sha256']) !== []
			|| (array_key_exists('ether_sha256', $snapshot) && !self::digest($snapshot['ether_sha256']))
			|| (array_key_exists('source_tracking_timeout',$snapshot) && (
				!\FreeSense\Network\Gateways\GatewayLoadBalancing::validTimeout($snapshot['source_tracking_timeout'])
				|| $snapshot['source_tracking_timeout'] === 0))
			|| !self::digest($snapshot['filter_sha256'] ?? null) || !self::digest($snapshot['nat_sha256'] ?? null)) {
			throw new RuntimeException('Invalid native firewall fingerprint.');
		}
		if (array_key_exists('tables', $snapshot)) {
			$tables = $snapshot['tables'];
			if ($format < 3 || !is_array($tables) || count($tables) < 1 || count($tables) > AddressAliases::MAX_ALIASES) {
				throw new RuntimeException('Invalid journal table set.');
			}
			$prior = '';
			foreach ($tables as $name => $table) {
				if (!is_string($name) || !FsFilterFingerprint::nativeName($name) || strcmp($prior, $name) >= 0
					|| !is_array($table) || count($table) !== 2 || ($table['flags'] ?? null) !== FsFilterFingerprint::ACTIVE
					|| !self::digest($table['members_sha256'] ?? null)) {
					throw new RuntimeException('Invalid journal table fingerprint.');
				}
				$prior = $name;
			}
		}
		$emptyHash = hash('sha256', '');
		if ($snapshot['empty'] !== ($snapshot['filter_sha256'] === $emptyHash && $snapshot['nat_sha256'] === $emptyHash
			&& !isset($snapshot['tables']) && !isset($snapshot['source_tracking_timeout']) && !isset($snapshot['ether_sha256']))) {
			throw new RuntimeException('Inconsistent native firewall fingerprint.');
		}
	}

	private static function digest(mixed $value): bool {
		return is_string($value) && preg_match('/^[0-9a-f]{64}$/D', $value) === 1;
	}
}
