<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use Closure;
use FreeSense\Config\PrivateFile;
use FreeSense\System\PrivateServiceState;
use JsonException;
use RuntimeException;

/**
 * The per-host bandwidth sampler behind Status > Traffic Graph. It samples on demand, like the 1.2 page that started a short
 * iftop run per request: each read differences the flow counters against the sample the last reader stored, and readers inside
 * `MIN_INTERVAL` share the stored result so several open pages cost one kernel read. Nothing runs while no page is open.
 *
 * The store is one private file: at most MAX_STATES flow counters (16 hex characters of key and two counters each) and the last
 * result of at most MAX_HOSTS hosts per list for MAX_DEVICES interfaces, so it stays under STORE_LIMIT bytes.
 */
final class HostTraffic {
	/** Readers closer together than this (seconds) get the stored result. */
	public const float MIN_INTERVAL = 1.0;
	public const int STORE_LIMIT = 4194304;
	private const string FILE = 'hosts.json';

	/** @var Closure():float */
	private readonly Closure $clock;

	/** @param ?Closure():float $clock seconds with a fraction; the wall clock when null */
	public function __construct(private readonly HostCounterSource $source, private readonly PrivateServiceState $state, ?Closure $clock = null) {
		$this->clock = $clock ?? static fn(): float => microtime(true);
	}

	/**
	 * @return array{at:float,elapsed:?float,warming:bool,truncated:bool,all:list<array{address:string,in:int,out:int}>,
	 *         devices:array<string,list<array{address:string,in:int,out:int}>>}
	 *         `warming` is true until two samples are a usable interval apart; the host lists are empty then
	 */
	public function read(): array {
		return $this->state->exclusive(function (): array {
			$now = ($this->clock)();
			$saved = $this->load();
			if ($saved !== null && $now >= $saved['at'] && $now - $saved['at'] < self::MIN_INTERVAL) {
				return $this->answer($saved['at'], $saved['elapsed'], $saved['rates'], $saved['truncated']);
			}
			$read = $this->source->read();
			$states = array_slice($read['states'], 0, PfHostCounterSource::MAX_STATES);
			$truncated = $read['truncated'] || count($read['states']) > count($states);
			$elapsed = $saved === null || $now < $saved['at'] ? null : $now - $saved['at'];
			$rates = $elapsed === null ? null : HostRates::rates($saved['counters'], $elapsed, $states, $saved['truncated']);
			$this->save(['at' => $now, 'elapsed' => $rates === null ? null : $elapsed, 'truncated' => $truncated,
				'counters' => HostRates::counters($states), 'rates' => $rates]);
			return $this->answer($now, $rates === null ? null : $elapsed, $rates, $truncated);
		});
	}

	private function answer(float $at, ?float $elapsed, ?array $rates, bool $truncated): array {
		return ['at' => $at, 'elapsed' => $elapsed, 'warming' => $rates === null, 'truncated' => $truncated || ($rates['omittedDevices'] ?? false),
			'all' => $rates['all'] ?? [], 'devices' => $rates['devices'] ?? [], 'views' => $rates['views'] ?? []];
	}

	/** @return ?array{at:float,elapsed:?float,truncated:bool,counters:array<string,array{int,int}>,rates:?array} null when nothing usable is stored */
	private function load(): ?array {
		try {
			$text = PrivateFile::read($this->state->directory . '/' . self::FILE, self::STORE_LIMIT);
			$data = $text === null ? null : json_decode($text, true, 8, JSON_THROW_ON_ERROR);
		} catch (JsonException | RuntimeException) {
			return null;
		}
		if (!is_array($data) || !is_float($data['at'] ?? null) && !is_int($data['at'] ?? null) || !is_array($data['counters'] ?? null)
			|| !is_bool($data['truncated'] ?? null) || !(($data['elapsed'] ?? null) === null || is_float($data['elapsed']) || is_int($data['elapsed']))
			|| !(($data['rates'] ?? null) === null || is_array($data['rates']))) {
			return null;
		}
		return ['at' => (float)$data['at'], 'elapsed' => isset($data['elapsed']) ? (float)$data['elapsed'] : null, 'truncated' => $data['truncated'],
			'counters' => $data['counters'], 'rates' => $data['rates'] ?? null];
	}

	private function save(array $data): void {
		$text = json_encode($data, JSON_THROW_ON_ERROR);
		if (strlen($text) > self::STORE_LIMIT) {
			$data['counters'] = [];
			$text = json_encode($data, JSON_THROW_ON_ERROR);
		}
		PrivateFile::replace($this->state->directory . '/' . self::FILE, $text);
	}
}
