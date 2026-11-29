<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Voucher;

use DOMDocument;
use FreeSense\CaptivePortal\Runtime\PortalDatabase;
use FreeSense\CaptivePortal\VoucherSettings;

/**
 * Which tickets of each roll are used and which vouchers are running. A roll without runtime state is seeded from the
 * configuration (`roll/used` and `roll/active`), so a restored or imported configuration keeps used vouchers used.
 */
final readonly class VoucherLedger {
	public function __construct(private PortalDatabase $db) {}

	/** @return array<int,array{number:int,minutes:int,descr:string,count:int,used:string,active:list<array<string,mixed>>}> by roll number */
	private function seed(DOMDocument $doc, string $zone): array {
		$rolls = [];
		foreach (VoucherSettings::rolls($doc, $zone) as $roll) {
			$rolls[$roll['number']] = $roll;
			if ($this->db->query('SELECT 1 FROM voucher_used WHERE zone = ? AND roll = ?', [$zone, $roll['number']]) !== []) continue;
			$this->db->transaction(function () use ($zone, $roll): void {
				$this->write($zone, $roll['number'], str_pad($roll['used'], ($roll['count'] >> 3) + 1, "\0"));
				foreach ($roll['active'] as $row) {
					$this->activate($zone, $row['voucher'], $roll['number'], $row['timestamp'], $row['minutes']);
				}
			});
		}
		return $rolls;
	}

	/** @return array<int,array<string,mixed>> the registered rolls with their runtime state ready */
	public function rolls(DOMDocument $doc, string $zone): array {
		return $this->seed($doc, $zone);
	}

	public function used(string $zone, int $roll, int $ticket): bool {
		$bitmap = $this->bitmap($zone, $roll);
		return (ord($bitmap[$ticket >> 3] ?? "\0") & (1 << ($ticket % 8))) !== 0;
	}

	public function mark(string $zone, int $roll, int $ticket): void {
		$bitmap = str_pad($this->bitmap($zone, $roll), ($ticket >> 3) + 1, "\0");
		$bitmap[$ticket >> 3] = chr(ord($bitmap[$ticket >> 3]) | (1 << ($ticket % 8)));
		$this->write($zone, $roll, $bitmap);
	}

	public function bitmap(string $zone, int $roll): string {
		$rows = $this->db->query('SELECT bitmap AS bits FROM voucher_used WHERE zone = ? AND roll = ?', [$zone, $roll]);
		return $rows === [] ? '' : (string)hex2bin((string)$rows[0]['bits']);
	}

	private function write(string $zone, int $roll, string $bitmap): void {
		$this->db->query('INSERT OR REPLACE INTO voucher_used (zone, roll, bitmap) VALUES (?, ?, ?)', [$zone, $roll, bin2hex($bitmap)]);
	}

	public function activate(string $zone, string $voucher, int $roll, int $activated, int $minutes): void {
		$this->db->query('INSERT OR REPLACE INTO voucher_active (zone, voucher, roll, activated, minutes) VALUES (?, ?, ?, ?, ?)',
			[$zone, $voucher, $roll, $activated, $minutes]);
	}

	/** @return ?array{activated:int,minutes:int} the running voucher, or null once its time is over */
	public function running(string $zone, string $voucher, int $now): ?array {
		$row = $this->db->query('SELECT activated, minutes FROM voucher_active WHERE zone = ? AND voucher = ?', [$zone, $voucher])[0] ?? null;
		return $row === null || $row['activated'] + 60 * $row['minutes'] <= $now ? null : $row;
	}

	/** @return list<array{voucher:string,roll:int,activated:int,minutes:int}> the running vouchers; finished ones are dropped */
	public function active(DOMDocument $doc, string $zone, int $now): array {
		$this->seed($doc, $zone);
		$this->db->query('DELETE FROM voucher_active WHERE zone = ? AND activated + 60 * minutes <= ?', [$zone, $now]);
		return $this->db->query('SELECT voucher, roll, activated, minutes FROM voucher_active WHERE zone = ? ORDER BY activated', [$zone]);
	}

	public function end(string $zone, string $voucher): void {
		$this->db->query('DELETE FROM voucher_active WHERE zone = ? AND voucher = ?', [$zone, $voucher]);
	}

	/** The state a roll save writes back into the configuration. */
	public function state(DOMDocument $doc, string $zone, int $roll): ?array {
		$this->seed($doc, $zone);
		$bitmap = $this->bitmap($zone, $roll);
		if ($bitmap === '') return null;
		return ['used' => $bitmap, 'active' => array_map(static fn(array $row): array => ['voucher' => (string)$row['voucher'],
			'timestamp' => (int)$row['activated'], 'minutes' => (int)$row['minutes']],
			$this->db->query('SELECT voucher, activated, minutes FROM voucher_active WHERE zone = ? AND roll = ?', [$zone, $roll]))];
	}

	/** Forget a roll: removed, or its vouchers marked unused. The next read seeds it from the configuration again. */
	public function forget(string $zone, ?int $roll = null): void {
		foreach (['voucher_used', 'voucher_active'] as $table) {
			$this->db->query("DELETE FROM $table WHERE zone = ?" . ($roll === null ? '' : ' AND roll = ?'), $roll === null ? [$zone] : [$zone, $roll]);
		}
	}

	/** @return array{used:int,active:int} */
	public function counts(string $zone, int $roll, int $count): array {
		$used = 0;
		for ($ticket = 1; $ticket <= $count; ++$ticket) {
			if ($this->used($zone, $roll, $ticket)) ++$used;
		}
		return ['used' => $used, 'active' => (int)$this->db->query('SELECT count(*) AS n FROM voucher_active WHERE zone = ? AND roll = ?', [$zone, $roll])[0]['n']];
	}

	public function transaction(\Closure $operation): mixed {
		return $this->db->transaction($operation);
	}
}
