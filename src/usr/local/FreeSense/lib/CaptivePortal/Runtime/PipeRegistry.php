<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Runtime;

use RuntimeException;

/** Pairs of dummynet pipe numbers for the portal. The range is reserved: a later traffic shaper must number outside it. */
final readonly class PipeRegistry {
	public const int FIRST = 2000;
	public const int LAST = 64499;

	public function __construct(private PortalDatabase $db) {}

	/** The upload pipe number of this owner; the download pipe is the next number. */
	public function allocate(string $zone, string $owner): int {
		return $this->db->transaction(function () use ($zone, $owner): int {
			$held = $this->db->query('SELECT pipeno FROM pipes WHERE zone = ? AND owner = ?', [$zone, $owner]);
			if ($held !== []) return (int)$held[0]['pipeno'];
			// The first free even number: the start, or two above a used pair whose successor is free.
			$free = $this->db->query('SELECT n FROM (SELECT ' . self::FIRST . ' AS n UNION SELECT pipeno + 2 FROM pipes) '
				. 'WHERE n NOT IN (SELECT pipeno FROM pipes) ORDER BY n LIMIT 1');
			$number = (int)($free[0]['n'] ?? self::LAST);
			if ($number + 1 > self::LAST) throw new RuntimeException('System reached maximum login capacity');
			$this->db->query('INSERT INTO pipes (pipeno, zone, owner) VALUES (?, ?, ?)', [$number, $zone, $owner]);
			return $number;
		});
	}

	public function release(string $zone, string $owner): ?int {
		return $this->db->transaction(function () use ($zone, $owner): ?int {
			$held = $this->db->query('SELECT pipeno FROM pipes WHERE zone = ? AND owner = ?', [$zone, $owner]);
			$this->db->query('DELETE FROM pipes WHERE zone = ? AND owner = ?', [$zone, $owner]);
			return $held === [] ? null : (int)$held[0]['pipeno'];
		});
	}

	/** @return list<array{owner:string,pipeno:int}> */
	public function owned(string $zone): array {
		return $this->db->query('SELECT owner, pipeno FROM pipes WHERE zone = ?', [$zone]);
	}
}
