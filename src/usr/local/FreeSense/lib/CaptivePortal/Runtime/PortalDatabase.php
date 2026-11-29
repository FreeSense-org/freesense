<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Runtime;

use Closure;
use RuntimeException;
use SQLite3;
use Throwable;

/**
 * The portal's runtime state: sessions, bandwidth pipes, loaded static rules, voucher bookkeeping and pass-through credits, in
 * one root-only SQLite file shared by the broker, the pruner and the management commands.
 */
final class PortalDatabase {
	public const string DIRECTORY = '/var/db/freesense-portal';
	private const string SCHEMA = <<<'SQL'
	CREATE TABLE IF NOT EXISTS sessions (zone TEXT NOT NULL, sessionid TEXT NOT NULL, ip TEXT NOT NULL, mac TEXT NOT NULL, username TEXT NOT NULL,
		allow_time INTEGER NOT NULL, pipeno INTEGER NOT NULL, bpassword TEXT NOT NULL DEFAULT '', session_timeout INTEGER, idle_timeout INTEGER,
		session_terminate_time INTEGER, interim_interval INTEGER, traffic_quota INTEGER, bw_up INTEGER NOT NULL DEFAULT 0,
		bw_down INTEGER NOT NULL DEFAULT 0, authmethod TEXT NOT NULL, context TEXT NOT NULL, class TEXT NOT NULL DEFAULT '',
		activity INTEGER NOT NULL DEFAULT 0, acct_start INTEGER NOT NULL DEFAULT 0, carried_in INTEGER NOT NULL DEFAULT 0,
		carried_out INTEGER NOT NULL DEFAULT 0, last_interim INTEGER NOT NULL DEFAULT 0, station TEXT NOT NULL DEFAULT '', PRIMARY KEY (zone, sessionid));
	CREATE UNIQUE INDEX IF NOT EXISTS sessions_ip ON sessions (zone, ip);
	CREATE TABLE IF NOT EXISTS pipes (pipeno INTEGER PRIMARY KEY, zone TEXT NOT NULL, owner TEXT NOT NULL);
	CREATE TABLE IF NOT EXISTS anchors (zone TEXT NOT NULL, anchor TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY (zone, anchor));
	CREATE TABLE IF NOT EXISTS voucher_used (zone TEXT NOT NULL, roll INTEGER NOT NULL, bitmap TEXT NOT NULL, PRIMARY KEY (zone, roll));
	CREATE TABLE IF NOT EXISTS voucher_active (zone TEXT NOT NULL, voucher TEXT NOT NULL, roll INTEGER NOT NULL, activated INTEGER NOT NULL,
		minutes INTEGER NOT NULL, PRIMARY KEY (zone, voucher));
	CREATE TABLE IF NOT EXISTS attempts (zone TEXT NOT NULL, ip TEXT NOT NULL, at INTEGER NOT NULL);
	CREATE TABLE IF NOT EXISTS zones (zone TEXT PRIMARY KEY, zoneid INTEGER NOT NULL);
	CREATE TABLE IF NOT EXISTS credits (zone TEXT NOT NULL, mac TEXT NOT NULL, first_seen INTEGER NOT NULL, remaining INTEGER NOT NULL,
		PRIMARY KEY (zone, mac));
	SQL;

	private SQLite3 $db;
	private int $depth = 0;

	public function __construct(string $path) {
		$directory = dirname($path);
		if ($path !== ':memory:' && !is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
			throw new RuntimeException('Cannot create the captive portal state directory.');
		}
		$mask = umask(0077);
		try {
			$this->db = new SQLite3($path);
		} finally {
			umask($mask);
		}
		$this->db->enableExceptions(true);
		$this->db->busyTimeout(10000);
		$this->db->exec(self::SCHEMA);
	}

	public static function standard(): self {
		return new self(self::DIRECTORY . '/portal.sqlite');
	}

	/** @param array<int|string,int|string|null> $values @return list<array<string,int|string|null>> */
	public function query(string $sql, array $values = []): array {
		$statement = $this->db->prepare($sql);
		foreach ($values as $name => $value) {
			$statement->bindValue(is_int($name) ? $name + 1 : ':' . $name, $value,
				$value === null ? SQLITE3_NULL : (is_int($value) ? SQLITE3_INTEGER : SQLITE3_TEXT));
		}
		$result = $statement->execute();
		$rows = [];
		while ($result->numColumns() > 0 && ($row = $result->fetchArray(SQLITE3_ASSOC)) !== false) $rows[] = $row;
		$result->finalize();
		return $rows;
	}

	/** Run under one write lock; nested calls join the outer transaction. */
	public function transaction(Closure $operation): mixed {
		if ($this->depth > 0) return $operation();
		$this->db->exec('BEGIN IMMEDIATE');
		++$this->depth;
		try {
			$result = $operation();
			$this->db->exec('COMMIT');
			return $result;
		} catch (Throwable $error) {
			$this->db->exec('ROLLBACK');
			throw $error;
		} finally {
			--$this->depth;
		}
	}
}
