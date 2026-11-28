<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\Routing\StaticRouting;
use FreeSense\System\PrivateServiceState;
use InvalidArgumentException;
use RuntimeException;
use SQLite3;
use SQLite3Stmt;

/** Fixed-size local quality archive. Each observation belongs to one confirmed gateway and probe source. */
final readonly class GatewayQualityHistory {
	public const array RANGES = ['10m'=>[600,60],'1h'=>[3600,60],'24h'=>[86400,300],'7d'=>[604800,3600],'30d'=>[2592000,3600]];
	private const array RETENTION = [60=>1200,300=>720,3600=>1860,86400=>2284];
	private const int VERSION = 1;
	private const int APPLICATION = 1179862865;
	private const int MAX_BYTES = 67108864;

	public function __construct(private string $directory = '/var/db/freesense-gateway-history') {}

	/** Open an existing archive read-only on GET. Only the clock-driven writer may initialize it. */
	private function open(bool $write): ?SQLite3 {
		$file = $this->directory . '/quality.sqlite';
		clearstatcache();
		if (!$write && !file_exists($this->directory) && !is_link($this->directory)) return null;
		if ($write) {
			if (!class_exists(SQLite3::class)) throw new RuntimeException('Gateway archive storage is unavailable.');
			new PrivateServiceState($this->directory);
		} else {
			PrivateServiceState::requireDirectory($this->directory);
		}
		if (!file_exists($file) && !is_link($file)) {
			if (!$write) return null;
			$handle = @fopen($file, 'xe');
			if ($handle !== false) {
				try {
					if (!chmod($file, 0600)) throw new RuntimeException('Cannot protect the gateway archive.');
				} finally { fclose($handle); }
			}
		}
		clearstatcache(true, $file);
		$stat = lstat($file);
		if ($stat === false || realpath($file) !== $file || $stat['uid'] !== 0 || ($stat['mode'] & 0177777) !== 0100600
			|| $stat['nlink'] !== 1 || $stat['size'] > self::MAX_BYTES) throw new RuntimeException('Unsafe gateway archive.');
		if (!class_exists(SQLite3::class)) throw new RuntimeException('Gateway archive storage is unavailable.');
		try {
			$db = new SQLite3($file, $write ? SQLITE3_OPEN_READWRITE : SQLITE3_OPEN_READONLY);
		} catch (\Exception $failure) {
			throw new RuntimeException('Cannot open the gateway archive.',0,$failure);
		}
		$db->enableExceptions(true);
		$db->busyTimeout(200);
		$db->exec('PRAGMA trusted_schema=OFF');
		$db->exec('PRAGMA foreign_keys=ON');
		return $db;
	}

	private static function schema(SQLite3 $db, bool $write): void {
		$version = $db->querySingle('PRAGMA user_version');
		$app = $db->querySingle('PRAGMA application_id');
		if ($write && $version === 0 && $app === 0 && $db->querySingle('SELECT COUNT(*) FROM sqlite_schema') === 0) {
			$db->exec('CREATE TABLE clock (minute INTEGER NOT NULL); INSERT INTO clock VALUES(0);
				CREATE TABLE series (n INTEGER PRIMARY KEY, gateway TEXT NOT NULL UNIQUE, binding TEXT NOT NULL, source TEXT);
				CREATE TABLE quality (series INTEGER NOT NULL REFERENCES series(n) ON DELETE CASCADE,
					step INTEGER NOT NULL, end INTEGER NOT NULL, delay REAL NOT NULL, deviation REAL NOT NULL,
					loss INTEGER NOT NULL, replies INTEGER NOT NULL, measured INTEGER NOT NULL,
					PRIMARY KEY(series, step, end)) WITHOUT ROWID;
				CREATE INDEX quality_retention ON quality(step,end);
				PRAGMA application_id=' . self::APPLICATION . '; PRAGMA user_version=' . self::VERSION);
		} elseif ($version !== self::VERSION || $app !== self::APPLICATION) {
			throw new RuntimeException('Unsupported gateway archive.');
		}
	}

	private static function execute(SQLite3Stmt $stmt, array $values): \SQLite3Result {
		$stmt->reset();
		foreach ($values as $i=>$value) {
			$type = match (true) {
				is_null($value)=>SQLITE3_NULL, is_int($value)=>SQLITE3_INTEGER, is_float($value)=>SQLITE3_FLOAT, default=>SQLITE3_TEXT,
			};
			$stmt->bindValue($i+1, $value, $type);
		}
		return $stmt->execute();
	}

	/** Persist at most one verified measurement per UTC minute. Missing probes leave an unknown interval. */
	public function record(int $now, array $targets): void {
		if ($now < 60 || count($targets) > StaticRouting::MAX_GATEWAYS+2) throw new InvalidArgumentException('Invalid gateway recording inputs.');
		$measured = array_any($targets,static fn(array $target): bool => $target['metrics'] !== null && $target['source'] !== null);
		$file = $this->directory . '/quality.sqlite';
		clearstatcache(true,$file);
		if (!$measured && !file_exists($file) && !is_link($file)) return;
		$db = $this->open(true);
		try {
			$db->exec('PRAGMA max_page_count=' . intdiv(self::MAX_BYTES, (int)$db->querySingle('PRAGMA page_size')));
			$db->exec('BEGIN IMMEDIATE');
			self::schema($db,true);
			$minute = intdiv($now,60)*60;
			if ($minute <= $db->querySingle('SELECT minute FROM clock')) {
				$db->exec('ROLLBACK');
				return;
			}
			$series = self::series($db);
			if (!$measured && !$series) {
				$db->exec('ROLLBACK');
				return;
			}
			$remove = $db->prepare('DELETE FROM series WHERE n=?');
			$insert = $db->prepare('INSERT INTO series(gateway,binding,source) VALUES(?,?,?)');
			$append = $db->prepare('INSERT INTO quality VALUES(?,?,?,?,?,?,?,1)
				ON CONFLICT(series,step,end) DO UPDATE SET delay=delay+excluded.delay, deviation=deviation+excluded.deviation,
				loss=loss+excluded.loss, replies=replies+excluded.replies, measured=measured+1');
			foreach ($series as $id=>$stored) {
				if (!isset($targets[$id]) || !self::matches($stored,$targets[$id])) {
					self::execute($remove,[$stored['n']])->finalize();
					unset($series[$id]);
				}
			}
			foreach ($targets as $id=>$target) {
				$sample = $target['metrics'];
				if ($sample === null || $target['source'] === null) continue;
				$n = $series[$id]['n'] ?? null;
				if ($n === null) {
					self::execute($insert,[$id,$target['binding'],$target['source']])->finalize();
					$n = $db->lastInsertRowID();
				}
				[$delay,$deviation,$loss] = $sample;
				foreach (self::RETENTION as $step=>$_) {
					$end = intdiv($minute+$step-1,$step)*$step;
					self::execute($append,[$n,$step,$end,$delay ?? 0,$deviation ?? 0,$loss,(int)($delay !== null)])->finalize();
				}
			}
			$prune = $db->prepare('DELETE FROM quality WHERE step=? AND end<=?');
			foreach (self::RETENTION as $step=>$depth) {
				self::execute($prune,[$step,$minute-$depth*$step])->finalize();
			}
			self::execute($db->prepare('UPDATE clock SET minute=?'),[$minute])->finalize();
			$db->exec('COMMIT');
		} catch (\SQLite3Exception $failure) {
			throw new RuntimeException('Cannot access the gateway archive.',0,$failure);
		} finally { $db->close(); }
	}

	private static function matches(array $stored, array $target): bool {
		return $stored['binding'] === $target['binding'] && ($target['source'] === null || $stored['source'] === $target['source']);
	}

	private static function series(SQLite3 $db): array {
		$rows = $db->query('SELECT n,gateway,binding,source FROM series LIMIT ' . (StaticRouting::MAX_GATEWAYS+3));
		$series = [];
		while ($row=$rows->fetchArray(SQLITE3_ASSOC)) $series[$row['gateway']] = $row;
		if (count($series)>StaticRouting::MAX_GATEWAYS+2) throw new RuntimeException('Invalid gateway archive size.');
		return $series;
	}

	public function read(string $range, int $now, array $targets): array {
		[$seconds,$step] = self::RANGES[$range] ?? throw new InvalidArgumentException('Choose a supported gateway history range.');
		$empty = ['range'=>$range,'step'=>null,'t'=>[],'gateways'=>[]];
		if (!$targets || ($db=$this->open(false)) === null) return $empty;
		try {
			$db->exec('BEGIN');
			self::schema($db,false);
			$end = intdiv($now,$step)*$step;
			$start = $end-$seconds+$step;
			$points = intdiv($seconds,$step);
			$minimum = (int)ceil($step/120);
			$read = $db->prepare('SELECT end,delay,deviation,loss,replies,measured FROM quality
				WHERE series=? AND step=? AND end BETWEEN ? AND ? ORDER BY end LIMIT ?');
			$gateways = [];
			foreach (self::series($db) as $id=>$stored) {
				$target = $targets[$id] ?? null;
				if ($target === null || !self::matches($stored,$target)) continue;
				$rows = self::execute($read,[$stored['n'],$step,$start,$end,$points]);
				$blank = array_fill(0,$points,null);
				$data = ['delay'=>$blank,'stddev'=>$blank,'loss'=>$blank];
				while ($row=$rows->fetchArray(SQLITE3_ASSOC)) {
					$i = intdiv($row['end']-$start,$step);
					if ($row['replies'] >= $minimum) {
						$data['delay'][$i] = $row['delay']/$row['replies'];
						$data['stddev'][$i] = $row['deviation']/$row['replies'];
					}
					if ($row['measured'] >= $minimum) $data['loss'][$i] = $row['loss']/$row['measured'];
				}
				$rows->finalize();
				$gateways[$target['name']] = $data;
			}
			return !$gateways ? $empty : ['range'=>$range,'step'=>$step,'t'=>range($start,$end,$step),'gateways'=>(object)$gateways];
		} catch (\SQLite3Exception $failure) {
			throw new RuntimeException('Cannot access the gateway archive.',0,$failure);
		} finally { $db->close(); }
	}
}
