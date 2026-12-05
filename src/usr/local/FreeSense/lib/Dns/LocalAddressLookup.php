<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use FreeSense\Validation\TextFormat;
use RuntimeException;

/** Query only the verified local resolver. Null means unavailable; an empty array is a completed negative answer. */
final class LocalAddressLookup {
	public static function query(array $names): array {
		$names = array_values(array_unique($names));
		if (count($names) > 32 || array_any($names, static fn($name): bool => !is_string($name) || !TextFormat::DnsDomain->accepts($name))) {
			throw new \InvalidArgumentException('Invalid local resolver request.');
		}
		if ($names === []) return [];
		// A name with one label is asked for with the search domain, as the 1.2 resolver library did; the answer keeps the typed name.
		$domain = SearchDomain::system();
		$asked = array_combine($names, array_map(static fn(string $name): string => SearchDomain::qualify($name, $domain), $names));
		if ($asked !== array_combine($names, $names)) {
			$found = self::query(array_values(array_unique($asked)));
			return array_map(static fn(string $name): array => $found[$asked[$name]], array_combine($names, $names));
		}
		$result = array_fill_keys($names, [4=>null, 6=>null]);
		$directory = getenv('FREESENSE_RESOLVER_DIR') ?: '/var/run/freesense-resolver';
		if (!is_dir($directory)) return $result;
		try {
			$resolver = new ResolverService($directory);
			if (!$resolver->observed()) return $result;
			$result = self::collect($names, $result);
			if (!$resolver->observed()) return array_fill_keys($names, [4=>null, 6=>null]);
		} catch (RuntimeException) {
			return array_fill_keys($names, [4=>null, 6=>null]);
		}
		return $result;
	}

	/** Eight child processes share one wall-clock budget, even if all 32 names time out. */
	private static function collect(array $names, array $result): array {
		$queue = $jobs = [];
		foreach ($names as $name) foreach ([4=>'A', 6=>'AAAA'] as $family=>$type) $queue[] = [$name,$family,$type];
		$deadline = hrtime(true) + 1600000000;
		$allowance = intdiv(1500000000, (int)ceil(count($queue) / 8));
		$next = 0;
		try {
			while (($jobs || $next < count($queue)) && hrtime(true) < $deadline) {
				while (count($jobs) < 8 && isset($queue[$next])) {
					[$name,$family,$type] = $queue[$next++];
					$proc = proc_open(['/usr/bin/drill','-4',$name.'.',$type,'@127.0.0.1'],
						[0=>['file','/dev/null','r'], 1=>['pipe','w'], 2=>['file','/dev/null','w']], $pipes);
					if (!is_resource($proc)) continue;
					stream_set_blocking($pipes[1], false);
					$jobs[$next] = ['proc'=>$proc,'pipe'=>$pipes[1],'name'=>$name,'type'=>$type,'family'=>$family,
						'until'=>min($deadline, hrtime(true) + $allowance),'text'=>''];
				}
				foreach ($jobs as $i=>&$job) {
					$part = fread($job['pipe'], 16385 - strlen($job['text']));
					if ($part !== false) $job['text'] .= $part;
					if ($part !== false && strlen($job['text']) <= 16384 && feof($job['pipe'])) {
						fclose($job['pipe']);
						if (proc_close($job['proc']) === 0) {
							$result[$job['name']][$job['family']] = self::addresses($job['text'], $job['name'], $job['type']);
						}
						unset($jobs[$i]);
					} elseif ($part === false || strlen($job['text']) > 16384 || hrtime(true) >= $job['until']) {
						self::terminate($job);
						unset($jobs[$i]);
					}
				}
				unset($job);
				if ($jobs) usleep(5000);
			}
		} finally {
			foreach ($jobs as $job) self::terminate($job);
		}
		return $result;
	}

	private static function terminate(array $job): void {
		proc_terminate($job['proc'], 9);
		fclose($job['pipe']);
		proc_close($job['proc']);
	}

	/** Follow only answer-section CNAMEs rooted at the original question, never authority or additional records. */
	public static function addresses(string $text, string $name, string $type): ?array {
		if (!in_array($type, ['A','AAAA'], true)) return null;
		return DrillReply::parse($text, $name, $type)?->values;
	}
}
