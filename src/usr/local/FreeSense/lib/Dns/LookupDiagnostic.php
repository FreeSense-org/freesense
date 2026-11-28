<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dns;

use Closure;
use DOMDocument;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** Read records through the appliance resolver and measure separately selected System DNS servers. */
final readonly class LookupDiagnostic {
	public const array FIELDS = [
		'hostname'=>['type'=>'string','format'=>'dnsLookupHost','maxBytes'=>253,'required'=>true,'label'=>'Hostname or IP address'],
		'type'=>['type'=>'enum','choices'=>['A','AAAA','CNAME','PTR'],'label'=>'Record type'],
	];
	private const int BUDGET_NS = 6000000000;

	public function __construct(private Closure $command = CommandOutput::read(...)) {}

	public static function servers(DOMDocument $doc, ?array $observed = null): array {
		return SystemNameServers::forDiagnostics($doc, $observed);
	}

	public function run(string $hostname, ?string $type, array $servers): array {
		$target = LookupName::parse($hostname) ?? throw new InvalidField('hostname','Enter a valid hostname or IPv4 or IPv6 address.');
		$requested = $target->types($type);
		if (!array_is_list($servers) || count($servers) > SystemNameServers::MAX_DIAGNOSTIC) throw new RuntimeException('Invalid diagnostic DNS server list.');
		foreach ($servers as $server) {
			if (!is_string($server) || SystemNameServers::address($server) !== $server) throw new RuntimeException('Invalid diagnostic DNS server.');
		}
		$queries = $requested;
		if (!$target->isIp && !in_array('A',$queries,true)) $queries[] = 'A';
		$deadline = hrtime(true) + self::BUDGET_NS;
		$remaining = count($queries) + count($servers);
		$answers = [];
		$address = $target->query;
		foreach ($queries as $queryType) {
			$text = $this->query($target->question,$queryType,null,$deadline,$remaining--);
			$reply = $text === null ? null : DrillReply::parse($text,$target->question,$queryType);
			if ($reply === null) continue;
			if ($queryType === 'A' && $reply->values) $address = $reply->values[0];
			if (!in_array($queryType,$requested,true)) continue;
			if ($type === null || $type === 'CNAME') {
				foreach ($reply->aliases as $value) $answers['CNAME '.$value] = ['type'=>'CNAME','data'=>$value];
			}
			foreach ($reply->values as $value) $answers[$queryType.' '.$value] = ['type'=>$queryType,'data'=>$value];
		}
		$timings = [];
		foreach ($servers as $server) {
			$text = $this->query($target->question,$requested[0],$server,$deadline,$remaining--);
			$ms = $text === null ? null : DrillReply::milliseconds($text,$target->question,$requested[0]);
			$timings[] = ['server'=>$server,'query_time'=>$ms === null ? 'No response' : $ms.' msec','query_time_ms'=>$ms];
		}
		return ['hostname'=>$target->display,'query'=>$target->query,'kind'=>$target->isIp ? 'ip' : 'hostname',
			'address'=>$address,'resolved'=>$answers !== [],'answers'=>array_values($answers),'servers'=>$timings];
	}

	private function query(string $name, string $type, ?string $server, int $deadline, int $remaining): ?string {
		$budget = min(1500000000, intdiv($deadline - hrtime(true), $remaining));
		if ($budget < 1000000) return null;
		$seconds = sprintf('%d.%03d', intdiv($budget,1000000000), intdiv($budget % 1000000000,1000000));
		$args = ['/usr/bin/timeout','-s','KILL',$seconds,'/usr/bin/drill',$name.'.',$type];
		if ($server !== null) $args[] = '@'.$server;
		try {
			$result = ($this->command)($args, DrillReply::MAX_BYTES);
		} catch (RuntimeException) {
			return null;
		}
		if (in_array($result->exitCode,[126,127],true)) throw new RuntimeException('The native DNS lookup command is unavailable.');
		if ($result->exitCode === 0 || ($server !== null && $result->exitCode === 1)) return $result->stdout;
		return null;
	}
}
