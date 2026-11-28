<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;

final readonly class PingDiagnostic {
	public const array FIELDS = [
		'host'=>['type'=>'string','format'=>'networkHost','maxBytes'=>253,'required'=>true,'label'=>'Hostname or IP address'],
		'family'=>['type'=>'enum','choices'=>['ipv4','ipv6'],'required'=>true,'label'=>'IP protocol'],
		'count'=>['type'=>'integer','min'=>1,'max'=>10,'required'=>true,'label'=>'Number of pings'],
		'interval'=>['type'=>'integer','min'=>1,'max'=>10,'required'=>true,'label'=>'Interval (seconds)'],
	];
	public const array DEFAULTS = ['family'=>'ipv4','count'=>3,'interval'=>1];
	private const int MAX_OUTPUT = 8192;

	public function __construct(private Closure $command = CommandOutput::read(...)) {}

	/** Source choices come from the current assigned interfaces, never from unchecked request text. */
	public function run(string $host, string $family, int $count, int $interval, ?string $source, array $sources): array {
		foreach (['count'=>$count,'interval'=>$interval] as $field=>$value) {
			$limits = self::FIELDS[$field];
			if ($value < $limits['min'] || $value > $limits['max']) throw new InvalidField($field,'Enter a value from 1 to 10.');
		}
		$target = DiagnosticTarget::select($host,$family,$source,$sources);
		$argv = ['/usr/bin/timeout','-k','1',(string)(6 + ($count - 1) * $interval),'/sbin/ping',
			$family === 'ipv4' ? '-4' : '-6','-n','-c',(string)$count,'-i',(string)$interval];
		if ($target->source !== null) array_push($argv,'-S',$target->source);
		$result = ($this->command)([...$argv,$target->host],self::MAX_OUTPUT);
		return ['ok'=>$result->exitCode === 0,'timed_out'=>$result->exitCode === 124,
			'output'=>preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/','',trim($result->stdout))];
	}
}
