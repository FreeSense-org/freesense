<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;

final readonly class TracerouteDiagnostic {
	public const array FIELDS = [
		'host'=>['type'=>'string','format'=>'networkHost','maxBytes'=>253,'required'=>true,'label'=>'Hostname or IP address'],
		'family'=>['type'=>'enum','choices'=>['ipv4','ipv6'],'required'=>true,'label'=>'IP protocol'],
		'hops'=>['type'=>'integer','min'=>1,'max'=>64,'required'=>true,'label'=>'Maximum number of hops'],
		'resolve'=>['type'=>'boolean','required'=>true,'label'=>'Resolve hop addresses'],
		'icmp'=>['type'=>'boolean','required'=>true,'label'=>'Use ICMP probes'],
	];
	public const array DEFAULTS = ['family'=>'ipv4','hops'=>18,'resolve'=>false,'icmp'=>false];
	private const int MAX_OUTPUT = 32768;

	public function __construct(private Closure $command = CommandOutput::read(...)) {}

	public function run(string $host, string $family, int $hops, bool $resolve, bool $icmp, ?string $source, array $sources): array {
		if ($hops < self::FIELDS['hops']['min'] || $hops > self::FIELDS['hops']['max']) {
			throw new InvalidField('hops','Enter a value from 1 to 64.');
		}
		$target = DiagnosticTarget::select($host,$family,$source,$sources);
		$ipv6 = $family === 'ipv6';
		$duration = 8 + $hops * 6;
		$argv = ['/usr/bin/timeout','-k','1',(string)$duration,$ipv6 ? '/usr/sbin/traceroute6' : '/usr/sbin/traceroute'];
		if (!$resolve) $argv[] = '-n';
		elseif ($ipv6) $argv[] = '-l';
		if ($target->source !== null) array_push($argv,'-s',$target->source);
		if ($icmp) $argv[] = '-I';
		array_push($argv,'-w','2','-m',(string)$hops,$target->host);
		$result = ($this->command)($argv,self::MAX_OUTPUT);
		return ['ok'=>$result->exitCode === 0,'timed_out'=>$result->exitCode === 124,
			'output'=>preg_replace('/[\x00-\x08\x0b-\x1f\x7f]/','',trim($result->stdout))];
	}
}
