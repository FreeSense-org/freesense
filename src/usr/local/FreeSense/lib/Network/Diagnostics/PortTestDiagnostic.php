<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics;

use Closure;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/** One bounded outbound TCP connection attempt through the FreeBSD netcat, never through a shell. */
final readonly class PortTestDiagnostic {
	public const array FIELDS = [
		'host'=>['type'=>'string','format'=>'networkHost','maxBytes'=>253,'required'=>true,'label'=>'Hostname or IP address'],
		'port'=>['type'=>'integer','min'=>1,'max'=>65535,'required'=>true,'label'=>'Port'],
		'srcport'=>['type'=>'integer','min'=>1,'max'=>65535,'required'=>false,'label'=>'Source port'],
		'family'=>['type'=>'enum','choices'=>['ipv4','ipv6'],'required'=>true,'label'=>'IP protocol'],
		'source'=>DiagnosticSources::FIELD,
		'showtext'=>['type'=>'boolean','required'=>true,'label'=>'Show remote text'],
	];
	public const array DEFAULTS = ['family'=>'ipv4','showtext'=>false];
	/** Seconds nc waits to connect and, with remote text, for an idle server. */
	public const int TIMEOUT = 10;
	public const int MAX_OUTPUT = 4096;

	public function __construct(private Closure $command = CommandOutput::read(...)) {}

	/** Source choices come from the current assigned interfaces, never from unchecked request text. */
	public function run(string $host, int $port, ?int $sourcePort, string $family, bool $showText, ?string $source, array $sources): array {
		foreach (['port'=>$port,'srcport'=>$sourcePort] as $field=>$value) {
			$limits = self::FIELDS[$field];
			if ($value !== null && ($value < $limits['min'] || $value > $limits['max'])) throw new InvalidField($field,'Enter a port from 1 to 65535.');
		}
		$target = DiagnosticTarget::select($host,$family,$source,$sources);
		$argv = ['/usr/bin/timeout','-k','1',(string)(self::TIMEOUT + 3),'/usr/bin/nc','-w',(string)self::TIMEOUT,$family === 'ipv4' ? '-4' : '-6'];
		if (!$showText) $argv[] = '-z';
		if ($sourcePort !== null) array_push($argv,'-p',(string)$sourcePort);
		// nc cannot bind a scoped link-local source ("No route to host" on FreeBSD 16): the scoped destination already
		// selects the interface, and the link-local address of that interface is the only possible source.
		if ($target->source !== null && !str_contains($target->source,'%')) array_push($argv,'-s',$target->source);
		array_push($argv,'--',$target->host,(string)$port);
		try {
			$result = ($this->command)($argv,self::MAX_OUTPUT);
		} catch (RuntimeException $error) {
			// More text than the limit proves the server accepted the connection; the text itself is dropped.
			if (!$showText || !str_contains($error->getMessage(),'exceeded its limit')) throw $error;
			return ['ok'=>true,'timed_out'=>false,'oversized'=>true,'output'=>''];
		}
		return ['ok'=>$result->exitCode === 0,'timed_out'=>$result->exitCode === 124,'oversized'=>false,
			'output'=>$showText && $result->exitCode === 0 ? self::clean($result->stdout) : ''];
	}

	/** The remote text is untrusted: valid UTF-8 without control characters, one line ending style. */
	private static function clean(string $text): string {
		if (preg_match('//u',$text) !== 1) $text = preg_replace('/[\x80-\xff]/','?',$text);
		return trim(preg_replace('/[\x00-\x08\x0b-\x1f\x7f\x{80}-\x{9f}]/u','',$text),"\n");
	}
}
