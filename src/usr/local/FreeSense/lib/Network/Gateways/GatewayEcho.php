<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use RuntimeException;

/** A foreground dpinger writes measurements to its owner's pipe and exits on a broken reporting pipe. */
final class GatewayEcho {
	private mixed $process;
	private mixed $pipe;
	private string $buffer = '';
	private ?array $last = null;
	private int $received;

	public function __construct(public readonly string $id, public readonly string $source, public readonly string $key,
		public readonly string $destination, string $directory, string $binary = '/usr/local/bin/dpinger',
		public readonly array $settings = GatewayMonitorSettings::DEFAULTS) {
		$this->received = hrtime(true);
		$arguments = [$binary,'-f','-B',$source,'-i',$id,'-p',$directory . '/probe-' . $id . '.pid',
			...GatewayMonitorSettings::probeArguments($settings),'-r','1000',$destination];
		$this->process = proc_open($arguments, [0=>['file','/dev/null','r'],1=>['pipe','w'],2=>['file','/dev/null','w']],
			$pipes, '/', ['PATH'=>'/bin:/usr/bin','LC_ALL'=>'C']);
		if (!is_resource($this->process)) throw new RuntimeException('Cannot start the native gateway probe.');
		$this->pipe = $pipes[1];
		stream_set_blocking($this->pipe, false);
	}

	public function poll(): array {
		if (!proc_get_status($this->process)['running']) throw new RuntimeException('The gateway probe exited.');
		$chunk = stream_get_contents($this->pipe, 4097);
		if ($chunk === false || strlen($this->buffer . $chunk) > 4096) throw new RuntimeException('Invalid gateway probe report.');
		$lines = explode("\n", $this->buffer . $chunk);
		$this->buffer = array_pop($lines);
		foreach ($lines as $line) {
			if (!preg_match('/\A' . preg_quote($this->id,'/') . ' ([0-9]{1,9}) ([0-9]{1,9}) ([0-9]{1,3})\z/', $line, $m)
				|| (int)$m[3] > 100 || max((int)$m[1], (int)$m[2]) > 120000000) throw new RuntimeException('Invalid gateway probe measurement.');
			$this->last = [(int)$m[1],(int)$m[2],(int)$m[3]];
			$this->received = hrtime(true);
		}
		if (hrtime(true) - $this->received > 5000000000) throw new RuntimeException('The gateway probe stopped reporting.');
		return ['key'=>$this->key,'pending'=>$this->last === null,'metrics'=>$this->last];
	}

	public function stop(): void {
		fclose($this->pipe);
		if (proc_get_status($this->process)['running']) {
			proc_terminate($this->process);
			for ($i = 0; $i < 10 && proc_get_status($this->process)['running']; ++$i) usleep(10000);
			if (proc_get_status($this->process)['running']) proc_terminate($this->process, 9);
		}
		proc_close($this->process);
	}
}
