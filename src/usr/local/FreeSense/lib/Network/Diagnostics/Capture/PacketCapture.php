<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics\Capture;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\CommandOutput;
use FreeSense\System\SupervisedDaemon;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/**
 * Diagnostics > Packet Capture: start (bounded by count, duration and size), stop, status, decoded view and removal of the
 * one stored capture. Callers authorize first. tcpdump always runs as an argument vector, drops to `nobody` once the device
 * or file is open, and takes only a listed interface and an expression built by CaptureFilter.
 */
final readonly class PacketCapture {
	public const string TCPDUMP = '/usr/sbin/tcpdump';
	public const string WORKER = '/usr/local/sbin/freesense-packet-capture';
	public const int DEFAULT_COUNT = 1000;
	public const int DEFAULT_SECONDS = 600;
	public const int MAX_SECONDS = 86400;
	public const int MAX_MEGABYTES = 64;
	public const int MAX_VIEW_BYTES = 1048576;
	public const array DETAILS = ['normal' => 'Normal', 'medium' => 'Medium', 'high' => 'High', 'full' => 'Full'];
	public const array DETAIL_OPTIONS = ['normal' => ['-q'], 'medium' => ['-v'], 'high' => ['-vv'], 'full' => ['-vv', '-e']];
	public const array TYPES = ['default' => 'Default Type', 'aodv' => 'AODV', 'carp' => 'CARP', 'cnfp' => 'CNFP', 'lmp' => 'LMP', 'pgm' => 'PGM',
		'pgm_zmtp1' => 'PGM_ZMTP1', 'resp' => 'RESP', 'radius' => 'RADIUS', 'rpc' => 'RPC', 'rtp' => 'RTP', 'rtcp' => 'RTCP', 'snmp' => 'SNMP',
		'tftp' => 'TFTP', 'vat' => 'VAT', 'wb' => 'WB', 'zmtp1' => 'ZMTP1', 'vxlan' => 'VXLAN'];

	/**
	 * @param ?Closure(list<string>): int $run a short command, returning its exit status
	 * @param ?Closure(): void $launch start the worker in the background
	 * @param ?Closure(): list<string> $devices
	 * @param ?Closure(list<string>, int): array{string,bool} $decode decoded text and whether it was cut
	 */
	public function __construct(public CaptureStore $store = new CaptureStore(), private CaptureFilter $filter = new CaptureFilter(),
		private ?Closure $run = null, private ?Closure $launch = null, private ?Closure $devices = null, private ?Closure $decode = null) {}

	public function installed(): bool {
		return $this->run !== null || is_executable(self::TCPDUMP);
	}

	/** @return array<string,string> device => label: assigned interfaces, then VPN and loopback devices, then unassigned ones */
	public function interfaces(DOMDocument $document): array {
		$devices = $this->devices !== null ? ($this->devices)() : array_map(strval(...), array_keys((new SnapshotCollector())->collect()->devices));
		$path = new DOMXPath($document);
		$names = [];
		try {
			foreach (InterfaceBinding::selectableBindings($document) as $role => $binding) {
				$names[$binding->device] ??= $binding->field('descr') ?: strtoupper($role);
			}
		} catch (InvalidArgumentException) {
			// Interfaces that need repair are listed by device name.
		}
		$assigned = $special = $unassigned = [];
		foreach ($devices as $device) {
			if (preg_match('/\A(?:pfsync|pflog)[0-9]+\z/', $device) === 1 || !SnapshotCollector::validDevice($device)) continue;
			$name = $names[$device] ?? match ($device) { 'enc0' => 'IPsec', 'lo0' => 'Localhost', default => null };
			$label = ($name ?? 'unassigned') . " ($device)";
			if (preg_match('/\A(?:lo|gif|gre|vxlan|ppp|pppoe|pptp|l2tp|enc|ipsec|ovpn[sc]|tun_wg)[0-9]+/', $device) === 1) $special[$device] = $label;
			elseif ($name !== null) $assigned[$device] = $label;
			else $unassigned[$device] = $label;
		}
		// Keep the configured order of the assigned interfaces.
		$ordered = [];
		foreach (array_keys($names) as $device) {
			if (isset($assigned[$device])) $ordered[$device] = $assigned[$device];
		}
		return $ordered + $assigned + $special + $unassigned;
	}

	/**
	 * The argument vector and the recorded facts of a validated request.
	 * @param array<string,mixed> $f
	 * @return array{argv:list<string>,capture:array<string,mixed>}
	 */
	public function plan(DOMDocument $document, array $f): array {
		$device = (string)$f['interface'];
		if (!array_key_exists($device, $this->interfaces($document))) throw new InvalidField('interface', 'No valid interface selected.');
		$count = (int)$f['count'];
		$length = (int)$f['length'];
		$seconds = (int)$f['duration'];
		$megabytes = (int)$f['size'];
		if ($count < 0 || $count > 100_000_000) throw new InvalidField('count', 'Invalid Packet Count.');
		if ($length < 0 || $length > 262144) throw new InvalidField('length', 'Invalid Packet Length.');
		if ($seconds < 1 || $seconds > self::MAX_SECONDS) throw new InvalidField('duration', 'Enter a duration from 1 to ' . self::MAX_SECONDS . ' seconds.');
		if ($megabytes < 1 || $megabytes > self::MAX_MEGABYTES) throw new InvalidField('size', 'Enter a file size from 1 to ' . self::MAX_MEGABYTES . ' MiB.');
		$expression = $this->filter->expression($f, CaptureFilter::vlanSupported($device));
		$argv = [self::TCPDUMP, '-n', '-i', $device];
		if (!$f['promiscuous']) $argv[] = '-p';
		if ($count > 0) array_push($argv, '-c', (string)$count);
		if ($length > 0) array_push($argv, '-s', (string)$length);
		array_push($argv, '-U', '--immediate-mode', '-Z', 'nobody', '-w', '-');
		if ($expression !== '') $argv[] = $expression;
		return ['argv' => $argv, 'capture' => ['interface' => $device, 'expression' => $expression, 'count' => $count,
			'maxSeconds' => $seconds, 'maxBytes' => $megabytes * 1048576, 'command' => implode(' ', array_map(
				static fn(string $word): string => str_contains($word, ' ') || str_contains($word, '(') ? "'$word'" : $word, $argv))]];
	}

	/** @param array<string,mixed> $f */
	public function start(DOMDocument $document, array $f): void {
		if (!$this->installed()) throw new RuntimeException('Packet capture requires FreeBSD with tcpdump.');
		$plan = $this->plan($document, $f);
		$run = $this->run ?? static fn(array $argv): int => CommandOutput::read($argv, 65536)->exitCode;
		// Compile the filter on the chosen interface first, so a refused expression is reported at once.
		if ($plan['capture']['expression'] !== ''
			&& $run([self::TCPDUMP, '-d', '-i', $plan['capture']['interface'], $plan['capture']['expression']]) !== 0) {
			throw new InvalidField('interface', 'tcpdump refused the filter on this interface.');
		}
		$this->store->exclusive(function () use ($plan): void {
			if ($this->store->running()) throw new RuntimeException('A packet capture is already running.');
			$this->store->remove('stop', 'status.json', CaptureStore::CAPTURE, CaptureStore::TAIL);
			$this->store->write('request.json', $plan);
			($this->launch ?? self::launchWorker(...))();
			for ($attempt = 0; $attempt < 100; ++$attempt) {
				if ($this->store->running() || $this->store->read('status.json') !== null) return;
				usleep(50000);
			}
			$this->store->remove('request.json');
			throw new RuntimeException('The packet capture did not start.');
		});
	}

	public function stop(): void {
		if (!$this->store->running()) return;
		$this->store->requestStop();
		for ($attempt = 0; $attempt < 100; ++$attempt) {
			if (!$this->store->running()) return;
			usleep(50000);
		}
		throw new RuntimeException('The packet capture did not stop.');
	}

	public function clear(): void {
		$this->store->exclusive(function (): void {
			if ($this->store->running()) throw new RuntimeException('Stop the packet capture before clearing it.');
			$this->store->remove('request.json', 'status.json', 'stop', 'errors', CaptureStore::CAPTURE, CaptureStore::TAIL);
		});
	}

	/** @return array{running:bool,last:?array<string,mixed>} */
	public function status(): array {
		$running = $this->store->running();
		$last = $this->store->read('status.json');
		if ($last !== null) {
			$last['filename'] = self::filename($last);
			$file = $this->store->path(CaptureStore::CAPTURE);
			clearstatcache(true, $file);
			$last['size'] = is_file($file) ? (int)filesize($file) : 0;
			$last['available'] = !$running && $last['size'] > 0;
			// A worker that was killed leaves no stop time behind.
			if (!$running && ($last['stopped'] ?? null) === null) $last['reason'] = 'ended';
		}
		return ['running' => $running, 'last' => $last];
	}

	public static function filename(array $status): string {
		$device = preg_replace('/[^A-Za-z0-9_.-]/', '', (string)($status['interface'] ?? ''));
		return "packetcapture-$device-" . gmdate('YmdHis', (int)($status['started'] ?? 0)) . '.pcap';
	}

	/** @return array{0:resource,1:int,2:string}|null stream, size and file name of the finished capture */
	public function download(): ?array {
		$status = $this->status();
		if (!($status['last']['available'] ?? false)) return null;
		$stream = fopen($this->store->path(CaptureStore::CAPTURE), 'rb');
		if ($stream === false) return null;
		return [$stream, (int)fstat($stream)['size'], $status['last']['filename']];
	}

	/** Decoded text: the newest packets of a running capture, or the stored capture from its start. */
	public function view(string $detail, string $type, bool $lookup): array {
		if (!isset(self::DETAILS[$detail])) throw new InvalidField('viewdetail', 'Select a view detail.');
		if (!isset(self::TYPES[$type])) throw new InvalidField('viewtype', 'Select a view type.');
		$running = $this->store->running();
		$file = $this->store->path($running ? CaptureStore::TAIL : CaptureStore::CAPTURE);
		clearstatcache(true, $file);
		if (!is_file($file) || filesize($file) < 24) return ['running' => $running, 'output' => '', 'truncated' => false];
		$argv = ['/usr/bin/timeout', '-s', 'KILL', $running ? '10' : '60', self::TCPDUMP];
		if (!$lookup) $argv[] = '-n';
		array_push($argv, ...self::DETAIL_OPTIONS[$detail]);
		if ($type !== 'default') array_push($argv, '-T', $type);
		array_push($argv, '-Z', 'nobody', '-r', $file);
		[$output, $truncated] = ($this->decode ?? self::decodeNative(...))($argv, self::MAX_VIEW_BYTES);
		$output = (string)preg_replace('/[^\x09\x0a\x20-\x7e\x80-\xff]/', '.', $output);
		return ['running' => $running, 'output' => $output, 'truncated' => $truncated];
	}

	private static function decodeNative(array $argv, int $limit): array {
		$process = proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
		if ($process === false) throw new RuntimeException('The capture could not be decoded.');
		$output = (string)stream_get_contents($pipes[1], $limit + 1);
		$truncated = strlen($output) > $limit;
		fclose($pipes[1]);
		if ($truncated) proc_terminate($process);
		$exit = proc_close($process);
		// 124 and 137: the time limit ended a slow decode; what it printed is still shown.
		if (!$truncated && $exit !== 0 && $output === '') throw new RuntimeException('The capture could not be decoded with these options.');
		return [substr($output, 0, $limit), $truncated || in_array($exit, [124, 137], true)];
	}

	private static function launchWorker(): void {
		$argv = SupervisedDaemon::isolatedArguments(['/usr/sbin/daemon', '-f', '/usr/local/bin/php', self::WORKER, 'run']);
		if (CommandOutput::read($argv, 512, ['PATH' => '/bin:/usr/bin:/usr/local/bin', 'LC_ALL' => 'C'])->exitCode !== 0) {
			throw new RuntimeException('The packet capture did not start.');
		}
	}
}
