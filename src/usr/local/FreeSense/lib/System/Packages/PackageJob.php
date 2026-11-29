<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Packages;

use Closure;
use DomainException;
use FreeSense\System\CommandOutput;
use FreeSense\System\SupervisedDaemon;
use RuntimeException;

/**
 * The one background package operation: pkg runs under daemon(8) with its output in a log file, so the browser polls instead of
 * holding a request open. One job at a time: while the child lives it holds the lock on its pid file (daemon -p), and a launch
 * lock serializes two requests that try to start at once. The script is fixed text; the pkg argument vector arrives as
 * positional parameters, never inside the script. The last line of the log records the exit status.
 */
final readonly class PackageJob {
	public const string DIRECTORY = '/var/db/freesense/packages';
	public const string DAEMON = '/usr/sbin/daemon';
	public const string MARKER = 'FS-JOB-EXIT ';
	public const int CHUNK = 65536;
	/**
	 * $0 is the package. pkg ends every process its install scripts leave running, so after a successful run the services the
	 * package names in share/FreeSense/package-services/<package> are started here (a disabled one stays stopped).
	 */
	private const string SCRIPT = <<<'SH'
		"$@"
		code=$?
		list=/usr/local/share/FreeSense/package-services/$0
		if [ "$code" = 0 ] && [ -n "$0" ] && [ -f "$list" ]; then
			while read -r name; do
				case $name in ''|*[!A-Za-z0-9_-]*) continue ;; esac
				/usr/sbin/service "$name" status </dev/null >/dev/null 2>&1 || /usr/sbin/service "$name" start </dev/null
			done < "$list"
		fi
		echo "FS-JOB-EXIT $code"
		SH;

	/** @param Closure(list<string>,int,?array<string,string>):CommandOutput $command */
	public function __construct(private Closure $command, private string $directory = self::DIRECTORY) {}

	public static function standard(): self {
		return new self(CommandOutput::read(...));
	}

	/**
	 * @param list<string> $argv the complete pkg argument vector, executable first
	 * @param array{operation:string,package:string,repository:string} $meta what the Install tab shows
	 * @return string the job id
	 * @throws DomainException when a job is already running
	 * @throws RuntimeException when the job cannot be started
	 */
	public function start(array $argv, array $meta): string {
		if (!array_is_list($argv) || !isset($argv[0]) || !str_starts_with($argv[0], '/')) {
			throw new \InvalidArgumentException('A package job needs an absolute executable.');
		}
		$this->prepare();
		$launch = fopen($this->directory . '/launch.lock', 'c');
		if ($launch === false || !flock($launch, LOCK_EX)) {
			throw new RuntimeException('Cannot lock the package job.');
		}
		try {
			if ($this->running()) {
				throw new DomainException('Another package operation is still running.');
			}
			$id = bin2hex(random_bytes(6));
			$record = json_encode($meta + ['id' => $id, 'startedAt' => time()], JSON_THROW_ON_ERROR);
			if (file_put_contents($this->directory . '/job.log', '') === false || file_put_contents($this->directory . '/job.json', $record) === false) {
				throw new RuntimeException('Cannot record the package job.');
			}
			$daemon = [self::DAEMON, '-p', $this->directory . '/job.pid', '-o', $this->directory . '/job.log', '/bin/sh', '-c', self::SCRIPT, PackageGuard::nameValid($meta['package']) ? $meta['package'] : '', ...$argv];
			$started = ($this->command)(SupervisedDaemon::isolatedArguments($daemon), 512, PackageCatalog::ENVIRONMENT);
			for ($i = 0; $started->exitCode === 0 && $i < 40; ++$i) {
				if ($this->running() || $this->finished() !== null) {
					return $id;
				}
				usleep(50000);
			}
			throw new RuntimeException('The package operation could not be started.');
		} finally {
			flock($launch, LOCK_UN);
			fclose($launch);
		}
	}

	/** @return array{state:string,job:?array<string,mixed>,exitCode:?int} state is idle, running, succeeded, failed or interrupted */
	public function status(): array {
		$raw = is_file($this->directory . '/job.json') ? file_get_contents($this->directory . '/job.json', length: 4097) : false;
		$job = is_string($raw) && strlen($raw) <= 4096 ? json_decode($raw, true) : null;
		if (!is_array($job) || !is_string($job['id'] ?? null)) {
			return ['state' => 'idle', 'job' => null, 'exitCode' => null];
		}
		if ($this->running()) {
			return ['state' => 'running', 'job' => $job, 'exitCode' => null];
		}
		$code = $this->finished();
		return ['state' => $code === null ? 'interrupted' : ($code === 0 ? 'succeeded' : 'failed'), 'job' => $job, 'exitCode' => $code];
	}

	/**
	 * One chunk of the log from a byte offset.
	 * @return array{text:string,offset:int,size:int}
	 */
	public function log(int $offset): array {
		$path = $this->directory . '/job.log';
		clearstatcache(true, $path);
		$size = is_file($path) ? (int)filesize($path) : 0;
		$offset = max(0, min($offset, $size));
		$text = '';
		if ($size > $offset && ($file = fopen($path, 'rb')) !== false) {
			try {
				fseek($file, $offset);
				$bytes = (string)fread($file, self::CHUNK);
			} finally {
				fclose($file);
			}
			$offset += strlen($bytes);
			// pkg redraws progress with carriage returns; the browser gets lines, printable text only.
			$text = (string)preg_replace('/[^\x09\x0A\x20-\x7E]/', '', str_replace(["\r\n", "\r"], "\n", $bytes));
			$text = str_replace(self::MARKER, 'exit status ', $text);
		}
		return ['text' => $text, 'offset' => $offset, 'size' => $size];
	}

	private function prepare(): void {
		if (!is_dir($this->directory) && !mkdir($this->directory, 0700, true) && !is_dir($this->directory)) {
			throw new RuntimeException('Cannot create the package job directory.');
		}
	}

	/** The child holds a lock on its pid file for as long as it lives. */
	private function running(): bool {
		$path = $this->directory . '/job.pid';
		if (!is_file($path)) {
			return false;
		}
		$handle = fopen($path, 'c');
		if ($handle === false) {
			return false;
		}
		try {
			if (flock($handle, LOCK_EX | LOCK_NB)) {
				flock($handle, LOCK_UN);
				return false;
			}
			return true;
		} finally {
			fclose($handle);
		}
	}

	/** The exit status the job wrote as the last line, or null when it left none. */
	private function finished(): ?int {
		$path = $this->directory . '/job.log';
		clearstatcache(true, $path);
		if (!is_file($path)) {
			return null;
		}
		$size = (int)filesize($path);
		$file = fopen($path, 'rb');
		if ($file === false) {
			return null;
		}
		try {
			fseek($file, max(0, $size - 128));
			$tail = (string)fread($file, 128);
		} finally {
			fclose($file);
		}
		return preg_match('/' . preg_quote(self::MARKER, '/') . '(\d{1,3})\s*\z/', $tail, $found) === 1 ? (int)$found[1] : null;
	}
}
