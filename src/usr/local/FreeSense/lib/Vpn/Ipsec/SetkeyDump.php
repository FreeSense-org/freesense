<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use FreeSense\System\CommandOutput;
use RuntimeException;

/**
 * Kernel security policies (`setkey -DP`) and associations (`setkey -D`) for Status > IPsec SPDs and SADs, parsed like
 * the pinned ipsec_dump_spd() and ipsec_dump_sad(). Parsing is pure; reading runs the fixed setkey binary with argv only.
 * Key material never leaves the parser: only addresses, protocol, SPI, reqid, algorithm names and byte counts are kept.
 */
final readonly class SetkeyDump {
	public const int OUTPUT_LIMIT = 4194304;

	public function __construct(private string $binary = '/sbin/setkey') {}

	/** @return list<array<string,string>> */
	public function policies(): array {
		return self::parsePolicies($this->run(['-DP']));
	}

	/** @return list<array<string,string>> */
	public function associations(): array {
		return self::parseAssociations($this->run(['-D']));
	}

	/**
	 * Delete one security association (Status > IPsec > SADs, pinned status_ipsec_sad.php act=del). The values go into setkey's
	 * command input, so only an address pair (NAT-T endpoints as address[port]), a known protocol and a hex SPI are accepted.
	 */
	public function delete(string $source, string $destination, string $protocol, string $spi): void {
		$line = self::deleteCommand($source, $destination, $protocol, $spi);
		$process = proc_open([$this->binary, '-c'], [0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes, '/');
		if ($process === false) {
			throw new RuntimeException('Could not run setkey.');
		}
		fwrite($pipes[0], $line);
		fclose($pipes[0]);
		if (proc_close($process) !== 0) {
			throw new RuntimeException('The security association could not be deleted.');
		}
	}

	/** The validated setkey command line, or InvalidArgumentException. */
	public static function deleteCommand(string $source, string $destination, string $protocol, string $spi): string {
		$endpoint = static function (string $value): bool {
			return preg_match('/\A([^\[\]\s;]+)(\[[0-9]{1,5}\])?\z/', $value, $m) === 1 && filter_var($m[1], FILTER_VALIDATE_IP) !== false;
		};
		$protocol = strtolower($protocol);
		if (!$endpoint($source) || !$endpoint($destination) || !in_array($protocol, ['esp', 'ah', 'ipcomp'], true)
			|| preg_match('/\A(?:0x)?[0-9a-f]{1,8}\z/i', $spi) !== 1) {
			throw new \InvalidArgumentException('Select a listed security association.');
		}
		$spi = str_starts_with(strtolower($spi), '0x') ? $spi : '0x' . $spi;
		return "delete $source $destination $protocol $spi ;\n";
	}

	/** @param list<string> $arguments */
	private function run(array $arguments): string {
		$result = CommandOutput::read([$this->binary, ...$arguments], self::OUTPUT_LIMIT);
		if ($result->exitCode !== 0) {
			throw new RuntimeException('Could not read the kernel IPsec tables.');
		}
		return $result->stdout;
	}

	/** @return list<array<string,string>> */
	public static function parsePolicies(string $text): array {
		$spd = [];
		$current = null;
		$i = 0;
		foreach (explode("\n", $text) as $line) {
			$line = rtrim($line);
			if ($line === '') {
				continue;
			}
			if ($line === 'No SPD entries.') {
				break;
			}
			if ($line[0] !== "\t") {
				if (is_array($current)) {
					$spd[] = $current;
				}
				$parts = explode(' ', $line);
				$current = ['srcid' => self::beforeBracket($parts[0] ?? ''), 'dstid' => self::beforeBracket($parts[1] ?? '')];
				$i = 0;
			} elseif (is_array($current)) {
				$parts = explode(' ', trim($line));
				switch ($i) {
					case 1:
						if (($parts[1] ?? '') === 'none') {
							$current = null;
						} else {
							$current['dir'] = $parts[0] ?? '';
						}
						break;
					case 2:
						$spec = explode('/', $parts[0] ?? '');
						$current['proto'] = $spec[0] ?? '';
						$ends = explode('-', $spec[2] ?? '', 2);
						$current['src'] = $ends[0];
						$current['dst'] = $ends[1] ?? '';
						$level = $spec[3] ?? '';
						$current['level'] = str_contains($level, ':') ? substr($level, 0, strpos($level, ':')) : $level;
						$current['reqid'] = str_contains($level, ':') ? substr($level, strpos($level, ':') + 1) : '';
						break;
					default:
						if (str_starts_with($parts[0] ?? '', 'spid')) {
							$scope = explode('=', $parts[3] ?? '', 2)[1] ?? '';
							$current['scope'] = $scope;
							if ($scope === 'ifnet') {
								$current['ifname'] = explode('=', $parts[4] ?? '', 2)[1] ?? '';
							}
						}
				}
			}
			++$i;
		}
		if (is_array($current)) {
			$spd[] = $current;
		}
		return $spd;
	}

	/** @return list<array<string,string>> */
	public static function parseAssociations(string $text): array {
		$sad = [];
		$current = null;
		foreach (explode("\n", $text) as $line) {
			$line = rtrim($line);
			if ($line === '' || $line[0] === ' ') {
				continue;
			}
			if ($line === 'No SAD entries.') {
				break;
			}
			if ($line[0] !== "\t") {
				if (is_array($current)) {
					$sad[] = $current;
				}
				$parts = explode(' ', $line);
				$current = ['src' => $parts[0] ?? '', 'dst' => $parts[1] ?? ''];
				continue;
			}
			if (!is_array($current)) {
				continue;
			}
			$parts = explode(' ', trim($line));
			foreach ($parts as $index => $word) {
				if ($word === 'esp' || $word === 'ah' || $word === 'esp-udp' || $word === 'ipcomp') {
					$current['proto'] = $word;
				} elseif (str_starts_with($word, 'spi=')) {
					$current['spi'] = self::hexInParens($word);
				} elseif (str_starts_with($word, 'reqid=')) {
					$current['reqid'] = self::hexInParens($word);
				} elseif ($word === 'E:') {
					$current['ealgo'] = $parts[$index + 1] ?? '';
					break;
				} elseif ($word === 'A:') {
					$current['aalgo'] = $parts[$index + 1] ?? '';
					break;
				} elseif ($word === 'current:') {
					$bytes = $parts[$index + 1] ?? '';
					$current['data'] = (string)(int)$bytes;
					break;
				}
			}
		}
		if (is_array($current)) {
			$sad[] = $current;
		}
		return $sad;
	}

	private static function beforeBracket(string $text): string {
		$pos = strpos($text, '[');
		return $pos === false ? $text : substr($text, 0, $pos);
	}

	/** `spi=3238338651(0xc105ac5b)` -> `c105ac5b` */
	private static function hexInParens(string $word): string {
		return preg_match('/\(0x([0-9a-f]+)\)/i', $word, $m) === 1 ? strtolower($m[1]) : '';
	}
}
