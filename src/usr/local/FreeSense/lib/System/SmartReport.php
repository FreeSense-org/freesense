<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

/** Summarize smartctl text (documented ATA, SCSI and NVMe layouts) and decode its exit status bit mask. */
final class SmartReport {
	private const array EXIT_BITS = [
		0 => 'The smartctl command line did not parse.',
		1 => 'The device could not be opened or did not answer an identify request.',
		2 => 'A S.M.A.R.T. or ATA command failed or returned a bad checksum.',
		3 => 'The drive reports that it is failing.',
		4 => 'A prefailure attribute is at or below its threshold.',
		5 => 'An attribute has been at or below its threshold in the past.',
		6 => 'The device error log records errors.',
		7 => 'The self-test log records errors.',
	];
	private const array INFO = [
		'model' => ['Device Model', 'Model Number', 'Product', 'Model Family'],
		'firmware' => ['Firmware Version', 'Revision'],
		'capacity' => ['User Capacity', 'Total NVM Capacity', 'Namespace 1 Size/Capacity'],
		'rotation' => ['Rotation Rate'],
		'support' => ['SMART support is'],
	];

	/** Raw output is always the authoritative view; this only lifts a few well-known values from it. */
	public static function summarize(string $output): array {
		$lines = preg_split('/\r?\n/', $output) ?: [];
		$health = 'unknown';
		$support = 'unknown';
		$info = [];
		foreach ($lines as $line) {
			// "SMART support is: Unavailable - device lacks SMART capability." (virtual disks), or Available/Enabled.
			if (preg_match('/\ASMART support is:\s+(Unavailable|Available|Enabled|Disabled)/i', $line, $m) === 1) {
				$support = strtolower($m[1]) === 'unavailable' ? 'unavailable' : ($support === 'unknown' ? 'available' : $support);
			}
			if (preg_match('/SMART overall-health self-assessment test result:\s*(\S+)/i', $line, $m) === 1) {
				$health = strtoupper($m[1]) === 'PASSED' ? 'passed' : 'failed';
			} elseif (preg_match('/SMART Health Status:\s*(\S+)/i', $line, $m) === 1) {
				$health = strtoupper($m[1]) === 'OK' ? 'passed' : 'failed';
			} elseif (preg_match('/\A([A-Za-z][A-Za-z0-9 \/]{1,40}?):\s+(\S.{0,120}?)\s*\z/', $line, $m) === 1) {
				foreach (self::INFO as $key => $names) {
					if (in_array($m[1], $names, true) && !isset($info[$key])) $info[$key] = self::text($m[2]);
				}
			}
		}
		$attributes = self::attributes($lines);
		$byId = array_column($attributes, null, 'id');
		$temperature = isset($byId[194]) ? self::leadingInt($byId[194]['raw']) : (isset($byId[190]) ? self::leadingInt($byId[190]['raw']) : null);
		foreach ($lines as $line) {
			if ($temperature === null && preg_match('/\ATemperature:\s+([0-9]{1,3}) Celsius/', $line, $m) === 1) $temperature = (int)$m[1];
			if ($temperature === null && preg_match('/\ACurrent Drive Temperature:\s+([0-9]{1,3}) C/', $line, $m) === 1) $temperature = (int)$m[1];
		}
		return ['health' => $health, 'support' => $support, 'info' => $info, 'temperature' => $temperature,
			'powerOnHours' => isset($byId[9]) ? self::leadingInt($byId[9]['raw']) : null, 'attributes' => $attributes];
	}

	/** @return list<array<string,mixed>> rows of the ATA attribute table */
	private static function attributes(array $lines): array {
		$rows = [];
		$inTable = false;
		foreach ($lines as $line) {
			if (preg_match('/\A\s*ID#\s+ATTRIBUTE_NAME\s+FLAG\s+VALUE\s+WORST\s+THRESH\s+TYPE\s+UPDATED\s+WHEN_FAILED\s+RAW_VALUE\s*\z/', $line) === 1) {
				$inTable = true;
				continue;
			}
			if (!$inTable) continue;
			if (trim($line) === '') break;
			if (preg_match('/\A\s*([0-9]{1,3})\s+(\S{1,40})\s+(0x[0-9a-fA-F]{4})\s+([0-9]{3})\s+([0-9]{3})\s+([0-9]{3})\s+(\S+)\s+(\S+)\s+(\S+)\s+(.{1,80}?)\s*\z/', $line, $m) !== 1) {
				break;
			}
			$rows[] = ['id' => (int)$m[1], 'name' => $m[2], 'flag' => $m[3], 'value' => (int)$m[4], 'worst' => (int)$m[5], 'threshold' => (int)$m[6],
				'type' => $m[7], 'updated' => $m[8], 'failed' => $m[9] === '-' ? '' : $m[9], 'raw' => $m[10],
				'atRisk' => $m[9] !== '-' || ((int)$m[6] > 0 && (int)$m[4] <= (int)$m[6])];
			if (count($rows) >= 64) break;
		}
		return $rows;
	}

	private static function leadingInt(string $raw): ?int {
		return preg_match('/\A([0-9]{1,10})/', $raw, $m) === 1 ? (int)$m[1] : null;
	}

	private static function text(string $value): string {
		return (string)preg_replace('/[\x00-\x1f\x7f]/', '', $value);
	}

	/** Messages for the set bits of smartctl's exit status. 124 and 137 come from timeout(1). */
	public static function exitFlags(int $code): array {
		if ($code === 124 || $code === 137) {
			return ['smartctl did not answer within the time limit.'];
		}
		$flags = [];
		foreach (self::EXIT_BITS as $bit => $message) {
			if ($code >= 0 && $code < 256 && ($code & (1 << $bit)) !== 0) $flags[] = $message;
		}
		return $flags;
	}
}
