<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ssh;

use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** Login Protection of Admin Access: the sshguard thresholds (seconds and attack score) and the pass list. */
final readonly class SshGuardSettings {
	public const int DEFAULT_THRESHOLD = 30;
	public const int DEFAULT_BLOCK_TIME = 120;
	public const int DEFAULT_DETECTION_TIME = 1800;
	public const int MAX_VALUE = 31536000;
	public const int MAX_PASS_LIST = 64;

	/** @param list<string> $passList addresses or networks that bypass login protection */
	public function __construct(public int $threshold = self::DEFAULT_THRESHOLD, public int $blockTime = self::DEFAULT_BLOCK_TIME,
		public int $detectionTime = self::DEFAULT_DETECTION_TIME, public array $passList = []) {
		foreach ([$threshold, $blockTime, $detectionTime] as $value) {
			if ($value < 1 || $value > self::MAX_VALUE) throw new InvalidArgumentException('Invalid login protection value.');
		}
		if (count($passList) > self::MAX_PASS_LIST || !array_is_list($passList) || count(array_unique($passList)) !== count($passList)) {
			throw new InvalidArgumentException('Invalid login protection pass list.');
		}
		foreach ($passList as $entry) {
			if (!is_string($entry) || !TextFormat::IpHostOrNetwork->accepts($entry)) throw new InvalidArgumentException('Invalid login protection pass list.');
		}
	}
}
