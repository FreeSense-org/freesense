<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Nic;

/** The tuning a profile recommends, limited to the controls the adapter has, and how the adapter differs from it. */
final readonly class TuningRecommender {
	/** @return array<string,string> setting => value; Packet Capture recommends nothing */
	public function recommend(DetectedTuning $detected, NicProfile $profile): array {
		if ($profile === NicProfile::Capture) {
			return [];
		}
		/* a router should not stall every flow behind one slow link with pause frames */
		$want = ['fc' => '0'];
		if ($profile === NicProfile::Latency) {
			if (in_array($detected->driver, TuningControl::LOW_LATENCY_DRIVERS, true)) {
				$want['aim'] = '2';
			}
		} else {
			$want['tx_abdicate'] = '1';
		}
		if ($profile === NicProfile::Throughput) {
			$want['rxds'] = '2048';
			$want['txds'] = '2048';
		}
		return array_intersect_key($want, $detected->controls);
	}

	/**
	 * Settings whose current value differs from the recommendation. A queue or
	 * descriptor value of 0 means the driver default and counts as different.
	 * @param array<string,string> $recommended
	 * @return array<string,array{current:string,recommended:string}>
	 */
	public function differences(DetectedTuning $detected, array $recommended): array {
		$result = [];
		foreach ($recommended as $setting => $value) {
			$current = $detected->controls[$setting] ?? '';
			if ($current !== (string)$value) {
				$result[$setting] = ['current' => $current, 'recommended' => (string)$value];
			}
		}
		return $result;
	}
}
