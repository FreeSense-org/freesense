<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Wireless;

/** What `ifconfig -v <wlan> list chan` says a radio can do: standards, channels and HT channel widths. */
final class RadioCapabilities {
	/**
	 * @return array{standards:list<string>,modes:array<string,list<string>>,channels:array<string,string>,widths:array<string,array<string,list<string>>>}
	 *   `modes` standard => channels, `channels` channel => frequency in MHz, `widths` standard => channel => width tokens (ht/20, ht/40+)
	 */
	public static function parse(string $output): array {
		$modes = [];
		$channels = [];
		$widths = [];
		preg_match_all('/Channel\s+([0-9]{1,3})\s*:\s*([0-9]{3,5})\*?\s+MHz\s+(11[abg])(?:\s+(v?ht)(?:\/([0-9]{2,3})([+-]|\+[0-9]{2,3})?)?)?/', $output, $found, PREG_SET_ORDER);
		foreach ($found as $match) {
			[, $channel, $frequency, $base] = $match;
			$channels[$channel] ??= $frequency;
			$high = ($match[4] ?? '') !== '';
			// As the pinned page: 11g implies 11b, and a high throughput channel is an 11ng (2.4 GHz) or 11na (5 GHz) one.
			if ($base === '11g') {
				$modes['11b'] ??= [];
			}
			if ($high) {
				$modes[$base] ??= [];
			}
			$standard = $high ? ($base === '11a' ? '11na' : '11ng') : $base;
			$modes[$standard][] = $channel;
			if ($high && ($match[5] ?? '') !== '') {
				$widths[$standard][$channel][] = $match[4] . '/' . $match[5] . ($match[6] ?? '');
			}
		}
		foreach ($modes as $standard => $list) {
			$modes[$standard] = array_values(array_unique($list));
		}
		foreach ($widths as $standard => $byChannel) {
			foreach ($byChannel as $channel => $list) {
				$widths[$standard][$channel] = array_values(array_unique($list));
			}
		}
		ksort($modes, SORT_NATURAL);
		return ['standards' => array_keys($modes), 'modes' => $modes, 'channels' => $channels, 'widths' => $widths];
	}

	/** All widths any channel offers, for the Channel width choice. @return list<string> */
	public static function widthChoices(array $capabilities): array {
		$all = [];
		foreach ($capabilities['widths'] as $byChannel) {
			foreach ($byChannel as $list) {
				array_push($all, ...$list);
			}
		}
		$all = array_values(array_unique($all));
		sort($all, SORT_NATURAL);
		return $all;
	}
}
