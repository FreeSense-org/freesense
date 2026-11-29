<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\PfOptions;

use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * The MSS clamping of an interface (`interfaces/<role>/mss`): as in 1.2, the saved value minus 40 for IPv4 and minus 60
 * for IPv6 headers, in one scrub rule per family. Pure value object.
 */
final readonly class InterfaceScrub {
	/** @param array<string,int> $clamps saved MSS by device */
	public function __construct(public array $clamps) {
		if ($clamps === [] || count($clamps) > 128) {
			throw new InvalidArgumentException('Invalid interface MSS clamping.');
		}
		foreach ($clamps as $device => $mss) {
			if (!InterfaceBinding::validDevice((string)$device) || !is_int($mss) || $mss < 576 || $mss > 65535) {
				throw new InvalidArgumentException('Invalid interface MSS clamping.');
			}
		}
	}

	/** The general normalization options apply to these rules too: the first matching scrub rule wins. */
	public function lines(ScrubOptions $scrub): string {
		$options = $scrub->disabled ? '' : ($scrub->noDontFragment ? ' no-df' : '') . ($scrub->randomId ? ' random-id' : '');
		$tail = $scrub->disabled ? ' fragment no reassemble' : ' fragment reassemble';
		$text = '';
		foreach ($this->clamps as $device => $mss) {
			$text .= "scrub on $device inet all$options max-mss " . ($mss - 40) . "$tail\n"
				. "scrub on $device inet6 all$options max-mss " . ($mss - 60) . "$tail\n";
		}
		return $text;
	}
}
