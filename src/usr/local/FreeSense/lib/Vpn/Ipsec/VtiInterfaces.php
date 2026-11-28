<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Vpn\Ipsec;

use FreeSense\System\CommandOutput;
use RuntimeException;

/**
 * Creates, readdresses and removes if_ipsec(4) VTI devices with ifconfig(8) (argv only), following a VtiPlan. Devices of
 * the plan are recreated so the reqid and tunnel endpoints always match; `ipsecN` devices the plan no longer names are
 * destroyed (1.2 cleaned up unused VTI interfaces the same way).
 */
final readonly class VtiInterfaces {
	public function __construct(private string $ifconfig = '/sbin/ifconfig') {}

	/** @param list<string> $existing current ipsecN devices @return list<string> the commands' summary for the log */
	public function apply(VtiPlan $plan, array $existing): array {
		$done = [];
		$wanted = array_column($plan->devices, 'device');
		foreach ($existing as $device) {
			if (preg_match('/\Aipsec[0-9]{1,5}\z/', $device) === 1 && !in_array($device, $wanted, true)) {
				$this->run([$device, 'destroy']);
				$done[] = "removed $device";
			}
		}
		foreach ($plan->devices as $vti) {
			$device = $vti['device'];
			if (preg_match('/\Aipsec[0-9]{1,5}\z/', $device) !== 1) {
				throw new RuntimeException('Invalid VTI device name.');
			}
			if (in_array($device, $existing, true)) {
				$this->run([$device, 'destroy']);
			}
			$this->run([$device, 'create', 'reqid', (string)$vti['reqid']]);
			$this->run([$device, $vti['family'], 'tunnel', $vti['local'], $vti['remote'], 'up']);
			foreach ($vti['addresses'] as $address) {
				$argv = [$device, $address['family'], $address['local']];
				if ($address['peer'] !== '') {
					$argv[] = $address['peer'];
				}
				if ($address['alias']) {
					$argv[] = 'alias';
				}
				$this->run($argv);
			}
			$done[] = "configured $device";
		}
		return $done;
	}

	/** @param list<string> $arguments */
	private function run(array $arguments): void {
		$result = CommandOutput::read([$this->ifconfig, ...$arguments], 4096);
		if ($result->exitCode !== 0) {
			throw new RuntimeException('Could not configure IPsec VTI device ' . $arguments[0] . '.');
		}
	}
}
