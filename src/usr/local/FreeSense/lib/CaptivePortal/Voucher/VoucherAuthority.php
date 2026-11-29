<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Voucher;

use DOMDocument;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\VoucherSettings;
use InvalidArgumentException;

/**
 * Redeem, test and expire vouchers with the 1.2 rules: several codes add their minutes, one bad code refuses them all, the
 * first code carries the whole credit and can be used again until it ends. Anything that cannot be checked grants nothing.
 */
final readonly class VoucherAuthority {
	public const int MAX_CODES = 16;

	public function __construct(private VoucherLedger $ledger) {}

	/**
	 * @param bool $test report only; nothing is marked used
	 * @return array{minutes:int,voucher:string,lines:list<string>} minutes: the credit, 0 for no access, -1 for expired
	 */
	public function redeem(DOMDocument $doc, string $zone, string $input, int $now, bool $test = false): array {
		$refused = ['minutes' => 0, 'voucher' => '', 'lines' => []];
		$element = PortalConfig::voucher($doc, $zone);
		if (!PortalConfig::has($element, 'enable')) return $refused;
		return $this->ledger->transaction(function () use ($doc, $zone, $input, $now, $test, $element): array {
			$rolls = $this->ledger->rolls($doc, $zone);
			$lines = [];
			$marks = [];
			$first = null;
			$total = 0;
			$errors = 0;
			$expired = false;
			foreach (self::codes($input) as $code) {
				if (strlen($code) < 5) {
					$lines[] = "$code invalid: Too short!";
					++$errors;
					continue;
				}
				try {
					['roll' => $roll, 'ticket' => $ticket] = $this->decode($doc, $zone, $code);
				} catch (InvalidArgumentException $reason) {
					$lines[] = "$code invalid: " . $reason->getMessage() . ' !!';
					++$errors;
					continue;
				}
				$first ??= [$code, $roll];
				if (!isset($rolls[$roll]) || $ticket < 1 || $ticket > $rolls[$roll]['count']) {
					$lines[] = "$code ($roll/$ticket): not found on any registered Roll";
					// 1.2 counted such a code as neither error nor credit; here it refuses the whole login.
					++$errors;
					continue;
				}
				$running = $this->ledger->running($zone, $code, $now);
				if ($running !== null) {
					$remaining = intdiv($running['activated'] + 60 * $running['minutes'] - $now, 60);
					$lines[] = "$code ($roll/$ticket) active and good for $remaining Minutes";
					$total += $remaining;
				} elseif ($this->ledger->used($zone, $roll, $ticket) || isset($marks["$roll/$ticket"])) {
					$lines[] = "$code ($roll/$ticket) already used and expired";
					$expired = true;
					++$errors;
				} else {
					$marks["$roll/$ticket"] = [$roll, $ticket];
					$lines[] = "$code ($roll/$ticket) good for {$rolls[$roll]['minutes']} Minutes";
					$total += $rolls[$roll]['minutes'];
				}
			}
			if ($test) {
				$lines[] = $errors > 0 || $first === null ? 'Access denied!' : "Access granted for $total Minutes in total.";
			}
			if ($errors > 0 || $first === null || $total <= 0) {
				return ['minutes' => $expired ? -1 : 0, 'voucher' => '', 'lines' => $lines];
			}
			[$voucher, $roll] = $first;
			if (!$test) {
				foreach ($marks as [$markRoll, $ticket]) $this->ledger->mark($zone, $markRoll, $ticket);
				if ($this->ledger->running($zone, $voucher, $now) === null) $this->ledger->activate($zone, $voucher, $roll, $now, $total);
			}
			return ['minutes' => $total, 'voucher' => $voucher, 'lines' => $lines];
		});
	}

	/** @return list<string> the vouchers of the input that are now used up; their sessions must be disconnected */
	public function expire(DOMDocument $doc, string $zone, string $input): array {
		return $this->ledger->transaction(function () use ($doc, $zone, $input): array {
			$rolls = $this->ledger->rolls($doc, $zone);
			$expired = [];
			foreach (self::codes($input) as $code) {
				if (strlen($code) < 5) continue;
				try {
					['roll' => $roll, 'ticket' => $ticket] = $this->decode($doc, $zone, $code);
				} catch (InvalidArgumentException) {
					continue;
				}
				if (!isset($rolls[$roll]) || $ticket < 1 || $ticket > $rolls[$roll]['count']) continue;
				$this->ledger->end($zone, $code);
				$this->ledger->mark($zone, $roll, $ticket);
				$expired[] = $code;
			}
			return $expired;
		});
	}

	/** @return list<string> */
	public static function codes(string $input): array {
		return array_slice(preg_split('/[\t\n\r ]+/', trim(substr($input, 0, 4096)), -1, PREG_SPLIT_NO_EMPTY) ?: [], 0, self::MAX_CODES);
	}

	/** @return array{roll:int,ticket:int} */
	private function decode(DOMDocument $doc, string $zone, string $code): array {
		$settings = VoucherSettings::read($doc, $zone);
		return self::codec($settings)->decode($code, $settings['publickey']);
	}

	public static function codec(array $settings): VoucherCodec {
		return new VoucherCodec($settings['charset'], (int)$settings['rollbits'], (int)$settings['ticketbits'], (int)$settings['checksumbits'],
			(int)$settings['magic']);
	}

	/** The 1.2 "voucher -p" export: a commented header and one quoted code per line. */
	public static function export(DOMDocument $doc, string $zone, int $roll, int $count): string {
		$settings = VoucherSettings::read($doc, $zone);
		$private = VoucherSettings::key(PortalConfig::voucher($doc, $zone), 'privatekey');
		if ($private === '') throw new InvalidArgumentException('Need private RSA key to print vouchers');
		$codec = self::codec($settings);
		$text = "# Voucher Tickets 1..$count for Roll $roll\n# Nr of Roll Bits     {$settings['rollbits']}\n# Nr of Ticket Bits   {$settings['ticketbits']}\n"
			. "# Nr of Checksum Bits {$settings['checksumbits']}\n# magic initializer   {$settings['magic']}\n# Character Set used  {$settings['charset']}\n#\n";
		for ($ticket = 1; $ticket <= $count; ++$ticket) $text .= '"' . $codec->encode($roll, $ticket, $private) . "\"\n";
		return $text;
	}
}
