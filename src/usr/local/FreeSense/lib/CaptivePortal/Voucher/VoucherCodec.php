<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Voucher;

use InvalidArgumentException;

/**
 * Voucher codes in the 1.2 format, so vouchers printed by 1.2 stay valid: the roll, ticket and checksum fields with the
 * magic number, signed with the short private key and written with the character set, least significant digit first.
 */
final readonly class VoucherCodec {
	public function __construct(private string $charset, private int $rollBits, private int $ticketBits, private int $checksumBits,
		private int $magic) {
		if (strlen($charset) < 2 || strlen($charset) > 255 || preg_match('/\A[\x21-\x7e]+\z/D', $charset) !== 1) {
			throw new InvalidArgumentException('Need at least 2 characters to create vouchers.');
		}
		foreach ([$rollBits, $ticketBits, $checksumBits] as $bits) {
			if ($bits < 1 || $bits > 31) throw new InvalidArgumentException('Voucher field sizes must be between 1 and 31 bits.');
		}
	}

	/** @return array{roll:int,ticket:int} @throws InvalidArgumentException with the reason a code is refused */
	public function decode(string $code, string $publicPem): array {
		$key = VoucherKeys::publicKey($publicPem);
		[$bytes, $magic] = $this->fit($key['n']);
		$base = strlen($this->charset);
		$value = 0;
		for ($i = strlen($code) - 1; $i >= 0 && $code[$i] !== ' '; --$i) {
			$digit = strpos($this->charset, $code[$i]);
			if ($digit === false) throw new InvalidArgumentException('illegal character found');
			$low = ($value & 0xffffffff) * $base + $digit;
			$high = Modulus64::shift($value, 32) * $base + ($low >> 32);
			$value = (($high & 0xffffffff) << 32) | ($low & 0xffffffff);
		}
		if ($bytes < 8) $value &= (1 << (8 * $bytes)) - 1;
		if (!Modulus64::below($value, $key['n'])) throw new InvalidArgumentException('Invalid code');
		$clear = (new Modulus64($key['n']))->power($value, $key['e']);
		$roll = $clear & ((1 << $this->rollBits) - 1);
		$ticket = Modulus64::shift($clear, $this->rollBits) & ((1 << $this->ticketBits) - 1);
		$checksum = Modulus64::shift($clear, $this->rollBits + $this->ticketBits) & ((1 << $this->checksumBits) - 1);
		if (Modulus64::shift($clear, $this->rollBits + $this->ticketBits + $this->checksumBits) !== $magic) {
			throw new InvalidArgumentException('Invalid magic');
		}
		if (($ticket + $roll) % (1 << $this->checksumBits) !== $checksum) throw new InvalidArgumentException('Invalid checksum');
		return ['roll' => $roll, 'ticket' => $ticket];
	}

	public function encode(int $roll, int $ticket, string $privatePem): string {
		$key = VoucherKeys::privateKey($privatePem);
		[$bytes, $magic] = $this->fit($key['n']);
		if ($roll < 0 || $roll >= (1 << $this->rollBits) || $ticket < 1 || $ticket >= (1 << $this->ticketBits)) {
			throw new InvalidArgumentException('The roll or ticket number does not fit its field.');
		}
		$clear = ($magic << $this->checksumBits) | (($ticket + $roll) % (1 << $this->checksumBits));
		$clear = (($clear << $this->ticketBits) | $ticket) << $this->rollBits | $roll;
		// The top bit stays clear so the value is below the modulus.
		$clear &= Modulus64::shift(-1, 65 - 8 * $bytes);
		$value = (new Modulus64($key['n']))->power($clear, $key['d']);
		$base = strlen($this->charset);
		$code = '';
		while ($value !== 0) {
			$high = Modulus64::shift($value, 32);
			$low = (($high % $base) << 32) | ($value & 0xffffffff);
			$code .= $this->charset[$low % $base];
			$value = (intdiv($high, $base) << 32) | intdiv($low, $base);
		}
		return $code;
	}

	/** @return array{int,int} the code length in bytes and the magic number cut to the bits left for it */
	private function fit(int $modulus): array {
		$bytes = min(8, intdiv(Modulus64::bits($modulus), 8));
		$used = $this->rollBits + $this->ticketBits + $this->checksumBits;
		if (1 + ($used >> 3) > $bytes) throw new InvalidArgumentException('roll+voucher+checksum bits too large for given key');
		$bits = $bytes * 8 - ($used + 1);
		$magic = $bits <= 0 ? 0 : ($bits >= 63 ? $this->magic : $this->magic & ((1 << $bits) - 1));
		return [$bytes, $magic];
	}
}
