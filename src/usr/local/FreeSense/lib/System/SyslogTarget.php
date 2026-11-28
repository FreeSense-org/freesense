<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\TextFormat;

/** Canonical destination shared by the remote logging editor and the syslog.conf writer. */
final readonly class SyslogTarget {
	public const int MAX_BYTES = 260;
	private function __construct(public string $host, public int $port, public ?int $family) {}

	public static function parse(string $value): ?self {
		if ($value === '' || strlen($value) > self::MAX_BYTES) return null;
		$host = $value;
		$port = null;
		$bracketed = $value[0] === '[';
		if ($bracketed) {
			if (!preg_match('/\A\[([^\]]+)\](?::([0-9]+))?\z/', $value, $parts)) return null;
			$host = $parts[1];
			$port = $parts[2] ?? null;
		} elseif (substr_count($value, ':') === 1) {
			[$host,$port] = explode(':', $value, 2);
		}
		if ($port !== null && (!preg_match('/\A[1-9][0-9]{0,4}\z/', $port) || (int)$port > 65535)) return null;
		[$address,$scope] = array_pad(explode('%', $host, 2), 2, null);
		$ip = IpLiteral::parse($address);
		if ($ip !== null) {
			if ($ip->prefix !== null || ($bracketed && $ip->version() !== 6)) return null;
			if ($scope !== null) {
				if (!$ip->overlaps(IpLiteral::parse('fe80::/10')) || !InterfaceBinding::validDevice($scope)) return null;
			} elseif (!$ip->isBindHost()) return null;
			$host = $ip->selector() . ($scope === null ? '' : '%' . $scope);
		} elseif ($bracketed || $scope !== null || !TextFormat::Hostname->accepts($host)
			|| preg_match('/\A(?:[0-9]+|0x[0-9a-f]+)(?:\.(?:[0-9]+|0x[0-9a-f]+))*\.?\z/i', $host)) {
			return null;
		} else {
			$host = strtolower($host);
		}
		return new self($host, $port === null ? 514 : (int)$port, $ip?->version());
	}

	public function value(bool $forSyslog = false): string {
		$host = $this->family === 6 && ($forSyslog || $this->port !== 514) ? '[' . $this->host . ']' : $this->host;
		return $host . ($this->port === 514 ? '' : ':' . $this->port);
	}
}
