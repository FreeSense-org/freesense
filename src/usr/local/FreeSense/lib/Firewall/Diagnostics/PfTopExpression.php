<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use FreeSense\Firewall\PfEndpoint;
use Closure;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;

/**
 * The pftop state filter language, evaluated here instead of by pftop(8):
 *   [proto] ip|ip6|ah|carp|esp|icmp|ipv6-icmp|pfsync|tcp|udp, [src|dst] [host|net|port] VALUE, in, out,
 *   combined with `and`, `or`, `not` and parentheses. `and` binds tighter than `or`. The `gw` selector is not supported
 *   because the state table does not expose a route-to gateway.
 */
final class PfTopExpression {
	private const int MAX_TOKENS = 40;
	private const int MAX_DEPTH = 8;
	private const array PROTOCOLS = ['ah', 'carp', 'esp', 'icmp', 'ipv6-icmp', 'pfsync', 'tcp', 'udp'];

	private array $tokens;
	private int $position = 0;

	private function __construct(string $text) {
		preg_match_all('/\(|\)|[^\s()]+/', $text, $found);
		$this->tokens = $found[0];
		if ($this->tokens === [] || count($this->tokens) > self::MAX_TOKENS) {
			throw self::error();
		}
	}

	private static function error(): InvalidField {
		return new InvalidField('filter', 'Use the pfTop filter syntax shown below this field.');
	}

	/** @return Closure(array):bool */
	public static function compile(string $text): Closure {
		$parser = new self($text);
		$predicate = $parser->orExpression(0);
		if ($parser->position !== count($parser->tokens)) {
			throw self::error();
		}
		return $predicate;
	}

	private function peek(): ?string {
		return $this->tokens[$this->position] ?? null;
	}

	private function orExpression(int $depth): Closure {
		$terms = [$this->andExpression($depth)];
		while ($this->peek() === 'or') {
			++$this->position;
			$terms[] = $this->andExpression($depth);
		}
		return count($terms) === 1 ? $terms[0] : static function (array $row) use ($terms): bool {
			foreach ($terms as $term) if ($term($row)) return true;
			return false;
		};
	}

	private function andExpression(int $depth): Closure {
		$terms = [$this->term($depth)];
		while ($this->peek() === 'and') {
			++$this->position;
			$terms[] = $this->term($depth);
		}
		return count($terms) === 1 ? $terms[0] : static function (array $row) use ($terms): bool {
			foreach ($terms as $term) if (!$term($row)) return false;
			return true;
		};
	}

	private function term(int $depth): Closure {
		$token = $this->peek();
		if ($token === null || $depth > self::MAX_DEPTH) throw self::error();
		if ($token === '(') {
			++$this->position;
			$inner = $this->orExpression($depth + 1);
			if ($this->peek() !== ')') throw self::error();
			++$this->position;
			return $inner;
		}
		if ($token === 'not') {
			++$this->position;
			$inner = $this->term($depth + 1);
			return static fn(array $row): bool => !$inner($row);
		}
		return $this->atom();
	}

	private function atom(): Closure {
		$token = $this->tokens[$this->position++];
		if ($token === 'proto') {
			$token = $this->tokens[$this->position++] ?? '';
			return $this->protocol($token) ?? throw self::error();
		}
		if ($token === 'in' || $token === 'out') {
			return static fn(array $row): bool => $row['direction'] === $token;
		}
		if (($protocol = $this->protocol($token)) !== null) {
			return $protocol;
		}
		$side = null;
		if ($token === 'src' || $token === 'dst') {
			$side = $token;
			$token = $this->tokens[$this->position++] ?? '';
		}
		$kind = null;
		if (in_array($token, ['host', 'net', 'port'], true)) {
			$kind = $token;
			$token = $this->tokens[$this->position++] ?? '';
		}
		if ($side === null && $kind === null || !preg_match('/\A[A-Za-z0-9.:\/_-]{1,49}\z/', $token)) {
			throw self::error();
		}
		return self::endpoint($side, $kind, $token);
	}

	private function protocol(string $name): ?Closure {
		return match (true) {
			$name === 'ip' => static fn(array $row): bool => $row['family'] === 'inet',
			$name === 'ip6' => static fn(array $row): bool => $row['family'] === 'inet6',
			in_array($name, self::PROTOCOLS, true) => static fn(array $row): bool => $row['protocol'] === $name,
			default => null,
		};
	}

	private static function endpoint(?string $side, ?string $kind, string $value): Closure {
		$kind ??= ctype_digit($value) ? 'port' : (str_contains($value, '/') ? 'net' : 'host');
		if ($kind === 'port') {
			if (!preg_match('/\A(?:0|[1-9][0-9]{0,4})\z/', $value) || (int)$value > 65535) throw self::error();
			$match = static fn(string $endpoint): bool => PfEndpoint::split($endpoint)[1] === $value;
		} else {
			$address = IpLiteral::parse($value);
			if ($address === null || ($kind === 'host' && $address->prefix !== null)) throw self::error();
			$match = static function (string $endpoint) use ($address): bool {
				$host = IpLiteral::parse(PfEndpoint::split($endpoint)[0]);
				return $host !== null && $address->overlaps($host);
			};
		}
		return static fn(array $row): bool => match ($side) {
			'src' => $match($row['source']), 'dst' => $match($row['destination']),
			default => $match($row['source']) || $match($row['destination']),
		};
	}
}
