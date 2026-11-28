<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** One static IPv4 WAN port range translated to an equally wide range on a LAN host. */
final readonly class PortForward {
	public const array PROTOCOLS = ['tcp', 'udp', 'tcp/udp'];
	private const array FIELDS = ['id', 'enabled', 'protocol', 'public_port', 'public_port_end', 'target', 'target_port',
		'source', 'source_port', 'source_port_end', 'source_port_alias', 'public_port_alias', 'public_vip'];

	private function __construct(
		public string $id, public bool $enabled, public string $protocol,
		public ?int $publicFirst, public ?int $publicLast, public string $target, public ?int $targetFirst,
		private ?IpLiteral $source, private ?PortRange $sourcePorts, public ?string $sourceAlias,
		public ?string $sourcePortAlias, public ?string $publicPortAlias, public ?string $publicVip,
	) {}

	public static function fromFields(array $fields): self {
		if (array_diff(array_keys($fields), self::FIELDS) !== []) {
			throw new InvalidField('forwards', 'A port forward contains an unknown field.');
		}
		$id = $fields['id'] ?? null;
		if (!is_string($id) || !TextFormat::Identifier128->accepts($id)) {
			throw new InvalidField('id', 'Use a 32-character lowercase hexadecimal forward identifier.');
		}
		if (!is_bool($fields['enabled'] ?? null)) {
			throw new InvalidField('enabled', 'Select whether the port forward is enabled.');
		}
		if (!in_array($fields['protocol'] ?? null, self::PROTOCOLS, true)) {
			throw new InvalidField('protocol', 'Select TCP, UDP or both.');
		}
		$target = $fields['target'] ?? null;
		if (!is_string($target) || !TextFormat::Ipv4Unicast->accepts($target)) {
			throw new InvalidField('target', 'Enter a unicast IPv4 target address.');
		}
		$publicAlias = self::portAlias($fields, 'public');
		$sourcePortAlias = self::portAlias($fields, 'source');
		$first = $publicAlias === null ? self::port($fields, 'public_port') : null;
		$last = array_key_exists('public_port_end', $fields) ? self::port($fields, 'public_port_end') : $first;
		$targetPort = $publicAlias === null || array_key_exists('target_port', $fields) ? self::port($fields, 'target_port') : null;
		if ($publicAlias === null) {
			self::translatedEnd($first, $last, $targetPort);
		}
		$source = $sourceAlias = null;
		if (array_key_exists('source', $fields)) {
			$value = $fields['source'];
			if (is_string($value) && str_starts_with($value, '@') && AliasGraph::validName(substr($value, 1))) {
				$sourceAlias = substr($value, 1);
			} else {
				$source = is_string($value) ? IpLiteral::ipv4HostOrNetwork($value) : null;
				if ($source === null) {
					throw new InvalidField('source', 'Enter an IPv4 host, aligned network or @AddressAlias.');
				}
			}
		}
		$vip = $fields['public_vip'] ?? null;
		if (array_key_exists('public_vip', $fields) && (!is_string($vip) || !TextFormat::Identifier128->accepts($vip))) {
			throw new InvalidField('public_vip', 'Select a WAN IPv4 virtual address.');
		}
		return new self($id, $fields['enabled'], $fields['protocol'], $first, $last, $target, $targetPort,
			$source?->prefix === 0 ? null : $source, PortRange::fromFields($fields, 'source', null, false), $sourceAlias, $sourcePortAlias, $publicAlias, $vip);
	}

	private static function portAlias(array $fields, string $side): ?string {
		$key = $side . '_port_alias';
		if (!array_key_exists($key, $fields)) {
			return null;
		}
		if (!is_string($fields[$key]) || !AliasGraph::validName($fields[$key])
			|| array_key_exists($side . '_port', $fields) || array_key_exists($side . '_port_end', $fields)) {
			throw new InvalidField($key, 'Use one named port alias or numeric ports.');
		}
		return $fields[$key];
	}

	private static function port(array $fields, string $key): int {
		$value = $fields[$key] ?? null;
		if (!PortRange::validPort($value)) {
			throw new InvalidField($key, 'Enter an integer port from 1 to 65535.');
		}
		return $value;
	}

	/** Compute a translated endpoint after the three scalar ports have passed their field checks. */
	public static function translatedEnd(int $publicFirst, int $publicLast, int $targetFirst): int {
		if ($publicLast < $publicFirst) {
			throw new InvalidField('public_port_end', 'The last public port must be at least the first.');
		}
		$end = $targetFirst + ($publicLast - $publicFirst);
		if ($end > PortRange::MAX) {
			throw new InvalidField('target_port', 'The translated range must end at or below port 65535.');
		}
		return $end;
	}

	public function targetEnd(): ?int {
		return $this->publicPortAlias === null ? self::translatedEnd($this->publicFirst, $this->publicLast, $this->targetFirst) : $this->targetFirst;
	}

	public function protocols(): array {
		return $this->protocol === 'tcp/udp' ? ['tcp', 'udp'] : [$this->protocol];
	}

	public function sourceAddress(): string {
		return $this->sourceAlias === null ? ($this->source?->selector() ?? 'any') : '@' . $this->sourceAlias;
	}

	public function sourceSelector(): string {
		if ($this->sourceAlias !== null || $this->sourcePortAlias !== null) {
			throw new \LogicException('Resolve named source selectors against their approved alias sets first.');
		}
		return $this->sourceAddress() . ($this->sourcePorts?->render() ?? '');
	}

	public function sourceRanges(): array {
		return $this->sourcePorts === null ? [[1, PortRange::MAX]] : [[$this->sourcePorts->first, $this->sourcePorts->last]];
	}

	public function targetRange(int $first, int $last): array {
		if ($this->publicPortAlias === null) {
			return [$this->targetFirst, $this->targetEnd()];
		}
		return $this->targetFirst === null ? [$first, $last] : [$this->targetFirst, $this->targetFirst];
	}

	public function hasSourcePorts(): bool {
		return $this->sourcePorts !== null || $this->sourcePortAlias !== null;
	}

	public function fields(): array {
		$row = ['id' => $this->id, 'enabled' => $this->enabled, 'protocol' => $this->protocol,
			...($this->publicPortAlias === null ? ['public_port' => $this->publicFirst] : ['public_port_alias' => $this->publicPortAlias])];
		if ($this->publicFirst !== $this->publicLast) {
			$row['public_port_end'] = $this->publicLast;
		}
		$row['target'] = $this->target;
		if ($this->targetFirst !== null) {
			$row['target_port'] = $this->targetFirst;
		}
		if ($this->source !== null || $this->sourceAlias !== null) {
			$row['source'] = $this->sourceAddress();
		}
		if ($this->sourcePortAlias !== null) {
			$row['source_port_alias'] = $this->sourcePortAlias;
		}
		if ($this->publicVip !== null) $row['public_vip'] = $this->publicVip;
		return $row + ($this->sourcePorts?->fields('source') ?? []);
	}
}
