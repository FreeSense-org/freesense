<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use DOMDocument;
use FreeSense\Http\ScalarInput;
use FreeSense\Validation\TextFormat;

final readonly class RouteTableFilter {
	public const int ALL_ROWS_LIMIT = 5000;
	public const array PRESETS = [10,50,100,200,500,1000];
	private function __construct(public int $family, public ?string $device, public ?IpLiteral $network,
		public string $search, public int $limit, public bool $resolve) {}

	public static function interfaces(DOMDocument $doc): array {
		return InterfaceBinding::diagnosticAssignments($doc) + ['loopback'=>'lo0'];
	}

	public static function schema(): array {
		return [
			'family'=>['type'=>'enum','choices'=>['ipv4','ipv6'],'default'=>'ipv4','required'=>false],
			'interface'=>['type'=>'string','format'=>'interfaceDevice','maxBytes'=>15,'default'=>'all','required'=>false],
			'network'=>['type'=>'string','format'=>'ipHostOrNetwork','maxBytes'=>49,'required'=>false],
			'filter'=>['type'=>'string','format'=>'stateSearch','maxBytes'=>100,'required'=>false],
			'limit'=>['type'=>'integer','min'=>1,'max'=>1000,'default'=>100,'required'=>false],
			'allRows'=>['type'=>'boolean','default'=>false,'required'=>false],
			'resolve'=>['type'=>'boolean','default'=>false,'required'=>false],
		];
	}

	public const array CHECKS = [['kind'=>'ipSelectedFamily', 'field'=>'network', 'other'=>'family']];

	public static function fromInput(array $query, array $roles): self {
		foreach (['interface', 'network'] as $optional) {
			if (($query[$optional] ?? null) === '') unset($query[$optional]);
		}
		$values = ScalarInput::query($query, self::schema(), self::CHECKS);
		$role = $values['interface'];
		return new self($values['family'] === 'ipv6' ? 6 : 4, $role === 'all' ? null : ($roles[$role] ?? $role),
			IpLiteral::parse($values['network'] ?? ''), $values['filter'] ?? '', $values['allRows'] ? self::ALL_ROWS_LIMIT : $values['limit'], $values['resolve']);
	}

	public function matches(array $row,IpLiteral $destination): bool {
		if ($this->device !== null && $this->device !== $row['device']) return false;
		if ($this->network !== null) {
			$width = $this->family===4 ? 32 : 128;
			if (($destination->prefix ?? $width) < ($this->network->prefix ?? $width) || !$destination->overlaps($this->network)) return false;
		}
		return $this->search === '' || stripos($row['destination'].' '.$row['gateway'].' '.$row['device'].' '.$row['flags'], $this->search) !== false;
	}
}
