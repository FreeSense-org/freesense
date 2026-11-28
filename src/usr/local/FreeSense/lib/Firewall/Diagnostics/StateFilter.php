<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Diagnostics;

use DOMDocument;
use FreeSense\Http\ScalarInput;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Validation\TextFormat;

/** A literal query against captured state records. Interface choices refer to one configuration snapshot. */
final readonly class StateFilter {
	public const int DEFAULT_LIMIT = 100;
	public const int MAX_LIMIT = 500;
	private function __construct(public ?string $device, public string $search, private array $rules, public int $limit) {}

	public static function interfaces(DOMDocument $doc): array {
		return ['floating' => 'all'] + InterfaceBinding::diagnosticAssignments($doc);
	}

	public static function schema(array $roles): array {
		return [
			'interface' => ['type'=>'enum', 'required'=>false, 'choices'=>['all', ...array_keys($roles)], 'default'=>'all'],
			'filter' => ['type'=>'string', 'required'=>false, 'format'=>TextFormat::StateSearch->value, 'maxBytes'=>100],
			'ruleid' => ['type'=>'string', 'required'=>false, 'format'=>TextFormat::StateRuleNumbers->value, 'maxBytes'=>549],
			'limit' => ['type'=>'integer', 'required'=>false, 'min'=>1, 'max'=>self::MAX_LIMIT, 'default'=>self::DEFAULT_LIMIT],
		];
	}

	public static function checks(array $roles): array {
		return array_map(static fn(string $role): array =>
			['kind'=>'forbiddenWhen', 'field'=>'ruleid', 'other'=>'interface', 'equals'=>$role], array_keys($roles));
	}

	public static function fromInput(array $query, array $roles = []): self {
		foreach (['interface', 'ruleid'] as $optional) {
			if (($query[$optional] ?? null) === '') unset($query[$optional]);
		}
		$values = ScalarInput::query($query, self::schema($roles), self::checks($roles));
		$ids = $values['ruleid'] ?? '';
		return new self($roles[$values['interface']] ?? null, strtolower($values['filter'] ?? ''),
			$ids === '' ? [] : array_fill_keys(explode(',', $ids), true), $values['limit']);
	}

	public function accepts(array $row): bool {
		if (($this->device !== null && $row['interface'] !== $this->device)
			|| ($this->rules !== [] && ($row['rule'] === null || !isset($this->rules[$row['rule']])))) {
			return false;
		}
		if ($this->search === '') {
			return true;
		}
		foreach (['source','destination','original_source','original_destination','protocol','family','state'] as $key) {
			if ($row[$key] !== null && str_contains(strtolower($row[$key]), $this->search)) {
				return true;
			}
		}
		return str_contains($row['family'] === 'inet' ? 'ipv4' : 'ipv6', $this->search);
	}
}
