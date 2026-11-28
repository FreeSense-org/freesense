<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Validation\InvalidField;

/** The operator's packet classification is independent of FreeSense's permission to forward it. */
final readonly class PacketTag {
	public const array NAME = ['type'=>'packetTag', 'maxBytes'=>31, 'required'=>false];

	private function __construct(public ?string $set, public ?string $match, public bool $invert) {}

	public static function fromFields(array $fields, bool $local): ?self {
		if (!array_intersect_key($fields, array_flip(['tag', 'tagged', 'nottagged']))) {
			return null;
		}
		foreach (['tag', 'tagged'] as $key) {
			if (!array_key_exists($key, $fields)) {
				continue;
			}
			if ($local || !is_string($fields[$key]) || str_starts_with(strtolower($fields[$key]), 'fs_')) {
				throw new InvalidField($key, 'Choose an ordinary or floating rule and a name outside the reserved FS_ namespace.');
			}
			AliasGraph::requireName($fields[$key], $key);
		}
		$invert = $fields['nottagged'] ?? false;
		if ((array_key_exists('nottagged', $fields) && (!is_bool($fields['nottagged']) || $local)) || ($invert && !isset($fields['tagged']))) {
			throw new InvalidField('nottagged', 'Invert requires a tagged match on an ordinary or floating rule.');
		}
		return isset($fields['tag']) || isset($fields['tagged']) ? new self($fields['tag'] ?? null, $fields['tagged'] ?? null, $invert) : null;
	}

	public function record(): array {
		return array_filter(['tag'=>$this->set, 'tagged'=>$this->match, 'nottagged'=>$this->invert], static fn($value) => $value !== null && $value !== false);
	}
}
