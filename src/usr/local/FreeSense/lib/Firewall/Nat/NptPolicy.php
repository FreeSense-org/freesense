<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Nat;

use DOMDocument;
use DomainException;
use FreeSense\Firewall\PacketTagPolicy;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/**
 * The confirmed prefix translations. PF `binat` translates both directions, so each mapping is one rule; delegated prefixes are
 * already resolved to literals. Filter rules decide what may pass.
 */
final readonly class NptPolicy {
	private function __construct(public array $input) {}

	/** @param array{devices:array<string,string>,entries:list<array>} $input */
	public static function fromInput(mixed $input): self {
		if (!is_array($input) || array_keys($input) !== ['devices', 'entries'] || !is_array($input['devices']) || !is_array($input['entries'])
			|| !$input['entries']
			|| array_any($input['devices'], static fn(mixed $device): bool => !is_string($device) || !InterfaceBinding::validDevice($device))) {
			throw new InvalidArgumentException('Expected NPt mappings with their interface devices.');
		}
		foreach ($input['entries'] as $entry) {
			$row = NptMapping::fromFields($entry);
			if ($row->fields !== $entry || $row->tracks() !== null || !$row->fields['enabled'] || !isset($input['devices'][$entry['interface'] ?? 'wan'])) {
				throw new InvalidArgumentException('Expected enabled, resolved NPt mappings.');
			}
		}
		return new self($input);
	}

	public function requireAssignments(DOMDocument $doc): void {
		foreach ($this->input['devices'] as $role => $device) {
			if (InterfaceBinding::forRole($doc, $role)->device !== $device) {
				throw new DomainException('The confirmed NPt interface assignments have changed.');
			}
		}
	}

	public function render(?PacketTagPolicy $tags): string {
		$variants = $tags?->translationVariants() ?? [''];
		if (count($this->input['entries']) * count($variants) > 16384) throw new InvalidArgumentException('The tagged NPt policy exceeds the native clause limit.');
		$text = '';
		foreach ($this->input['entries'] as $entry) {
			$device = $this->input['devices'][$entry['interface'] ?? 'wan'];
			foreach ($variants as $match) {
				$text .= "binat on $device inet6 from {$entry['internal']} to any$match -> {$entry['external']}\n";
			}
		}
		return $text;
	}
}
