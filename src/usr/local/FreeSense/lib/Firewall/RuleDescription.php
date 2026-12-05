<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall;

use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** An operator's full description and its bounded, single-rule PF label. */
final readonly class RuleDescription {
	public const array FIELD = ['type'=>'string', 'format'=>'printableLine', 'maxBytes'=>255, 'required'=>false];
	private const int LABEL_BYTES = 63;
	public string $suffix;
	public ?int $tracker;
	/** The packet filter label of the rule, shared by rules with the same description. */
	public string $label;

	private function __construct(public string $text, public ?string $id) {
		$this->tracker = $id === null ? null : self::tracker($id);
		// PF expands dollar macros inside quoted labels. Only the native preview substitutes grammar characters.
		$label = strtr($text, ['"'=>"'", '\\'=>'/', '$'=>'_']);
		$limit = self::LABEL_BYTES - strlen('descr=');
		if ($label !== $text || strlen($label) > $limit) {
			$fingerprint = '~' . substr(hash('sha256', $text), 0, 16);
			$label = substr($label, 0, $limit - strlen($fingerprint));
			while (preg_match('//u', $label) !== 1) { $label = substr($label, 0, -1); }
			$label .= $fingerprint;
		}
		$this->label = 'descr=' . $label;
		$this->suffix = ' label "' . $this->label . '"' . ($this->tracker === null ? '' : ' ridentifier ' . $this->tracker);
	}

	public static function fromFields(array $fields, ?string $id = null): ?self {
		if (!array_key_exists('description', $fields)) {
			return null;
		}
		$text = $fields['description'];
		if (!is_string($text) || strlen($text) > self::FIELD['maxBytes'] || !TextFormat::PrintableLine->accepts($text)) {
			throw new InvalidField('description', 'Enter one printable line of up to 255 bytes.');
		}
		return $text === '' ? null : new self($text, $id);
	}

	public static function tracker(string $id): int {
		if (!TextFormat::Identifier128->accepts($id)) {
			throw new InvalidField('id', 'A rule tracker requires a stored rule identifier.');
		}
		return max(1, (int)hexdec(substr(hash('sha256', "FreeSense rule tracker\0" . $id), 0, 8)));
	}

	/** Build the mapping from already authorized rows only. A tracker must identify at most one saved rule. */
	public static function trackers(array $rows): array {
		$map = $used = [];
		foreach ($rows as $row) {
			if (!isset($row['description'])) { continue; }
			$id = $row['id'] ?? null;
			if (!is_string($id)) {
				throw new InvalidField('id', 'A described rule requires its saved identifier.');
			}
			$tracker = self::tracker($id);
			// The two halves of an IPv4+IPv6 rule are one saved rule and share its tracker, as in 1.2.
			if (isset($used[$tracker]) && $used[$tracker] !== $id) {
				throw new InvalidField('description', 'Two described rules have the same native tracker. Re-create one rule to give it a new identifier.');
			}
			$used[$tracker] = $id;
			$map[$id] = $tracker;
		}
		return $map;
	}
}
