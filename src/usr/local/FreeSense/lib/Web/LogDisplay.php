<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Web;

use DOMDocument;
use DOMElement;
use FreeSense\Config\XmlFields;
use FreeSense\Firewall\FilterLog\FilterLogFilter;

/** Global syslog presentation and the firewall viewer's existing per-log overrides. */
final class LogDisplay {
	public const int DEFAULT_ENTRIES = 500;
	public const int MIN_ENTRIES = 5;
	public const int MAX_ENTRIES = 200000;
	public const array DESCRIPTIONS = ['off'=>'Do not show', 'column'=>'In their own column', 'action'=>'Under the action'];
	private const array CODES = ['off'=>'0', 'column'=>'1', 'action'=>'2'];

	private static function value(?DOMElement $section, string $name): ?string {
		$node = XmlFields::child($section, $name);
		return $node === null ? null : XmlFields::text($node);
	}

	private static function count(?string $value): int {
		if ($value === null || $value === '') return self::DEFAULT_ENTRIES;
		if (!ctype_digit($value) || (int)$value < self::MIN_ENTRIES || (int)$value > self::MAX_ENTRIES) {
			throw new \InvalidArgumentException('Invalid log display count.');
		}
		return (int)$value;
	}

	public static function draft(DOMDocument $doc): array {
		$syslog = XmlFields::child($doc->documentElement, 'syslog');
		$code = self::value($syslog, 'filterdescriptions') ?? '0';
		$mode = array_search($code, self::CODES, true);
		if ($mode === false) throw new \InvalidArgumentException('Invalid rule description placement.');
		$values = ['nentries'=>self::count(self::value($syslog,'nentries')), 'reverse'=>self::value($syslog,'reverse') !== null,
			'rawfilter'=>self::value($syslog,'rawfilter') !== null, 'filterdescriptions'=>$mode];
		return ['revision'=>hash('sha256',json_encode($values,JSON_THROW_ON_ERROR))] + $values;
	}

	public static function save(DOMDocument $doc, array $values): array {
		$old = self::draft($doc);
		if (!hash_equals($old['revision'],$values['revision'])) throw new \DomainException('Log display settings changed. Refresh before saving.');
		if (!is_int($values['nentries']) || $values['nentries'] < self::MIN_ENTRIES || $values['nentries'] > self::MAX_ENTRIES
			|| !is_bool($values['reverse']) || !is_bool($values['rawfilter']) || !isset(self::CODES[$values['filterdescriptions']])) {
			throw new \InvalidArgumentException('Invalid log display options.');
		}
		$syslog = XmlFields::child($doc->documentElement, 'syslog');
		foreach (['nentries','reverse','rawfilter','filterdescriptions'] as $name) {
			if ($old[$name] === $values[$name]) continue;
			$value = match ($name) {
				'nentries' => (string)$values[$name], 'filterdescriptions' => $values[$name] === 'off' ? null : self::CODES[$values[$name]],
				default => $values[$name] ? '' : null,
			};
			$node = XmlFields::child($syslog,$name);
			if ($value === null) { $node?->remove(); continue; }
			$syslog ??= $doc->documentElement->appendChild($doc->createElement('syslog'));
			$node ??= $syslog->appendChild($doc->createElement($name));
			$node->textContent = $value;
		}
		return self::draft($doc);
	}

	public static function firewall(DOMDocument $doc, bool $live): array {
		$global = self::draft($doc);
		$local = XmlFields::child(XmlFields::child($doc->documentElement,'syslog'),'filter_settings');
		$count = self::value($local,'nentries');
		$count = $count === null || $count === '' ? $global['nentries'] : self::count($count);
		return ['entries'=>$count, 'limit'=>min($count,FilterLogFilter::MAX_ROWS),
			'newestFirst'=>match (self::value($local,'cronorder')) {'reverse'=>true, 'forward'=>false, default=>$global['reverse']},
			'raw'=>!$live && match (self::value($local,'format')) {'raw'=>true, 'formatted'=>false, default=>$global['rawfilter']},
			'descriptions'=>$global['filterdescriptions']];
	}
}
