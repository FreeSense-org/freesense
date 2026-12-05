<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Logs;

use DOMDocument;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Firewall\FilterLog\FilterLogRotation;
use FreeSense\Validation\InvalidField;

/**
 * The per-log settings of the pinned "Log settings" dialog (`<syslog><{log}_settings>`): order, display format, entries shown, rotation
 * size and files kept. Each overrides the general setting; an empty value uses the general one. The firewall log (`filter_settings`) is the
 * one log outside the catalogue that has them. Saving replaces the whole override section of that log and nothing else, as the pinned page
 * did, so a field left empty is removed.
 */
final class LogOverrides {
	public const string FIREWALL = 'firewall';
	public const int MIN_ENTRIES = 5;
	public const int MAX_ENTRIES = 2000;
	public const array ORDER = ['default' => 'Default', 'reverse' => 'Newest first', 'forward' => 'Oldest first'];
	public const array DISPLAY = ['default' => 'Default', 'formatted' => 'Formatted', 'raw' => 'Raw'];

	/** @return list<string> every log that has a settings dialog */
	public static function targets(LogCatalog $catalog): array {
		return [...$catalog->ids(), self::FIREWALL];
	}

	/** @return array{settings:string,rotates:bool,label:string}|null */
	public static function describe(LogCatalog $catalog, string $id): ?array {
		if ($id === self::FIREWALL) return ['settings' => 'filter_settings', 'rotates' => true, 'label' => 'Firewall'];
		$log = $catalog->find($id);
		return $log === null ? null : ['settings' => $log->settings, 'rotates' => $log->rotates, 'label' => $log->label];
	}

	/** @return array{revision:string,cronorder:string,format:string,nentries:?int,logfilesize:?int,rotatecount:?int,lognginx:bool} */
	public static function draft(DOMDocument $doc, string $settings): array {
		$syslog = XmlFields::child($doc->documentElement, 'syslog');
		$section = XmlFields::child($syslog, $settings);
		$text = static fn(string $name): ?string => $section === null ? null : XmlFields::optionalText($section, $name);
		$number = static fn(string $name): ?int => ($value = $text($name)) !== null && ctype_digit($value) ? (int)$value : null;
		$order = $text('cronorder');
		$format = $text('format');
		$values = ['cronorder' => isset(self::ORDER[$order ?? '']) && $order !== null ? $order : 'default',
			'format' => isset(self::DISPLAY[$format ?? '']) && $format !== null ? $format : 'default',
			'nentries' => $number('nentries'), 'logfilesize' => $number('logfilesize'), 'rotatecount' => $number('rotatecount'),
			'lognginx' => LogPolicy::draft($doc)['lognginx']];
		return ['revision' => hash('sha256', json_encode([$settings, $values], JSON_THROW_ON_ERROR))] + $values;
	}

	/** @return array{cronorder:string,format:string,nentries:?int,logfilesize:?int,rotatecount:?int} */
	public static function validate(array $values, bool $rotates): array {
		$order = $values['cronorder'] ?? null;
		if (!is_string($order) || !isset(self::ORDER[$order])) throw new InvalidField('cronorder', 'Choose one of the listed orders.');
		$format = $values['format'] ?? null;
		if (!is_string($format) || !isset(self::DISPLAY[$format])) throw new InvalidField('format', 'Choose one of the listed display formats.');
		$entries = $values['nentries'] ?? null;
		if ($entries !== null && (!is_int($entries) || $entries < self::MIN_ENTRIES || $entries > self::MAX_ENTRIES)) {
			throw new InvalidField('nentries', 'The number of entries to show must be between ' . self::MIN_ENTRIES . ' and ' . self::MAX_ENTRIES . '.');
		}
		$size = $values['logfilesize'] ?? null;
		$count = $values['rotatecount'] ?? null;
		if (!$rotates && ($size !== null || $count !== null)) throw new InvalidField($size !== null ? 'logfilesize' : 'rotatecount', 'This log has no rotation settings of its own.');
		if ($size !== null && (!is_int($size) || $size < FilterLogRotation::MIN_BYTES || $size > FilterLogRotation::MAX_BYTES)) {
			throw new InvalidField('logfilesize', 'The log file size must be from ' . FilterLogRotation::MIN_BYTES . ' to ' . FilterLogRotation::MAX_BYTES . ' bytes.');
		}
		if ($count !== null && (!is_int($count) || $count < 0 || $count > FilterLogRotation::MAX_COUNT)) {
			throw new InvalidField('rotatecount', 'The number of files kept must be from 0 to ' . FilterLogRotation::MAX_COUNT . '.');
		}
		return ['cronorder' => $order, 'format' => $format, 'nentries' => $entries, 'logfilesize' => $size, 'rotatecount' => $count];
	}

	/**
	 * @param ?bool $lognginx the web server error switch of the System log's dialog; null leaves it
	 * @return array the new draft
	 */
	public static function save(DOMDocument $doc, string $settings, bool $rotates, array $values, ?bool $lognginx = null): array {
		$revision = $values['revision'] ?? null;
		if (!is_string($revision) || !hash_equals(self::draft($doc, $settings)['revision'], $revision)) {
			throw new DomainException('The log settings changed. Refresh before saving.');
		}
		$new = self::validate($values, $rotates);
		$root = $doc->documentElement;
		$syslog = XmlFields::child($root, 'syslog');
		$syslog ??= $root->appendChild($doc->createElement('syslog'));
		XmlFields::child($syslog, $settings)?->remove();
		$stored = array_filter(['cronorder' => $new['cronorder'] === 'default' ? null : $new['cronorder'],
			'format' => $new['format'] === 'default' ? null : $new['format'], 'nentries' => $new['nentries'],
			'logfilesize' => $new['logfilesize'], 'rotatecount' => $new['rotatecount']], static fn(mixed $value): bool => $value !== null);
		if ($stored !== []) {
			$section = $syslog->appendChild($doc->createElement($settings));
			foreach ($stored as $name => $value) $section->appendChild($doc->createElement($name))->appendChild($doc->createTextNode((string)$value));
		}
		if ($lognginx !== null && $lognginx !== LogPolicy::draft($doc)['lognginx']) {
			XmlFields::child($syslog, 'nolognginx')?->remove();
			if (!$lognginx) $syslog->appendChild($doc->createElement('nolognginx'));
		}
		return self::draft($doc, $settings);
	}
}
