<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Logs;

use DOMDocument;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;

/**
 * The "What to log" and "Storage" keys of the pinned Status > System Logs > Settings that decide what the System writes:
 * `default_log_level`, `format`, `disablelocallogging`, `logconfigchanges` and the `nolog*` switches (`logbogons`,
 * `logprivatenets`, `loglinklocal4`, `logipoptions`, `lognginx`). The element names and meanings are the pinned ones: a `nolog*`
 * element turns a default-on log off, `logconfigchanges` holds `disabled` to turn it off. `logsnort2c` has no producer in this System
 * and is preserved untouched. Display, rotation, firewall defaults and remote logging stay with their own owners.
 */
final class LogPolicy {
	/** The levels of the pinned selector, most verbose first; `default` means no stored level (every message is kept). */
	public const array LEVELS = ['default' => 'Default', '*' => 'Any', 'debug' => 'Debug', 'info' => 'Info', 'notice' => 'Notice',
		'warning' => 'Warning', 'err' => 'Error', 'crit' => 'Critical', 'alert' => 'Alert', 'emerg' => 'Emergency'];
	public const array FORMATS = ['rfc3164' => 'BSD (RFC 3164, default)', 'rfc5424' => 'syslog (RFC 5424, with RFC 3339 microsecond-precision timestamps)'];
	/** Form switch => the pinned element that turns it off. */
	public const array SWITCHES = ['logbogons' => 'nologbogons', 'logprivatenets' => 'nologprivatenets', 'loglinklocal4' => 'nologlinklocal4',
		'logipoptions' => 'nologipoptions', 'lognginx' => 'nolognginx'];
	private const array OWNED = ['default_log_level', 'format', 'disablelocallogging', 'logconfigchanges', ...self::SWITCHES];

	/** @return array{revision:string,default_log_level:string,format:string,disablelocallogging:bool,logconfigchanges:bool,logbogons:bool,logprivatenets:bool,loglinklocal4:bool,logipoptions:bool,lognginx:bool} */
	public static function draft(DOMDocument $doc): array {
		$syslog = XmlFields::child($doc->documentElement, 'syslog');
		$text = static fn(string $name): ?string => $syslog === null ? null : XmlFields::optionalText($syslog, $name);
		$level = $text('default_log_level');
		$format = $text('format');
		$values = ['default_log_level' => $level !== null && isset(self::LEVELS[$level]) ? $level : 'default',
			'format' => $format !== null && isset(self::FORMATS[$format]) ? $format : 'rfc3164',
			'disablelocallogging' => $text('disablelocallogging') !== null, 'logconfigchanges' => $text('logconfigchanges') !== 'disabled'];
		foreach (self::SWITCHES as $field => $off) $values[$field] = $text($off) === null;
		return ['revision' => hash('sha256', json_encode($values, JSON_THROW_ON_ERROR))] + $values;
	}

	/** Whether configuration changes are written to the system log (pinned `syslog/logconfigchanges`). */
	public static function logsConfigChanges(DOMDocument $doc): bool {
		return self::draft($doc)['logconfigchanges'];
	}

	/** @return array<string,mixed> the validated values */
	public static function validate(array $values): array {
		$level = $values['default_log_level'] ?? null;
		if (!is_string($level) || !isset(self::LEVELS[$level])) throw new InvalidField('default_log_level', 'Choose one of the listed log levels.');
		$format = $values['format'] ?? null;
		if (!is_string($format) || !isset(self::FORMATS[$format])) throw new InvalidField('format', 'Choose one of the listed log message formats.');
		$result = ['default_log_level' => $level, 'format' => $format];
		foreach (['disablelocallogging', 'logconfigchanges', ...array_keys(self::SWITCHES)] as $field) {
			if (!is_bool($values[$field] ?? null)) throw new InvalidField($field, 'Choose on or off.');
			$result[$field] = $values[$field];
		}
		return $result;
	}

	/** @return array the new draft */
	public static function save(DOMDocument $doc, array $values): array {
		$revision = $values['revision'] ?? null;
		if (!is_string($revision) || !hash_equals(self::draft($doc)['revision'], $revision)) {
			throw new DomainException('Log settings changed. Refresh before saving.');
		}
		$new = self::validate($values);
		$syslog = XmlFields::child($doc->documentElement, 'syslog');
		$created = $syslog === null;
		$syslog ??= $doc->documentElement->appendChild($doc->createElement('syslog'));
		$set = static function (string $name, ?string $text) use ($doc, $syslog): void {
			XmlFields::child($syslog, $name)?->remove();
			if ($text === null) return;
			$node = $syslog->appendChild($doc->createElement($name));
			if ($text !== '') $node->appendChild($doc->createTextNode($text));
		};
		$old = self::draft($doc);
		if ($old['default_log_level'] !== $new['default_log_level']) $set('default_log_level', $new['default_log_level'] === 'default' ? null : $new['default_log_level']);
		if ($old['format'] !== $new['format']) $set('format', $new['format'] === 'rfc3164' ? null : $new['format']);
		if ($old['disablelocallogging'] !== $new['disablelocallogging']) $set('disablelocallogging', $new['disablelocallogging'] ? '' : null);
		if ($old['logconfigchanges'] !== $new['logconfigchanges']) $set('logconfigchanges', $new['logconfigchanges'] ? null : 'disabled');
		foreach (self::SWITCHES as $field => $off) {
			if ($old[$field] !== $new[$field]) $set($off, $new[$field] ? null : '');
		}
		if ($created && !$syslog->hasChildNodes()) $syslog->remove();
		return self::draft($doc);
	}
}
