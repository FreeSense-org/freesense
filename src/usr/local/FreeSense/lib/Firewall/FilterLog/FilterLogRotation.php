<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

use DOMDocument;
use DOMElement;
use FreeSense\Config\PrivateFile;
use FreeSense\Config\XmlFields;
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\InvalidField;

/** Own the policy for the private firewall decision log. Capture, syslog transport and message formatting are independent. */
final class FilterLogRotation {
	public const int DEFAULT_BYTES = 512000;
	public const int MIN_BYTES = 100000;
	public const int MAX_BYTES = 2147483647;
	public const int DEFAULT_COUNT = 7;
	public const int MAX_COUNT = 99;
	public const string RULE = 'rotation.conf';

	private static function number(string $field, mixed $value, int $min, int $max): int {
		if (!is_int($value) && !(is_string($value) && strlen($value) <= 10 && ctype_digit($value))) {
			throw new InvalidField($field,'Enter a whole number.');
		}
		$number = (int)$value;
		if ($number < $min || $number > $max) throw new InvalidField($field,"Enter a number from $min through $max.");
		return $number;
	}

	private static function values(mixed $bytes, mixed $count, mixed $compression): array {
		$codec = is_string($compression) ? LogCompression::tryFrom($compression) : null;
		if ($codec === null) throw new InvalidField('logcompressiontype','Select a supported log compression format.');
		return ['logfilesize'=>self::number('logfilesize',$bytes,self::MIN_BYTES,self::MAX_BYTES),
			'rotatecount'=>self::number('rotatecount',$count,0,self::MAX_COUNT),'logcompressiontype'=>$codec->value];
	}

	/** Reading existing history needs only its retention window, independent of formats chosen for new files. */
	public static function retained(DOMDocument $doc): int {
		$syslog = XmlFields::child($doc->documentElement,'syslog');
		$local = XmlFields::child($syslog,'filter_settings');
		$count = self::field($local,'rotatecount') ?? self::field($syslog,'rotatecount') ?? self::DEFAULT_COUNT;
		return self::number('rotatecount',$count,0,self::MAX_COUNT);
	}

	private static function field(?DOMElement $section, string $name): ?string {
		$value = $section === null ? null : XmlFields::optionalText($section,$name);
		return $value === '' ? null : $value;
	}

	public static function draft(DOMDocument $doc): array {
		$syslog = XmlFields::child($doc->documentElement,'syslog');
		$values = self::values(self::field($syslog,'logfilesize') ?? self::DEFAULT_BYTES,self::field($syslog,'rotatecount') ?? self::DEFAULT_COUNT,
			self::field($syslog,'logcompressiontype') ?? LogCompression::Bzip2->value);
		$local = XmlFields::child($syslog,'filter_settings');
		$bytes = self::field($local,'logfilesize');
		$count = self::field($local,'rotatecount');
		$effective = self::values(in_array($bytes,[null,'','0'],true) ? $values['logfilesize'] : $bytes,
			$count === null || $count === '' ? $values['rotatecount'] : $count,$values['logcompressiontype']);
		return ['revision'=>hash('sha256',json_encode([$values,$bytes,$count],JSON_THROW_ON_ERROR))] + $values + ['effective'=>$effective];
	}

	public static function save(DOMDocument $doc, array $values): array {
		$current = self::draft($doc);
		if (!hash_equals($current['revision'],$values['revision'])) throw new \DomainException('Log rotation settings changed. Refresh before saving.');
		$validated = self::values($values['logfilesize'],$values['rotatecount'],$values['logcompressiontype']);
		$syslog = XmlFields::child($doc->documentElement,'syslog');
		foreach ($validated as $key=>$value) {
			if ($current[$key] === $value) continue;
			$syslog ??= $doc->documentElement->appendChild($doc->createElement('syslog'));
			$node = XmlFields::child($syslog,$key) ?? $syslog->appendChild($doc->createElement($key));
			$node->textContent = (string)$value;
		}
		return self::draft($doc);
	}

	public static function render(DOMDocument $doc): string {
		$policy = self::draft($doc)['effective'];
		$codec = LogCompression::from($policy['logcompressiontype']);
		$kib = intdiv($policy['logfilesize'],1024);
		return "/var/log/filter.log root:wheel 600 {$policy['rotatecount']} $kib * {$codec->flag()}C\n";
	}

	/** Reconcile at boot, after authorized saves, and before the periodic rotation check. */
	public static function synchronize(DOMDocument $doc, ?PrivateServiceState $state = null): void {
		$rule = self::render($doc);
		if ($state === null) {
			$parent = realpath(dirname(FilterLogHeartbeat::DIRECTORY));
			if ($parent === false) throw new \RuntimeException('The firewall log runtime directory is unavailable.');
			$state = new PrivateServiceState($parent . '/' . basename(FilterLogHeartbeat::DIRECTORY));
		}
		$path = $state->directory . '/' . self::RULE;
		$stat = FilterLogFile::stat($path);
		if ($stat !== false && $stat['nlink'] !== 1) throw new \RuntimeException('Unexpected links to the private rotation rule.');
		if (PrivateFile::read($path,1024) !== $rule) PrivateFile::replace($path,$rule);
	}
}
