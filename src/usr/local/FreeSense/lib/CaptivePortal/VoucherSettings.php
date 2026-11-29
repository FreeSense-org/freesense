<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\CaptivePortal\Voucher\VoucherKeys;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * The Vouchers tab: the settings and rolls of `voucher/<zone>`, with the 1.2 defaults, checks and stored form. Defaults are
 * shown when nothing is stored and written only by a save.
 */
final class VoucherSettings {
	public const array DEFAULTS = ['charset' => '2345678abcdefhijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ', 'rollbits' => '16', 'ticketbits' => '10',
		'checksumbits' => '5', 'descrmsgnoaccess' => 'Voucher invalid', 'descrmsgexpired' => 'Voucher expired'];
	public const int MAX_ROLLS = 1024;

	/** The settings as the page shows them. The private key never leaves; only whether one is stored. */
	public static function read(DOMDocument $doc, string $zone): array {
		$element = PortalConfig::voucher($doc, $zone);
		$values = ['enable' => PortalConfig::has($element, 'enable')];
		foreach (self::DEFAULTS as $field => $default) {
			$values[$field] = PortalConfig::has($element, $field) ? PortalConfig::text($element, $field) : $default;
		}
		$values['magic'] = PortalConfig::text($element, 'magic', (string)random_int(0, 2147483647));
		$values['exponent'] = PortalConfig::text($element, 'exponent', '65537');
		$values['publickey'] = self::key($element, 'publickey');
		$values['privatekey_set'] = self::key($element, 'privatekey') !== '';
		return $values;
	}

	public static function key(?DOMElement $element, string $name): string {
		$pem = base64_decode(PortalConfig::text($element, $name), true);
		return $pem === false ? '' : $pem;
	}

	/** A fresh pair for the "Generate new keys" button; nothing is stored until the settings are saved. */
	public static function save(DOMDocument $doc, string $zone, array $values, bool $generate = false): void {
		PortalConfig::zone($doc, $zone);
		$element = PortalConfig::voucher($doc, $zone);
		$text = static fn(string $field): string => (string)($values[$field] ?? '');
		$enable = ($values['enable'] ?? false) === true;
		$refuse = static fn(string $field, string $message): never => throw new InvalidField($field, $message);
		$charset = $text('charset');
		if ($charset !== '' && strlen($charset) < 2) $refuse('charset', 'Need at least 2 characters to create vouchers.');
		if (str_contains($charset, '"')) $refuse('charset', "Double quotes aren't allowed.");
		if (str_contains($charset, ',')) $refuse('charset', "',' aren't allowed.");
		if ($charset !== '' && preg_match('/\A[\x21-\x7e]{2,255}\z/D', $charset) !== 1) $refuse('charset', 'Use printable ASCII characters without spaces.');
		foreach (['rollbits' => ['Roll Id', 31], 'ticketbits' => ['Ticket Id', 16], 'checksumbits' => ['checksum', 31]] as $field => [$label, $limit]) {
			if ($text($field) !== '' && (!ctype_digit($text($field)) || (int)$text($field) < 1 || (int)$text($field) > $limit)) {
				$refuse($field, "# of Bits to store $label needs to be between 1..$limit.");
			}
		}
		if ($text('magic') !== '' && (!ctype_digit($text('magic')) || strlen($text('magic')) > 18)) $refuse('magic', 'The magic number must be a whole number.');
		foreach (['descrmsgnoaccess', 'descrmsgexpired'] as $field) {
			if (strlen($text($field)) > 256 || preg_match('/\p{Cc}/u', $text($field)) === 1) $refuse($field, 'Enter one line of up to 256 bytes.');
		}
		$public = str_replace("\r\n", "\n", trim($text('publickey')));
		$private = str_replace("\r\n", "\n", trim($text('privatekey')));
		if ($generate) {
			['private' => $private, 'public' => $public] = VoucherKeys::generate((int)PortalConfig::text($element, 'exponent', '65537'));
		}
		if ($public !== '') {
			if (!str_contains($public, 'BEGIN PUBLIC KEY')) $refuse('publickey', "This doesn't look like an RSA Public key.");
			try { VoucherKeys::publicKey($public); } catch (InvalidArgumentException) { $refuse('publickey', "This doesn't look like an RSA Public key."); }
		}
		if ($private !== '') {
			if (!str_contains($private, 'BEGIN RSA PRIVATE KEY')) $refuse('privatekey', "This doesn't look like an RSA Private key.");
			try { $pair = VoucherKeys::privateKey($private); } catch (InvalidArgumentException) { $refuse('privatekey', "This doesn't look like an RSA Private key."); }
			if ($public !== '' && VoucherKeys::publicKey($public)['n'] !== $pair['n']) $refuse('privatekey', 'The private key does not belong to the public key.');
		}
		if ($enable) {
			foreach (['charset' => $charset, 'rollbits' => $text('rollbits'), 'ticketbits' => $text('ticketbits'), 'checksumbits' => $text('checksumbits'),
				'magic' => $text('magic'), 'publickey' => $public ?: self::key($element, 'publickey')] as $field => $value) {
				if ($value === '') $refuse($field, "The field $field is required.");
			}
			if (1 + (((int)$text('rollbits') + (int)$text('ticketbits') + (int)$text('checksumbits')) >> 3) > 8) {
				$refuse('rollbits', 'Roll, ticket and checksum bits together must fit a 64 bit key.');
			}
		}
		$element ??= PortalConfig::section($doc, 'voucher')->appendChild($doc->createElement($zone));
		PortalConfig::flag($element, 'enable', $enable);
		foreach (['charset', 'rollbits', 'ticketbits', 'checksumbits', 'magic'] as $field) PortalConfig::set($element, $field, $text($field));
		if (!PortalConfig::has($element, 'exponent')) PortalConfig::set($element, 'exponent', '65537');
		// An empty private key keeps the stored one; a new public key without it drops the key it no longer matches.
		$stored = self::key($element, 'privatekey');
		if ($public !== '') PortalConfig::set($element, 'publickey', base64_encode($public));
		if ($private !== '') {
			PortalConfig::set($element, 'privatekey', base64_encode($private));
		} elseif ($stored !== '' && $public !== '' && VoucherKeys::privateKey($stored)['n'] !== VoucherKeys::publicKey($public)['n']) {
			PortalConfig::set($element, 'privatekey', '');
		}
		PortalConfig::set($element, 'descrmsgnoaccess', $text('descrmsgnoaccess'));
		PortalConfig::set($element, 'descrmsgexpired', $text('descrmsgexpired'));
	}

	/** @return list<array{number:int,minutes:int,descr:string,count:int,used:string,active:list<array{voucher:string,timestamp:int,minutes:int}>}> */
	public static function rolls(DOMDocument $doc, string $zone): array {
		$rolls = [];
		foreach (self::rollElements(PortalConfig::voucher($doc, $zone)) as $element) {
			$active = [];
			foreach ($element->getElementsByTagName('active') as $entry) {
				if (XmlText::of($entry, 'voucher') === '') continue;
				$active[] = ['voucher' => XmlText::of($entry, 'voucher'), 'timestamp' => (int)XmlText::of($entry, 'timestamp'),
					'minutes' => (int)XmlText::of($entry, 'minutes')];
			}
			$used = base64_decode(XmlText::of($element, 'used'), true);
			$rolls[] = ['number' => (int)XmlText::of($element, 'number'), 'minutes' => (int)XmlText::of($element, 'minutes'),
				'descr' => XmlText::of($element, 'descr'), 'count' => (int)XmlText::of($element, 'count'),
				'used' => $used === false ? '' : $used, 'active' => $active];
		}
		return $rolls;
	}

	/** @return list<DOMElement> */
	private static function rollElements(?DOMElement $voucher): array {
		$rolls = [];
		foreach ($voucher?->childNodes ?? [] as $node) {
			if ($node instanceof DOMElement && $node->tagName === 'roll') $rolls[] = $node;
		}
		return $rolls;
	}

	/**
	 * Add (null index) or change a roll. A new or changed ticket count marks every voucher of the roll unused, as 1.2 does;
	 * otherwise the current used bitmap and active vouchers are written back into the configuration.
	 * @param ?array{used:string,active:list<array{voucher:string,timestamp:int,minutes:int}>} $state the runtime state of the roll
	 * @return array{number:int,reset:bool,previous:?int}
	 */
	public static function saveRoll(DOMDocument $doc, string $zone, ?int $index, array $values, ?array $state, int $now): array {
		$voucher = PortalConfig::voucher($doc, $zone) ?? throw new DomainException('Save the voucher settings first.');
		$settings = self::read($doc, $zone);
		$elements = self::rollElements($voucher);
		$element = $index === null ? null : ($elements[$index] ?? throw new DomainException('The roll no longer exists.'));
		$maxNumber = (1 << min(31, (int)$settings['rollbits'])) - 1;
		$maxCount = (1 << min(16, (int)$settings['ticketbits'])) - 1;
		foreach (['number' => 'Roll #', 'count' => 'Count', 'minutes' => 'Minutes per ticket'] as $field => $label) {
			if ((string)($values[$field] ?? '') === '') throw new InvalidField($field, "The field $label is required.");
		}
		$number = (string)$values['number'];
		$count = (string)$values['count'];
		$minutes = (string)$values['minutes'];
		$descr = (string)($values['descr'] ?? '');
		if (!ctype_digit($number) || (int)$number >= $maxNumber) throw new InvalidField('number', "Roll number must be numeric and less than $maxNumber");
		foreach ($elements as $other) {
			if ($other !== $element && (int)XmlText::of($other, 'number') === (int)$number) throw new InvalidField('number', "Roll number $number already exists.");
		}
		if (!ctype_digit($count) || (int)$count < 1 || (int)$count > $maxCount) throw new InvalidField('count', "A roll has at least one voucher and less than $maxCount.");
		if (!ctype_digit($minutes) || (int)$minutes < 1 || (int)$minutes > 5256000) throw new InvalidField('minutes', 'Each voucher must be good for at least 1 minute.');
		if (strlen($descr) > 255 || preg_match('/\p{Cc}/u', $descr) === 1) throw new InvalidField('descr', 'Enter a comment of one line, up to 255 bytes.');
		if ($element === null && count($elements) >= self::MAX_ROLLS) throw new InvalidField('number', 'No more rolls can be added.');
		$previous = $element === null ? null : (int)XmlText::of($element, 'number');
		$reset = $element === null || (int)XmlText::of($element, 'count') !== (int)$count;
		$element ??= $voucher->appendChild($doc->createElement('roll'));
		PortalConfig::set($element, 'zone', $zone);
		PortalConfig::set($element, 'number', (string)(int)$number);
		PortalConfig::set($element, 'minutes', (string)(int)$minutes);
		PortalConfig::set($element, 'descr', $descr);
		PortalConfig::set($element, 'count', (string)(int)$count);
		$used = $reset ? str_repeat("\0", ((int)$count >> 3) + 1) : ($state['used'] ?? base64_decode(XmlText::of($element, 'used')));
		PortalConfig::set($element, 'used', base64_encode((string)$used));
		if ($reset || $state !== null) {
			PortalConfig::replaceRecords($element, 'active', array_map(static fn(array $row): array => ['voucher' => $row['voucher'],
				'timestamp' => (string)$row['timestamp'], 'minutes' => (string)$row['minutes']], $reset ? [] : $state['active']));
		}
		PortalConfig::set($element, 'lastsync', (string)$now);
		return ['number' => (int)$number, 'reset' => $reset, 'previous' => $previous];
	}

	/** @return int the number of the removed roll */
	public static function removeRoll(DOMDocument $doc, string $zone, int $index): int {
		$element = self::rollElements(PortalConfig::voucher($doc, $zone))[$index] ?? throw new DomainException('The roll no longer exists.');
		$number = (int)XmlText::of($element, 'number');
		$element->parentNode->removeChild($element);
		return $number;
	}
}
