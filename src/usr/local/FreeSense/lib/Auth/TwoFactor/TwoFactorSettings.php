<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\TwoFactor;

use DOMDocument;
use DOMElement;
use DOMXPath;
use InvalidArgumentException;

/**
 * The global two-factor settings (System > User Manager > Two-Factor), `system/twofactor/*`. A missing or invalid
 * element means the default, so a configuration without the section behaves as the defaults say.
 */
final readonly class TwoFactorSettings {
	/** name => [element, default, lowest, highest] */
	public const array NUMBERS = [
		'window' => ['window', 1, 0, 3],
		'recoveryCodes' => ['recoverycodes', 10, 5, 20],
		'failures' => ['failures', 10, 3, 50],
		'lockMinutes' => ['lockminutes', 5, 1, 1440],
	];

	public function __construct(
		/** Accepted clock difference in 30 second steps, before and after. */
		public int $window = 1,
		public int $recoveryCodes = 10,
		/** Wrong codes within 15 minutes that lock an account's codes. */
		public int $failures = 10,
		public int $lockMinutes = 5,
		/** SSH public key logins of enrolled users also ask for a code. */
		public bool $sshAfterKey = false,
	) {}

	public static function fromDocument(DOMDocument $document): self {
		$path = new DOMXPath($document);
		$values = [];
		foreach (self::NUMBERS as $name => [$element, $default, $low, $high]) {
			$text = trim($path->evaluate('string(/freesense/system/twofactor/' . $element . ')'));
			$values[$name] = ctype_digit($text) && (int)$text >= $low && (int)$text <= $high ? (int)$text : $default;
		}
		return new self(...$values, sshAfterKey: $path->evaluate('boolean(/freesense/system/twofactor/sshkey)'));
	}

	/** Write the settings; defaults are left out and an empty section is removed. */
	public function store(DOMDocument $document): void {
		$path = new DOMXPath($document);
		$system = $path->query('/freesense/system')->item(0);
		if (!$system instanceof DOMElement) throw new InvalidArgumentException('The configuration has no system section.');
		foreach (iterator_to_array($path->query('twofactor', $system)) as $old) $system->removeChild($old);
		$section = $document->createElement('twofactor');
		foreach (self::NUMBERS as $name => [$element, $default]) {
			if ($this->$name !== $default) $section->appendChild($document->createElement($element))->textContent = (string)$this->$name;
		}
		if ($this->sshAfterKey) $section->appendChild($document->createElement('sshkey'));
		if ($section->hasChildNodes()) $system->appendChild($section);
	}
}
