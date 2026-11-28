<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use FreeSense\Firewall\Activation\PolicyPreview;
use DOMDocument;
use FreeSense\Config\XmlFields;

/** Logging flags for the default deny and System-generated control-traffic permissions. */
final readonly class DefaultRuleLogging {
	public function __construct(public bool $block = false, public bool $pass = false) {}

	public static function fromDocument(DOMDocument $doc): self {
		$syslog = XmlFields::child($doc->documentElement,'syslog');
		if ($syslog === null) return new self();
		// New installations explicitly enroll in block logging. Existing unmarked drafts retain their historical policy.
		$block = XmlFields::optionalText($syslog,'logdefaultblock') !== null && XmlFields::optionalText($syslog,'nologdefaultblock') === null;
		return new self($block,XmlFields::optionalText($syslog,'nologdefaultpass') !== null);
	}

	public static function fromInput(mixed $input): self {
		if (!is_array($input) || !$input || array_diff(array_keys($input),['block','pass'])
			|| array_any($input,static fn(mixed $value): bool => $value !== true)) {
			throw new \InvalidArgumentException('Invalid confirmed default logging options.');
		}
		return new self(isset($input['block']),isset($input['pass']));
	}

	public function input(): array { return array_filter(['block'=>$this->block,'pass'=>$this->pass]); }
	public function deny(): string { return $this->block ? 'block drop log all' : PolicyPreview::DEFAULT_DENY; }
	/** The complete policy without any LAN: the default deny and the loopback pass local services depend on. */
	public function base(): string { return $this->deny() . "\n" . PolicyPreview::LOOPBACK . "\n"; }
	public function passModifier(): string { return $this->pass ? ' log' : ''; }

	public function draft(): array {
		return ['revision'=>hash('sha256',json_encode($this->input(),JSON_THROW_ON_ERROR)),'logdefaultblock'=>$this->block,'logdefaultpass'=>$this->pass];
	}

	public static function save(DOMDocument $doc, array $values): array {
		$current = self::fromDocument($doc)->draft();
		if (!hash_equals($current['revision'],$values['revision'])) throw new \DomainException('Default firewall logging changed. Refresh before saving.');
		if (!is_bool($values['logdefaultblock']) || !is_bool($values['logdefaultpass'])) throw new \InvalidArgumentException('Expected default firewall logging switches.');
		$syslog = XmlFields::child($doc->documentElement,'syslog');
		foreach (['logdefaultblock','logdefaultpass'] as $field) {
			if ($values[$field] === $current[$field]) continue;
			$syslog ??= $doc->documentElement->appendChild($doc->createElement('syslog'));
			$element = $field === 'logdefaultpass' ? 'nologdefaultpass' : 'logdefaultblock';
			XmlFields::child($syslog,$element)?->remove();
			if ($field === 'logdefaultblock') XmlFields::child($syslog,'nologdefaultblock')?->remove();
			if ($values[$field]) $syslog->appendChild($doc->createElement($element));
			elseif ($field === 'logdefaultblock') $syslog->appendChild($doc->createElement('nologdefaultblock'));
		}
		return self::fromDocument($doc)->draft();
	}
}
