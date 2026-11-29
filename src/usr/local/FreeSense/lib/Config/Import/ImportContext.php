<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMDocument;
use DOMElement;
use FreeSense\Config\ConfigurationDocument;

/** The source document, the 2.0 document being built, and everything converters tell each other and the operator. */
final class ImportContext {
	/*
	 * What would be lost by leaving a setting out. Converters say that; how bad it is, is decided in lost() alone.
	 */
	/** Disabled or without effect in 1.2: nothing changes. */
	public const string INACTIVE = 'inactive';
	/** Only less is allowed, or a function is missing: the operator may continue without it. */
	public const string FEATURE = 'feature';
	/** A block: later rules would allow what it stops. */
	public const string BLOCK = 'block';
	/** An exception to a translation: other entries would catch its traffic. */
	public const string EXCEPTION = 'exception';
	/** A routing decision: traffic would leave through another gateway, or leave at all. */
	public const string ROUTING = 'routing';
	/** Something a block depends on. */
	public const string DEPENDENCY = 'dependency';
	/** A restriction on who is served. */
	public const string ACCESS = 'access';

	/** @var list<string> settings 2.0 cannot apply, one sentence each */
	private array $unsupported = [];
	/** @var list<string> the unsupported settings whose absence would allow more than before: never left out */
	private array $required = [];
	/** @var list<string> things the operator has to act on after the import, which do not stop it */
	private array $warnings = [];
	/** @var list<string> differences that leave the behaviour unchanged */
	private array $notes = [];
	/** @var array<string,string> 1.2 gateway name => 2.0 gateway id */
	public array $gateways = [];
	/** @var array<string,string> 1.2 gateway group name => 2.0 group id */
	public array $gatewayGroups = [];
	/** @var array<string,'address'|'port'> converted aliases */
	public array $aliases = [];
	/** @var array<string,string> 1.2 associated-rule-id of a filter rule => its 2.0 rule id */
	public array $associations = [];
	/** @var array<string,true> converted schedules */
	public array $schedules = [];
	/** @var array<string,string> 1.2 interface group name => 2.0 selector */
	public array $groups = [];
	/** @var array<string,true> downloaded address aliases that start without a single entry */
	public array $unseeded = [];
	/** @var array<string,true> */
	private array $devices = [];

	public function __construct(public readonly DOMDocument $source, public readonly DOMDocument $target) {}

	public function unsupported(string $message): void {
		$this->unsupported[] = self::plain($message);
	}

	/**
	 * Report a setting that cannot be applied by what leaving it out would do. A loss that would widen what the appliance
	 * allows or reaches cannot be left out: the import is refused whatever the operator chooses.
	 */
	public function lost(string $loss, string $message): void {
		if ($loss === self::INACTIVE) {
			$this->note($message);
			return;
		}
		$this->unsupported($message);
		if (match ($loss) {
			self::FEATURE => false,
			self::BLOCK, self::EXCEPTION, self::ROUTING, self::DEPENDENCY, self::ACCESS => true,
		}) {
			$this->required[] = self::plain($message);
		}
	}

	public function warn(string $message): void {
		$this->warnings[] = self::plain($message);
	}

	/** @return list<string> */
	public function requiredItems(): array {
		return $this->required;
	}

	/** @return list<string> */
	public function warnings(): array {
		return $this->warnings;
	}

	public function note(string $message): void {
		$message = self::plain($message);
		if (!in_array($message, $this->notes, true)) {
			$this->notes[] = $message;
		}
	}

	/** @return list<string> */
	public function unsupportedItems(): array {
		return $this->unsupported;
	}

	/** @return list<string> */
	public function notes(): array {
		return $this->notes;
	}

	public function provideDevice(string $device): void {
		$this->devices[$device] = true;
	}

	public function providesDevice(string $device): bool {
		return isset($this->devices[$device]);
	}

	/** The first element at a slash separated path below the source root. */
	public function section(string $path): ?DOMElement {
		return self::find($this->source->documentElement, $path);
	}

	/** @return list<DOMElement> the elements named by the last step of a path, below the source root */
	public function entries(string $path): array {
		$steps = explode('/', $path);
		$name = array_pop($steps);
		$parent = $steps === [] ? $this->source->documentElement : $this->section(implode('/', $steps));
		return $parent === null ? [] : self::children($parent, $name);
	}

	public static function find(?DOMElement $node, string $path): ?DOMElement {
		foreach (explode('/', $path) as $step) {
			$node = $node === null ? null : (self::children($node, $step)[0] ?? null);
		}
		return $node;
	}

	/** @return list<DOMElement> */
	public static function children(DOMElement $node, ?string $name = null): array {
		$result = [];
		foreach ($node->childNodes as $child) {
			if ($child instanceof DOMElement && ($name === null || $child->tagName === $name)) {
				$result[] = $child;
			}
		}
		return $result;
	}

	/** Trimmed text at a path, empty when absent. */
	public static function text(?DOMElement $node, string $path): string {
		return trim(self::find($node, $path)?->textContent ?? '');
	}

	public static function has(?DOMElement $node, string $path): bool {
		return self::find($node, $path) !== null;
	}

	/**
	 * An element counts as populated when it holds text or an enable flag somewhere. 1.2 keeps empty containers
	 * (`<bridges><bridged/></bridges>`) long after the last entry was removed.
	 */
	public static function populated(DOMElement $node): bool {
		return trim($node->textContent) !== '' || $node->tagName === 'enable'
			|| array_any(self::children($node), self::populated(...));
	}

	/** Append an element with optional text to a target element. */
	public function element(DOMElement $parent, string $name, ?string $text = null): DOMElement {
		$node = $parent->appendChild($this->target->createElement($name));
		if ($text !== null && $text !== '') {
			$node->appendChild($this->target->createTextNode($text));
		}
		return $node;
	}

	/** Find or create a direct section of the 2.0 document. */
	public function targetSection(string $name): DOMElement {
		return self::children($this->target->documentElement, $name)[0] ?? $this->element($this->target->documentElement, $name);
	}

	/** Null when the native owners accept the document as it stands now. */
	public function compileError(): ?string {
		return NativeValidation::error(ConfigurationDocument::parse((string)$this->target->saveXML()));
	}

	/** The name the operator gave an interface, as the 1.2 pages showed it. */
	public function interfaceName(string $role): string {
		$name = self::text($this->section('interfaces/' . $role), 'descr');
		return $name !== '' ? $name : (['enc0' => 'IPsec', 'openvpn' => 'OpenVPN', 'pppoe' => 'PPPoE server', 'l2tp' => 'L2TP VPN'][$role] ?? strtoupper($role));
	}

	/** One printable line, safe for a terminal and bounded. */
	public static function plain(string $text, int $limit = 400): string {
		$text = trim((string)preg_replace('/[\x00-\x1f\x7f]+/', ' ', $text));
		if (strlen($text) > $limit) {
			$text = substr($text, 0, $limit - 3);
			// Do not end inside a UTF-8 sequence (the appliance PHP has no mbstring).
			while (preg_match('//u', $text) !== 1) {
				$text = substr($text, 0, -1);
			}
			$text .= '...';
		}
		return $text;
	}
}
