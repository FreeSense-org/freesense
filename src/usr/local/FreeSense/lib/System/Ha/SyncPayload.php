<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Ha;

use DOMDocument;
use DOMElement;
use DOMNode;
use DOMXPath;
use InvalidArgumentException;

/**
 * The only thing the high availability sync puts on the wire: configuration elements of the allowlisted parts of
 * {@see SyncSections}, each as XML text. `build` copies them from the local document; `decode` and `apply` accept them on
 * the receiving node. Decoding refuses an unknown switch, a wrong number of parts, markup other than plain elements
 * of the expected name (no attributes, doctype, entity, comment or processing instruction), and oversized input.
 * Applying replaces only the named elements, keeps the receiver's own administrator unless admin sync is on, and
 * refuses a result without an administrator.
 */
final readonly class SyncPayload {
	public const int VERSION = 1;
	/** Total XML text. The JSON form must fit the command's field limit (see HaSyncForm::PAYLOAD_BYTES). */
	public const int MAX_BYTES = 1000000;
	public const int MAX_NODES = 200000;
	public const int MAX_DEPTH = 24;

	/** @param array<string,list<string>> $sections switch => one XML text per part, in the catalogue's part order */
	private function __construct(public array $sections, public bool $adminSync, private SyncSections $catalogue) {}

	/** @param list<string> $flags the enabled switches of the sender */
	public static function build(DOMDocument $source, array $flags, bool $adminSync, ?SyncSections $catalogue = null): self {
		$catalogue ??= SyncSections::standard();
		$path = new DOMXPath($source);
		$sections = [];
		foreach ($flags as $flag) {
			$section = $catalogue->built()[$flag] ?? null;
			if ($section === null) {
				continue;
			}
			$texts = [];
			foreach ($section->parts as [$parent, $tag]) {
				$query = $parent === '' ? "/*/*[local-name()='$tag']" : "/*/*[local-name()='$parent']/*[local-name()='$tag']";
				$xml = '';
				foreach ($path->query($query) as $node) {
					if ($section->flag === 'synchronizeusers' && $tag === 'user' && !$adminSync && self::isAdministrator($node)) {
						continue;
					}
					if ($section->flag === 'synchronizevirtualip') {
						if (!self::isShared($node)) {
							continue;
						}
						$node = self::asSecondary($node);
					}
					$xml .= $source->saveXML($node);
				}
				$texts[] = $xml;
			}
			$sections[$flag] = $texts;
		}
		$payload = new self($sections, $adminSync, $catalogue);
		// The sender checks its own payload the way the receiver will, so a refusal shows here first.
		self::decode($payload->toArray(), $catalogue);
		return $payload;
	}

	/** @return array{version:int,adminsync:bool,sections:array<string,list<string>>} */
	public function toArray(): array {
		return ['version' => self::VERSION, 'adminsync' => $this->adminSync, 'sections' => $this->sections];
	}

	/** The wire form: ASCII JSON, so one field of the management command carries it. */
	public function json(): string {
		return json_encode($this->toArray(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
	}

	/** @return list<string> */
	public function flags(): array {
		return array_keys($this->sections);
	}

	/**
	 * @param array<string,mixed> $data
	 * @throws InvalidArgumentException with a message that names the problem, never the content
	 */
	public static function decode(array $data, ?SyncSections $catalogue = null): self {
		$catalogue ??= SyncSections::standard();
		if (array_diff_key($data, ['version' => 0, 'adminsync' => 0, 'sections' => 0]) !== [] || ($data['version'] ?? null) !== self::VERSION
			|| !is_bool($data['adminsync'] ?? null) || !is_array($data['sections'] ?? null)) {
			throw new InvalidArgumentException('The synchronization data is not in the expected format.');
		}
		$sections = [];
		$bytes = 0;
		$nodes = 0;
		foreach ($data['sections'] as $flag => $texts) {
			$section = is_string($flag) ? ($catalogue->built()[$flag] ?? null) : null;
			if ($section === null) {
				throw new InvalidArgumentException('The synchronization data names a section that is not accepted.');
			}
			if (!is_array($texts) || !array_is_list($texts) || count($texts) !== count($section->parts)) {
				throw new InvalidArgumentException('The synchronization data does not match the section layout.');
			}
			foreach ($texts as $index => $text) {
				if (!is_string($text)) {
					throw new InvalidArgumentException('The synchronization data does not match the section layout.');
				}
				$bytes += strlen($text);
				if ($bytes > self::MAX_BYTES) {
					throw new InvalidArgumentException('The synchronization data is too large.');
				}
				$nodes += count(self::parse($text, $section->parts[$index][1]));
				if ($nodes > self::MAX_NODES) {
					throw new InvalidArgumentException('The synchronization data holds too many elements.');
				}
			}
			$sections[$flag] = $texts;
		}
		return new self($sections, $data['adminsync'], $catalogue);
	}

	/**
	 * Replace the allowlisted parts in the receiver's document.
	 * @return list<string> the switches that were applied
	 * @throws InvalidArgumentException when the result would be unusable
	 */
	public function apply(DOMDocument $target): array {
		$applied = [];
		foreach ($this->sections as $flag => $texts) {
			$section = $this->catalogue->built()[$flag];
			foreach ($section->parts as $index => [$parent, $tag]) {
				$elements = self::parse($texts[$index], $tag);
				$holder = self::holder($target, $parent);
				$kept = [];
				if ($flag === 'synchronizeusers' && $tag === 'user' && !$this->adminSync) {
					foreach (self::children($holder, $tag) as $own) {
						if (self::isAdministrator($own)) {
							$kept[] = $own->cloneNode(true);
						}
					}
				}
				if ($flag === 'synchronizevirtualip') {
					// The receiver keeps the addresses that are its own (1.2 restore_config_section).
					foreach (self::children($holder, $tag) as $own) {
						if (!self::isShared($own)) {
							$kept[] = $own->cloneNode(true);
						}
					}
				}
				$anchor = self::replaceChildren($holder, $tag);
				foreach ([...$kept, ...array_map(static fn(DOMElement $element): DOMNode => $target->importNode($element, true), $elements)] as $node) {
					$anchor === null ? $holder->appendChild($node) : $holder->insertBefore($node, $anchor);
				}
			}
			$applied[] = $flag;
		}
		if (in_array('synchronizeusers', $applied, true)) {
			$users = (new DOMXPath($target))->query("/*/*[local-name()='system']/*[local-name()='user'][uid='0']");
			if ($users->length < 1) {
				throw new InvalidArgumentException('The synchronized users leave this firewall without an administrator.');
			}
		}
		return $applied;
	}

	private static function text(DOMNode $node, string $name): string {
		foreach ($node->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === $name) {
				return trim($child->textContent);
			}
		}
		return '';
	}

	/** Virtual IPs a cluster shares: CARP addresses and IP Aliases on a CARP address (1.2 backup_vip_config_section()). */
	private static function isShared(DOMNode $vip): bool {
		return self::text($vip, 'mode') === 'carp' || str_starts_with(self::text($vip, 'interface'), '_vip');
	}

	/** The other node advertises with a higher skew, so this one stays the master. */
	private static function asSecondary(DOMNode $vip): DOMNode {
		$copy = $vip->cloneNode(true);
		foreach ($copy->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === 'advskew' && trim($child->textContent) !== '') {
				$child->textContent = (string)min(254, (int)$child->textContent + 100);
			}
		}
		return $copy;
	}

	private static function isAdministrator(DOMNode $user): bool {
		foreach ($user->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === 'uid') {
				return trim($child->textContent) === '0';
			}
		}
		return false;
	}

	/** @return list<DOMElement> */
	private static function children(DOMElement $holder, string $tag): array {
		$found = [];
		foreach ($holder->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === $tag) {
				$found[] = $child;
			}
		}
		return $found;
	}

	/** Remove every child named $tag; the node after the last removed child is where the replacements go (null: at the end). */
	private static function replaceChildren(DOMElement $holder, string $tag): ?DOMNode {
		$anchor = null;
		foreach (self::children($holder, $tag) as $child) {
			$anchor = $child->nextSibling;
			$holder->removeChild($child);
		}
		while ($anchor !== null && $anchor->parentNode !== $holder) {
			$anchor = null;
		}
		return $anchor;
	}

	private static function holder(DOMDocument $document, string $parent): DOMElement {
		$root = $document->documentElement;
		if ($parent === '') {
			return $root;
		}
		$found = (new DOMXPath($document))->query("./*[local-name()='$parent']", $root);
		if ($found->length > 1) {
			throw new InvalidArgumentException('The configuration holds a section more than once.');
		}
		$holder = $found->item(0);
		return $holder instanceof DOMElement ? $holder : $root->appendChild($document->createElement($parent));
	}

	/**
	 * Parse the text of one part into its elements. Only elements named $tag are allowed at the top; below them only
	 * attribute-free elements and text. Nothing else (doctype, entity, comment, CDATA, processing instruction) passes.
	 * @return list<DOMElement>
	 */
	private static function parse(string $text, string $tag): array {
		if ($text === '') {
			return [];
		}
		if (preg_match('/<!(?:DOCTYPE|ENTITY|\[)|<\?|<!--|\x00/i', $text) === 1) {
			throw new InvalidArgumentException('The synchronization data holds markup that is not accepted.');
		}
		$document = new DOMDocument('1.0', 'UTF-8');
		$previous = libxml_use_internal_errors(true);
		try {
			$loaded = $document->loadXML('<sync>' . $text . '</sync>', LIBXML_NONET | LIBXML_NOBLANKS | LIBXML_NOCDATA);
		} finally {
			libxml_clear_errors();
			libxml_use_internal_errors($previous);
		}
		if ($loaded !== true) {
			throw new InvalidArgumentException('The synchronization data is not well-formed.');
		}
		$elements = [];
		foreach ($document->documentElement->childNodes as $child) {
			if (!$child instanceof DOMElement || $child->tagName !== $tag) {
				throw new InvalidArgumentException('The synchronization data holds an element that is not accepted.');
			}
			$elements[] = $child;
		}
		$count = 0;
		$check = static function (DOMElement $element, int $depth) use (&$check, &$count): void {
			if ($depth > self::MAX_DEPTH || $element->hasAttributes() || $element->namespaceURI !== null || ++$count > self::MAX_NODES) {
				throw new InvalidArgumentException('The synchronization data holds markup that is not accepted.');
			}
			foreach ($element->childNodes as $child) {
				if ($child instanceof DOMElement) {
					$check($child, $depth + 1);
				} elseif (!$child instanceof \DOMText) {
					throw new InvalidArgumentException('The synchronization data holds markup that is not accepted.');
				}
			}
		};
		foreach ($elements as $element) {
			$check($element, 1);
		}
		return $elements;
	}
}
