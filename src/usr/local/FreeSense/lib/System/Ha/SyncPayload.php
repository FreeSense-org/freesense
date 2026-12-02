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
 * {@see SyncSections}, each as XML text, the certificates they refer to, and the switches the sender holds back.
 * `build` copies them from the local document; `decode` and `apply` accept them on the receiving node. Decoding refuses an
 * unknown switch, a wrong number of parts, markup other than plain elements of the expected name (no doctype, entity,
 * comment or processing instruction; attributes only on firewall rules, whose fields they are), and oversized input.
 * Applying replaces only the named elements, keeps what {@see NodeLocalSettings} says stays on the receiver, keeps the
 * receiver's own administrator unless admin sync is on, and refuses a result without an administrator.
 */
final readonly class SyncPayload {
	public const int VERSION = 1;
	/** Total XML text. The JSON form must fit the command's field limit (see HaSyncService::PAYLOAD_BYTES). */
	public const int MAX_BYTES = 1000000;
	public const int MAX_NODES = 200000;
	public const int MAX_DEPTH = 24;
	private const int MAX_CERTIFICATES = 1000;

	/**
	 * @param array<string,list<string>> $sections switch => one XML text per part, in the catalogue's part order
	 * @param list<string> $held switches the sender holds back because it has not applied them itself
	 * @param list<string> $certificates XML text of the certificates the sections refer to ({@see ReferencedCertificates})
	 */
	private function __construct(public array $sections, public bool $adminSync, private SyncSections $catalogue, public array $held = [],
		public array $certificates = []) {}

	/**
	 * @param list<string> $flags the enabled switches of the sender
	 * @param list<string> $held enabled switches not to send now
	 */
	public static function build(DOMDocument $source, array $flags, bool $adminSync, ?SyncSections $catalogue = null, array $held = []): self {
		$catalogue ??= SyncSections::standard();
		$flags = self::selected($flags);
		$held = array_values(array_intersect($flags, $held));
		$path = new DOMXPath($source);
		$sections = [];
		foreach (array_diff($flags, $held) as $flag) {
			$section = $catalogue->find($flag);
			if ($section === null) {
				continue;
			}
			$texts = [];
			foreach ($section->parts as [$parent, $tag]) {
				$query = $parent === '' ? "/*/*[local-name()='$tag']" : "/*/*[local-name()='$parent']/*[local-name()='$tag']";
				$xml = '';
				foreach ($path->query($query) as $node) {
					if ($section->flag === 'synchronizeusers' && $tag === 'user' && (self::isNodeAccount($node) || (!$adminSync && self::isAdministrator($node)))) {
						continue;
					}
					if ($section->flag === 'synchronizevirtualip') {
						if (!self::isShared($node)) {
							continue;
						}
						$node = self::asSecondary($node);
					}
					if ($tag === 'rule_separators') {
						$firewall = $path->query("/*/*[local-name()='firewall']")->item(0);
						$node = NodeLocalSettings::sharedSeparators($node, $firewall instanceof DOMElement ? $firewall : null);
					} elseif ($parent === '' && NodeLocalSettings::applies($tag)) {
						$node = NodeLocalSettings::shared($node);
					}
					$xml .= $source->saveXML($node);
				}
				$texts[] = $xml;
			}
			$sections[$flag] = $texts;
		}
		$payload = new self($sections, $adminSync, $catalogue, $held, ReferencedCertificates::collect($source, array_keys($sections)));
		// The sender checks its own payload the way the receiver will, so a refusal shows here first.
		self::decode($payload->toArray(), $catalogue);
		return $payload;
	}

	/**
	 * The switches that are sent for the enabled ones: as pinned, OpenVPN always takes the certificates with it.
	 * @param list<string> $flags
	 * @return list<string>
	 */
	public static function selected(array $flags): array {
		if (in_array('synchronizeopenvpn', $flags, true) && !in_array('synchronizecerts', $flags, true)) {
			$flags[] = 'synchronizecerts';
		}
		return $flags;
	}

	/** @return array<string,mixed> */
	public function toArray(): array {
		return ['version' => self::VERSION, 'adminsync' => $this->adminSync, 'sections' => $this->sections]
			+ ($this->held === [] ? [] : ['held' => $this->held]) + ($this->certificates === [] ? [] : ['certificates' => $this->certificates]);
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
		if (array_diff_key($data, ['version' => 0, 'adminsync' => 0, 'sections' => 0, 'held' => 0, 'certificates' => 0]) !== []
			|| ($data['version'] ?? null) !== self::VERSION || !is_bool($data['adminsync'] ?? null) || !is_array($data['sections'] ?? null)) {
			throw new InvalidArgumentException('The synchronization data is not in the expected format.');
		}
		$sections = [];
		$bytes = 0;
		$nodes = 0;
		foreach ($data['sections'] as $flag => $texts) {
			$section = is_string($flag) ? $catalogue->find($flag) : null;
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
		$held = $data['held'] ?? [];
		if (!is_array($held) || !array_is_list($held) || !array_all($held, static fn(mixed $flag): bool => is_string($flag)
			&& $catalogue->find($flag) !== null && !isset($sections[$flag]))) {
			throw new InvalidArgumentException('The synchronization data names a section that is not accepted.');
		}
		$certificates = $data['certificates'] ?? [];
		if (!is_array($certificates) || !array_is_list($certificates) || count($certificates) > self::MAX_CERTIFICATES) {
			throw new InvalidArgumentException('The synchronization data does not match the section layout.');
		}
		foreach ($certificates as $text) {
			if (!is_string($text) || ($bytes += strlen($text)) > self::MAX_BYTES) {
				throw new InvalidArgumentException('The synchronization data is too large.');
			}
			self::parse($text, self::certificateTag($text));
		}
		return new self($sections, $data['adminsync'], $catalogue, array_values(array_unique($held)), $certificates);
	}

	/**
	 * Replace the allowlisted parts in the receiver's document.
	 * @return list<string> the switches that were applied
	 * @throws InvalidArgumentException when the result would be unusable
	 */
	public function apply(DOMDocument $target): array {
		$applied = [];
		foreach ($this->sections as $flag => $texts) {
			$section = $this->catalogue->find($flag);
			foreach ($section->parts as $index => [$parent, $tag]) {
				$elements = self::parse($texts[$index], $tag);
				$holder = self::holder($target, $parent);
				$kept = [];
				if ($flag === 'synchronizeusers' && $tag === 'user') {
					foreach (self::children($holder, $tag) as $own) {
						if (self::isNodeAccount($own) || (!$this->adminSync && self::isAdministrator($own))) {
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
				if ($parent === '' && NodeLocalSettings::applies($tag)) {
					$merged = NodeLocalSettings::merge($target, self::children($holder, $tag)[0] ?? null, $elements[0] ?? null);
					$nodes = $merged === null ? [] : [$merged];
				} else {
					// A sender without this rule may still include its own Fleet account.
					if ($flag === 'synchronizeusers' && $tag === 'user') {
						$elements = array_values(array_filter($elements, static fn(DOMElement $element): bool => !self::isNodeAccount($element)));
					}
					$nodes = [...$kept, ...array_map(static fn(DOMElement $element): DOMNode => $target->importNode($element, true), $elements)];
				}
				$anchor = self::replaceChildren($holder, $tag);
				foreach ($nodes as $node) {
					$anchor === null ? $holder->appendChild($node) : $holder->insertBefore($node, $anchor);
				}
			}
			$applied[] = $flag;
		}
		foreach ($this->certificates as $text) {
			foreach (self::parse($text, self::certificateTag($text)) as $record) {
				ReferencedCertificates::put($target, $record);
			}
		}
		if (in_array('synchronizeusers', $applied, true)) {
			$users = (new DOMXPath($target))->query("/*/*[local-name()='system']/*[local-name()='user'][uid='0']");
			if ($users->length < 1) {
				throw new InvalidArgumentException('The synchronized users leave this firewall without an administrator.');
			}
		}
		return $applied;
	}

	private static function certificateTag(string $text): string {
		foreach (ReferencedCertificates::TAGS as $tag) {
			if (str_starts_with($text, "<$tag>")) {
				return $tag;
			}
		}
		throw new InvalidArgumentException('The synchronization data holds an element that is not accepted.');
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

	/** The account a Fleet enrollment made for its controller belongs to that enrollment, so to this node. */
	private static function isNodeAccount(DOMNode $user): bool {
		return str_starts_with(self::text($user, 'managed'), 'fleet-');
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
		$check = static function (DOMElement $element, int $depth) use (&$check, &$count, $tag): void {
			$fields = $tag === 'firewall' && $depth === 2 && $element->tagName === 'rule' && self::plainAttributes($element);
			if ($depth > self::MAX_DEPTH || ($element->hasAttributes() && !$fields) || $element->namespaceURI !== null || ++$count > self::MAX_NODES) {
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

	private static function plainAttributes(DOMElement $element): bool {
		foreach ($element->attributes as $attribute) {
			if ($attribute->namespaceURI !== null || preg_match('/\A[a-z][a-z0-9_]{0,31}\z/', $attribute->nodeName) !== 1) {
				return false;
			}
		}
		return true;
	}
}
