<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Certificates;

use DOMDocument;
use DOMElement;
use InvalidArgumentException;

/**
 * The repeated top-level `ca`, `cert` or `crl` elements of the configuration, as the pinned release writes them: plain text
 * children (`refid`, `descr`, `crt`, `prv` with base64 PEM, `serial`, ...) and, in a `crl`, repeated `cert` children for the
 * revoked entries. Children this class does not set are left as they are.
 */
final class PkiSection {
	public const array TAGS = ['ca', 'cert', 'crl'];

	public function __construct(private readonly DOMDocument $document, private readonly string $tag) {
		if (!in_array($tag, self::TAGS, true)) {
			throw new InvalidArgumentException('Unknown certificate section.');
		}
	}

	/** @return list<array<string,mixed>> one record per element, in document order */
	public function all(): array {
		return array_map($this->read(...), $this->nodes());
	}

	/** @return array<string,mixed>|null */
	public function find(string $refid): ?array {
		foreach ($this->all() as $record) {
			if (($record['refid'] ?? '') === $refid) {
				return $record;
			}
		}
		return null;
	}

	/**
	 * Insert or update the record with this refid. A null value removes that child; an array value becomes repeated children
	 * whose items are arrays of text (the revoked entries of a CRL).
	 * @param array<string,mixed> $record
	 */
	public function save(array $record): void {
		$refid = (string)($record['refid'] ?? '');
		if (preg_match('/\A[a-f0-9]{13}\z/', $refid) !== 1) {
			throw new InvalidArgumentException('A certificate record needs a 13-digit hexadecimal reference.');
		}
		$node = null;
		foreach ($this->nodes() as $candidate) {
			if ($this->read($candidate)['refid'] === $refid) {
				$node = $candidate;
			}
		}
		if ($node === null) {
			$node = $this->document->createElement($this->tag);
			$last = null;
			foreach ($this->nodes() as $existing) {
				$last = $existing;
			}
			$last?->parentNode?->insertBefore($node, $last->nextSibling);
			if ($last === null) {
				$this->document->documentElement->appendChild($node);
			}
		}
		foreach ($record as $name => $value) {
			if (!is_string($name) || preg_match('/\A[a-z][a-z0-9_]{0,31}\z/', $name) !== 1) {
				throw new InvalidArgumentException('Invalid certificate field name.');
			}
			foreach (iterator_to_array($node->childNodes) as $child) {
				if ($child instanceof DOMElement && $child->tagName === $name) {
					$node->removeChild($child);
				}
			}
			if ($value === null || $value === false) {
				continue;
			}
			foreach (is_array($value) ? $value : [$value] as $item) {
				$child = $node->appendChild($this->document->createElement($name));
				if (is_array($item)) {
					foreach ($item as $key => $text) {
						$grandchild = $child->appendChild($this->document->createElement((string)$key));
						$grandchild->appendChild($this->document->createTextNode((string)$text));
					}
				} elseif ($item !== true) {
					$child->appendChild($this->document->createTextNode((string)$item));
				}
			}
		}
	}

	public function delete(string $refid): bool {
		foreach ($this->nodes() as $node) {
			if ($this->read($node)['refid'] === $refid) {
				$node->parentNode->removeChild($node);
				return true;
			}
		}
		return false;
	}

	/** The PEM text a record keeps base64 encoded in `crt`, `prv`, `csr` or `text`; empty when the record has none. @param array<string,mixed> $record */
	public static function pem(array $record, string $field): string {
		$value = $record[$field] ?? '';
		return is_string($value) && $value !== '' ? (base64_decode($value, true) ?: '') : '';
	}

	public static function encode(string $pem): string {
		return base64_encode(trim($pem) . "
");
	}

	/** A digest of every authority, certificate and list, so a form can tell that another administrator changed any of them. */
	public static function revision(DOMDocument $document): string {
		$all = [];
		foreach (self::TAGS as $tag) {
			$all[$tag] = (new self($document, $tag))->all();
		}
		return hash('sha256', json_encode($all, JSON_THROW_ON_ERROR));
	}

	/** A reference no existing record uses: 13 lowercase hexadecimal digits as the pinned release's uniqid. */
	public static function newRefid(DOMDocument $document): string {
		$used = [];
		foreach (self::TAGS as $tag) {
			foreach ((new self($document, $tag))->all() as $record) {
				$used[$record['refid'] ?? ''] = true;
			}
		}
		do {
			$refid = substr(bin2hex(random_bytes(8)), 0, 13);
		} while (isset($used[$refid]));
		return $refid;
	}

	/** @return list<DOMElement> */
	private function nodes(): array {
		$nodes = [];
		foreach ($this->document->documentElement->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === $this->tag) {
				$nodes[] = $child;
			}
		}
		return $nodes;
	}

	/** @return array<string,mixed> */
	private function read(DOMElement $node): array {
		$record = ['refid' => ''];
		foreach ($node->childNodes as $child) {
			if (!$child instanceof DOMElement) {
				continue;
			}
			$nested = false;
			$item = [];
			foreach ($child->childNodes as $grandchild) {
				if ($grandchild instanceof DOMElement) {
					$nested = true;
					$item[$grandchild->tagName] = $grandchild->textContent;
				}
			}
			if ($nested) {
				$record[$child->tagName][] = $item;
			} else {
				$record[$child->tagName] = trim($child->textContent);
			}
		}
		return $record;
	}
}
