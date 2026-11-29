<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Packages;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Validation\InvalidField;

/**
 * The custom repositories in the configuration, in the elements of the pinned release: `packagerepos/pkgrepo` (id, name, descr,
 * url, signature_type, keydata, enable, ack_unsigned) in priority order and `packagerepos/freebsd`. The key is stored as
 * `keydata` because `key` is a list tag in the pinned configuration parser. Children this class does not know are kept.
 */
final class PackageRepositories {
	public function __construct(private readonly DOMDocument $document) {}

	/** @return list<PackageRepository> */
	public function all(): array {
		$list = [];
		foreach ($this->nodes() as $node) {
			$field = static fn(string $name): string => XmlFields::optionalText($node, $name) ?? '';
			$id = $field('id');
			if (preg_match('/\A[a-f0-9]{12}\z/D', $id) !== 1 || !PackageRepository::nameValid($field('name'))) {
				continue;
			}
			$list[] = new PackageRepository($id, $field('name'), $field('descr'), $field('url'), $field('signature_type'), $field('keydata'),
				XmlFields::optionalText($node, 'enable') !== null, XmlFields::optionalText($node, 'ack_unsigned') !== null);
		}
		return $list;
	}

	public function find(string $id): ?PackageRepository {
		foreach ($this->all() as $repo) {
			if ($repo->id === $id) {
				return $repo;
			}
		}
		return null;
	}

	public function freebsdEnabled(): bool {
		$root = $this->root(false);
		return $root !== null && XmlFields::child($root, 'freebsd') !== null;
	}

	/** A digest of the repository configuration, so a form can tell that another administrator changed it. */
	public function revision(): string {
		return hash('sha256', json_encode([$this->all(), $this->freebsdEnabled()], JSON_THROW_ON_ERROR));
	}

	/**
	 * Add ($id empty) or change a repository from validated form values.
	 * @param array<string,mixed> $input
	 * @throws InvalidField|DomainException
	 */
	public function save(array $input, string $id = ''): PackageRepository {
		$all = $this->all();
		$existing = null;
		$others = [];
		foreach ($all as $repo) {
			if ($id !== '' && $repo->id === $id) {
				$existing = $repo;
			} else {
				$others[] = $repo;
			}
		}
		if ($id !== '' && $existing === null) {
			throw new DomainException('That repository does not exist.');
		}
		$entry = PackageRepository::fromInput($input, $others, $id !== '' ? $id : bin2hex(random_bytes(6)), $existing);
		$all = $existing === null ? [...$all, $entry] : array_map(static fn(PackageRepository $repo): PackageRepository => $repo->id === $id ? $entry : $repo, $all);
		$this->store($all);
		return $entry;
	}

	/**
	 * Add a repository from a saved configuration, under the same rules as the form. `keydata` is the stored form of the key;
	 * the identifier is kept when it is one of ours and unused.
	 * @param array<string,mixed> $stored
	 * @throws InvalidField
	 */
	public function import(array $stored, string $id): PackageRepository {
		$others = $this->all();
		if (preg_match('/\A[a-f0-9]{12}\z/D', $id) !== 1 || $this->find($id) !== null) {
			$id = substr(hash('sha256', 'freesense-package-repository|' . count($others) . '|' . (string)($stored['name'] ?? '')), 0, 12);
		}
		$key = (string)($stored['keydata'] ?? '');
		// A stored public key is the body of the PEM block the form takes.
		if (($stored['signature_type'] ?? '') === 'pubkey' && $key !== '' && !str_contains($key, '-----')) {
			$key = PackageRepository::publicKeyPem($key);
		}
		$entry = PackageRepository::fromInput(['key' => $key] + $stored, $others, $id);
		$this->store([...$others, $entry]);
		return $entry;
	}

	public function delete(string $id): PackageRepository {
		$found = $this->find($id) ?? throw new DomainException('That repository does not exist.');
		$this->store(array_values(array_filter($this->all(), static fn(PackageRepository $repo): bool => $repo->id !== $id)));
		return $found;
	}

	public function toggle(string $id): PackageRepository {
		$found = $this->find($id) ?? throw new DomainException('That repository does not exist.');
		$changed = new PackageRepository($found->id, $found->name, $found->descr, $found->url, $found->signatureType, $found->key, !$found->enable, $found->ackUnsigned);
		$this->store(array_map(static fn(PackageRepository $repo): PackageRepository => $repo->id === $id ? $changed : $repo, $this->all()));
		return $changed;
	}

	/** Move a repository towards a higher priority ('up') or a lower one ('down'). */
	public function move(string $id, string $direction): void {
		$all = $this->all();
		foreach ($all as $index => $repo) {
			if ($repo->id !== $id) {
				continue;
			}
			$other = $direction === 'up' ? $index - 1 : $index + 1;
			if (!in_array($direction, ['up', 'down'], true) || !isset($all[$other])) {
				throw new DomainException('The repository cannot move further.');
			}
			[$all[$index], $all[$other]] = [$all[$other], $all[$index]];
			$this->store($all);
			return;
		}
		throw new DomainException('That repository does not exist.');
	}

	public function setFreebsd(bool $enable): void {
		$root = $this->root(true);
		$node = XmlFields::child($root, 'freebsd');
		if ($enable && $node === null) {
			$root->appendChild($this->document->createElement('freebsd'));
		} elseif (!$enable && $node !== null) {
			$root->removeChild($node);
		}
	}

	/** @param list<PackageRepository> $repos */
	private function store(array $repos): void {
		$root = $this->root(true);
		foreach ($this->nodes() as $node) {
			$root->removeChild($node);
		}
		foreach ($repos as $repo) {
			$node = $root->appendChild($this->document->createElement('pkgrepo'));
			$values = ['id' => $repo->id, 'name' => $repo->name, 'descr' => $repo->descr, 'url' => $repo->url, 'signature_type' => $repo->signatureType, 'keydata' => $repo->key];
			foreach ($values as $name => $value) {
				$node->appendChild($this->document->createElement($name))->appendChild($this->document->createTextNode($value));
			}
			foreach (['enable' => $repo->enable, 'ack_unsigned' => $repo->ackUnsigned] as $name => $on) {
				if ($on) {
					$node->appendChild($this->document->createElement($name));
				}
			}
		}
	}

	/** @return list<DOMElement> */
	private function nodes(): array {
		$root = $this->root(false);
		$nodes = [];
		foreach ($root?->childNodes ?? [] as $child) {
			if ($child instanceof DOMElement && $child->tagName === 'pkgrepo') {
				$nodes[] = $child;
			}
		}
		return $nodes;
	}

	private function root(bool $create): ?DOMElement {
		$root = XmlFields::child($this->document->documentElement, 'packagerepos');
		if ($root === null && $create) {
			$root = $this->document->documentElement->appendChild($this->document->createElement('packagerepos'));
		}
		return $root;
	}
}
