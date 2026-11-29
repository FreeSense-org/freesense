<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\SetupGuide;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use RuntimeException;

/**
 * Confirm or roll back a changed management address. Finishing the guide with a new LAN address keeps the previous network
 * sections. After the restart a timer starts; unless an administrator signs in at the new address and keeps the settings, the
 * previous network sections come back and the firewall restarts. Nobody is locked out by a typing mistake.
 */
final readonly class ManagementAddressGuard {
	public const string FILE = 'setup-guide-guard.json';
	public const int MINUTES = 15;
	/** A change of these by anyone else drops the guard. Boot itself may touch others, such as the default firewall rules. */
	private const array WATCHED = ['interfaces', 'dhcpd', 'ppps'];

	public function __construct(private string $directory) {}

	/**
	 * @param list<string> $names top-level configuration sections
	 * @return array<string,?string> each section of a document as XML, null when absent
	 */
	public static function sections(DOMDocument $doc, array $names): array {
		$sections = [];
		foreach ($names as $name) {
			$node = (new DOMXPath($doc))->query('/freesense/' . $name)->item(0);
			$sections[$name] = $node === null ? null : (string)$doc->saveXML($node);
		}
		return $sections;
	}

	/** @return ?array{previous:array<string,?string>,written:string,oldUrl:?string,newUrl:?string,deadline:?int} */
	public function read(): ?array {
		$path = $this->directory . '/' . self::FILE;
		if (!is_file($path) || is_link($path)) {
			return null;
		}
		$record = json_decode((string)file_get_contents($path), true);
		return is_array($record) && is_array($record['previous'] ?? null) && is_string($record['written'] ?? null) ? $record : null;
	}

	/** Keep what was running before. A change that was never restarted into keeps the older, running version. */
	public function record(array $previous, DOMDocument $written, ?string $oldUrl, ?string $newUrl): void {
		$waiting = $this->read();
		if ($waiting !== null && $waiting['deadline'] === null) {
			$previous = $waiting['previous'];
			$oldUrl = $waiting['oldUrl'];
		}
		$this->write(['previous' => $previous, 'written' => self::digest($written, $previous), 'oldUrl' => $oldUrl, 'newUrl' => $newUrl, 'deadline' => null]);
	}

	/** Start the clock, once the appliance runs the new settings. False when there is nothing left to guard. */
	public function arm(DOMDocument $current, int $now): bool {
		$record = $this->read();
		if ($record === null) {
			return false;
		}
		// Another page or the console changed the network since: that change is the operator's, not the guide's to undo.
		if (!hash_equals($record['written'], self::digest($current, $record['previous']))) {
			$this->discard();
			return false;
		}
		$this->write(['deadline' => $now + self::MINUTES * 60] + $record);
		return true;
	}

	/** Keep the new settings. Only possible after the restart, which proves the new address was used. */
	public function confirm(): void {
		$record = $this->read();
		if ($record === null) {
			throw new DomainException('There is no address change waiting for confirmation.');
		}
		if ($record['deadline'] === null) {
			throw new DomainException('Restart the firewall first, then confirm from the new address.');
		}
		$this->discard();
	}

	public function discard(): void {
		$path = $this->directory . '/' . self::FILE;
		if (is_file($path) && !unlink($path)) {
			throw new RuntimeException('The pending address change could not be removed.');
		}
	}

	/** Put the previous network sections back under the configuration lock. False when there is nothing to restore. */
	public function restore(ConfigurationStore $store): bool {
		return $store->editDocument(function (DOMDocument $doc): bool {
			$record = $this->read();
			if ($record === null || !hash_equals($record['written'], self::digest($doc, $record['previous']))) {
				return false;
			}
			foreach (array_keys($record['previous']) as $name) {
				$current = (new DOMXPath($doc))->query('/freesense/' . $name)->item(0);
				$xml = $record['previous'][$name];
				if ($xml === null) {
					$current?->parentNode->removeChild($current);
					continue;
				}
				$source = ConfigurationDocument::parse('<freesense format="' . ConfigurationDocument::FORMAT . '">' . $xml . '</freesense>');
				$node = $source->documentElement->firstChild;
				if (!$node instanceof DOMElement || $node->tagName !== $name) {
					throw new RuntimeException('The previous network settings cannot be read.');
				}
				$copy = $doc->importNode($node, true);
				$current === null ? $doc->documentElement->appendChild($copy) : $current->parentNode->replaceChild($copy, $current);
			}
			return true;
		}, function (DOMDocument $doc, bool $restored): bool {
			$this->discard();
			return $restored;
		});
	}

	private static function digest(DOMDocument $doc, array $previous): string {
		return hash('sha256', json_encode(self::sections($doc, array_values(array_intersect(self::WATCHED, array_keys($previous)))), JSON_THROW_ON_ERROR));
	}

	private function write(array $record): void {
		PrivateFile::replace($this->directory . '/' . self::FILE, json_encode($record, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES) . "\n");
	}
}
