<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Backup;

use Closure;
use DOMDocument;
use DOMXPath;
use FreeSense\Auth\Accounts\AccountService;
use FreeSense\Auth\Accounts\ConfigurationReplacement;
use FreeSense\Config\ConfigLineage;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\Import\ImportedConfiguration;
use FreeSense\Config\Import\NativeValidation;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use InvalidArgumentException;
use Throwable;

/**
 * Restore a whole 2.0 backup or one area of it. Everything is validated before anything is written: the native owners
 * must accept the result, the appliance must stay manageable with an administrator who can sign in, and the LAN port must
 * exist. The settings take effect at the next start, which builds the firewall from the restored rules.
 */
final readonly class ConfigurationRestore {
	/** Device names that 2.0 creates itself, so they need not exist yet. */
	private const string VIRTUAL = '/\A(?:bridge|lagg|gif|gre|vxlan|wlan|vlan|qinq|ppp|pppoe|pptp|l2tp|ovpn[cs]|tun_wg|wg|ipsec)[0-9]|\./';

	/** @param ?Closure(): list<string> $ports the network ports of this system */
	public function __construct(private ConfigurationStore $store, private ?ConfigurationReplacement $replacement = null,
		private BackupExtraData $data = new BackupExtraData(), private ?Closure $ports = null) {}

	/**
	 * @param string $xml the opened backup (BackupFile)
	 * @param ?Closure(DOMDocument): void $authorize checked again under the writer lock
	 * @return list<string> warnings
	 * @throws InvalidArgumentException with the reason nothing was changed
	 */
	public function restore(string $xml, ?BackupArea $area, ?Closure $authorize = null): array {
		[$backup, $files] = self::read($xml);
		if ($area !== null && $area->extraData() !== null) {
			$files = array_filter($files, static fn(string $name): bool => BackupExtraData::group($name) === $area->extraData(), ARRAY_FILTER_USE_KEY);
		} elseif ($area !== null) {
			$files = [];
		}
		$warnings = [];
		$replaced = ($this->replacement ?? ConfigurationReplacement::standard($this->store))->replace(
			function (string $current) use ($backup, $area, $authorize, &$warnings): string {
				$before = $current === '' ? null : self::parsed($current);
				if ($authorize !== null && $before !== null) {
					$authorize($before);
				}
				$next = self::merge($before, $backup, $area);
				$warnings = $this->validate($next, $before);
				return (string)$next->saveXML();
			},
			fn() => ImportedConfiguration::requestRebuild($this->store->directory));
		return [...$warnings, ...$replaced, ...$this->data->restore($files)];
	}

	/** @return array{0: DOMDocument, 1: array<string,string>} the configuration of a backup and its data files */
	public static function read(string $xml): array {
		try {
			$document = ConfigurationDocument::parse($xml);
		} catch (InvalidArgumentException $error) {
			$lineage = ConfigLineage::detect($xml);
			throw new InvalidArgumentException($lineage['usable']
				? 'This is a FreeSense 1.2 configuration. Restore it on Diagnostics > Backup & Restore > Import 1.2.' : $error->getMessage());
		}
		$files = [];
		foreach (BackupBuilder::children($document->documentElement, [BackupBuilder::DATA]) as $data) {
			foreach (BackupBuilder::children($data, ['file']) as $file) {
				$name = $file->getAttribute('name');
				BackupExtraData::group($name);
				$packed = base64_decode(trim($file->textContent), true);
				$contents = $packed === false ? false : @gzdecode($packed, BackupExtraData::MAX_FILE_BYTES);
				if ($contents === false || isset($files[$name])) {
					throw new InvalidArgumentException('The backup data is damaged.');
				}
				$files[$name] = $contents;
			}
			$data->remove();
		}
		return [$document, $files];
	}

	/** The configuration that the restore would save. */
	public static function merge(?DOMDocument $current, DOMDocument $backup, ?BackupArea $area): DOMDocument {
		$marked = $backup->documentElement->getAttribute('area');
		if ($area === null) {
			if ($marked !== '') {
				throw new InvalidArgumentException('The file holds one area only. Choose that area under Restore area.');
			}
			return $backup;
		}
		if ($marked !== '' && $marked !== $area->value) {
			throw new InvalidArgumentException('The file holds a different area than the one chosen.');
		}
		$restored = BackupBuilder::children($backup->documentElement, $area->sections());
		if ($restored === []) {
			throw new InvalidArgumentException('An area to restore was selected but the file does not contain it.');
		}
		if ($current === null) {
			throw new InvalidArgumentException('There is no usable configuration to restore an area into. Restore everything.');
		}
		$next = ConfigurationDocument::parse((string)$current->saveXML());
		$root = $next->documentElement;
		$anchor = null;
		foreach (BackupBuilder::children($root, $area->sections()) as $node) {
			$anchor = $node->nextSibling;
			$node->remove();
		}
		foreach ($restored as $node) {
			$root->insertBefore($next->importNode($node, true), $anchor !== null && $anchor->parentNode === $root ? $anchor : null);
		}
		return $next;
	}

	/** @return list<string> warnings */
	private function validate(DOMDocument $next, ?DOMDocument $current): array {
		if (!AccountService::hasAdministrator($next, time())) {
			throw new InvalidArgumentException('The backup has no enabled administrator with a password, so nobody could sign in. Nothing was changed.');
		}
		// A problem the running configuration already has is not a reason to refuse; a new one is.
		foreach (['managementError' => 'The appliance could not be managed. ', 'error' => 'The restored settings are not usable. '] as $check => $prefix) {
			$problem = NativeValidation::$check($next);
			if ($problem !== null && ($current === null || NativeValidation::$check($current) === null)) {
				throw new InvalidArgumentException($prefix . $problem . ' Nothing was changed.');
			}
		}
		return [...$this->devices($next), ...self::packages($next)];
	}

	/** A restore never leaves the LAN, and so the management interface, on a port this system does not have. */
	private function devices(DOMDocument $next): array {
		$ports = ($this->ports ?? static fn(): array => array_keys((new SnapshotCollector())->collect()->devices))();
		$path = new DOMXPath($next);
		$warnings = [];
		foreach ($path->query('/freesense/interfaces/*[enable]') as $interface) {
			$device = trim((string)$path->evaluate('string(if)', $interface));
			if ($device === '' || preg_match(self::VIRTUAL, $device) === 1 || in_array($device, $ports, true)) {
				continue;
			}
			if ($interface->nodeName === 'lan') {
				throw new InvalidArgumentException("The backup uses $device for the LAN, which this system does not have. Nothing was changed.");
			}
			$warnings[] = strtoupper($interface->nodeName) . " uses the port $device, which this system does not have. Check Interfaces > Assignments.";
		}
		return $warnings;
	}

	/** @return list<string> */
	private static function packages(DOMDocument $next): array {
		$names = [];
		foreach ((new DOMXPath($next))->query('/freesense/installedpackages/package/name') as $name) {
			$names[] = trim($name->textContent);
		}
		return $names === [] ? [] : ['Package settings are restored, but packages are not installed. Check these in System > Package Manager: '
			. implode(', ', array_slice($names, 0, 50)) . '.'];
	}

	private static function parsed(string $xml): ?DOMDocument {
		try {
			return ConfigurationDocument::parse($xml);
		} catch (Throwable) {
			return null;
		}
	}
}
