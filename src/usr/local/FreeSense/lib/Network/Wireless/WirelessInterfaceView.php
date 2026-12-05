<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Wireless;

use Closure;
use DOMDocument;
use DOMElement;
use FreeSense\Network\Devices\DeviceCatalog;
use FreeSense\Network\Devices\WirelessKind;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\System\CommandOutput;
use Throwable;

/**
 * What the per-interface page needs for the wireless sections of an interface: the saved values without secrets, what the radio
 * can do now (standards, channels, HT widths, antenna and distance tuning), the regulatory lists and the certificates the EAP
 * client may use. Reading the radio needs the clone to exist; without it the page offers the pinned defaults only.
 */
final readonly class WirelessInterfaceView {
	/** @var Closure(list<string>): CommandOutput */
	private Closure $command;

	/** @param ?Closure(list<string>): CommandOutput $command */
	public function __construct(?Closure $command = null, private ?string $regulatoryFile = null) {
		$this->command = $command ?? static fn(array $argv): CommandOutput => CommandOutput::read($argv, 1048576);
	}

	/** @return ?array<string,mixed> null for an interface that is not wireless */
	public function read(DOMDocument $doc, DOMElement $interface, string $device): ?array {
		if (!WirelessSettings::isWireless($doc, $interface)) {
			return null;
		}
		$radio = WirelessSettings::radioOf($device);
		$capabilities = $this->capabilities($device, $radio);
		$regulatory = RegulatoryCatalog::read($this->regulatoryFile ?? RegulatoryCatalog::FILE);
		$list = static function (string $tag) use ($doc): array {
			return array_map(static fn(array $record): array => [(string)$record['refid'], (string)($record['descr'] ?? $record['refid'])], (new PkiSection($doc, $tag))->all());
		};
		return ['device' => $device, 'radio' => $radio, 'values' => WirelessSettings::read($doc, $interface), 'capabilities' => $capabilities,
			'regulatory' => $regulatory === null ? null : ['domains' => $regulatory['domains'], 'countries' => array_map(static fn(array $country): string => $country['name'], $regulatory['countries'])],
			'authorities' => $list('ca'), 'certificates' => $list('cert'), 'revision' => self::revision($doc, $interface)];
	}

	/** Changes whenever the wireless settings, the clone of the interface or the persisted common settings change. */
	public static function revision(DOMDocument $doc, DOMElement $interface): string {
		$wireless = WirelessSettings::child($interface, 'wireless');
		$radio = WirelessSettings::radioOf(WirelessSettings::deviceOf($interface));
		$persisted = (new \DOMXPath($doc))->query('/freesense/wireless/interfaces/' . (preg_match('/\A[a-z][a-z0-9_]{0,31}\z/', $radio) === 1 ? $radio : 'none'))->item(0);
		return hash('sha256', json_encode(['freesense-wireless-v1', $interface->tagName, WirelessSettings::deviceOf($interface),
			$wireless === null ? '' : $doc->saveXML($wireless), $persisted === null ? '' : $doc->saveXML($persisted),
			DeviceCatalog::records($doc, new WirelessKind())], JSON_THROW_ON_ERROR));
	}

	/** @return array{present:bool,standards:list<string>,modes:array<string,list<string>>,channels:array<string,string>,widths:array<string,array<string,list<string>>>,widthChoices:list<string>,antennas:array<string,bool>,distance:bool} */
	public function capabilities(string $device, string $radio): array {
		$none = ['present' => false, 'standards' => [], 'modes' => [], 'channels' => [], 'widths' => [], 'widthChoices' => [],
			'antennas' => ['diversity' => false, 'txantenna' => false, 'rxantenna' => false], 'distance' => false];
		try {
			$channels = ($this->command)(['/sbin/ifconfig', '-v', $device, 'list', 'chan']);
		} catch (Throwable) {
			return $none;
		}
		if ($channels->exitCode !== 0) {
			return $none;
		}
		$parsed = RadioCapabilities::parse($channels->stdout);
		$prefix = WirelessCommands::sysctlPrefix($radio);
		$has = function (string $name) use ($prefix): bool {
			try {
				return $prefix !== null && ($this->command)(['/sbin/sysctl', '-N', "$prefix.$name"])->exitCode === 0;
			} catch (Throwable) {
				return false;
			}
		};
		return ['present' => true, ...$parsed, 'widthChoices' => RadioCapabilities::widthChoices($parsed),
			'antennas' => ['diversity' => $has('diversity'), 'txantenna' => $has('txantenna'), 'rxantenna' => $has('rxantenna')],
			'distance' => $has('slottime') && $has('acktimeout') && $has('ctstimeout')];
	}
}
