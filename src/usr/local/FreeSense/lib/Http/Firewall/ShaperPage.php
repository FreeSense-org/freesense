<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use DOMXPath;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Schedules\Schedules;
use FreeSense\Firewall\Shaper\AltqCapability;
use FreeSense\Firewall\Shaper\AltqCompiler;
use FreeSense\Firewall\Shaper\AltqShaper;
use FreeSense\Firewall\Shaper\DummynetCatalog;
use FreeSense\Firewall\Shaper\Limiter;
use FreeSense\Firewall\Shaper\ShaperDocument;
use FreeSense\Firewall\Shaper\Wizard\Applications;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\Network\Interfaces\InterfaceBinding;
use InvalidArgumentException;

/** Read operation of the Traffic Shaper tabs: the saved queues and limiters with what the editors offer. */
final readonly class ShaperPage implements PageReader {
	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		try {
			$shapers = ShaperDocument::shapers($document);
			$data = ['revision' => ShaperDocument::revision($document)];
			if (str_ends_with($path, LimiterForm::PAGE)) {
				$data += ['limiters' => array_values(array_map(static fn(Limiter $pipe): array => $pipe->record(), ShaperDocument::limiters($document))),
					'queueManagement' => DummynetCatalog::queueManagement(), 'schedulers' => DummynetCatalog::schedulers(),
					'schedules' => array_map(strval(...), array_keys(Schedules::entries($document)))];
				return new ManagementResponse(200, ['data' => $data]);
			}
			$data['interfaces'] = self::interfaces($document, $shapers);
			if (str_ends_with($path, ShaperWizardForm::PAGE)) {
				$data['applications'] = ['voip' => array_keys(Applications::VOIP),
					'p2p' => self::labels(Applications::P2P), 'games' => self::labels(Applications::GAMES), 'others' => self::labels(Applications::OTHERS)];
			}
			return new ManagementResponse(200, ['data' => $data]);
		} catch (InvalidArgumentException $error) {
			return ManagementResponse::error(409, 'invalid_configuration', $error->getMessage());
		}
	}

	/**
	 * Every assigned interface with its shaper, whether ALTQ can shape it, and why a saved shaper is not loaded.
	 * @param array<string,AltqShaper> $shapers
	 */
	private static function interfaces(DOMDocument $document, array $shapers): array {
		$skipped = [];
		try {
			$skipped = AltqCompiler::compile($document, $shapers)->skipped();
		} catch (InvalidArgumentException) {
			// An invalid tree is reported by its own editor and by Apply Changes.
		}
		$hypervisor = AltqCapability::hypervisorAltq($document);
		$xpath = new DOMXPath($document);
		$roles = array_unique([...array_map(strval(...), array_keys(InterfaceBinding::selectableBindings($document))),
			...array_map(strval(...), array_keys($shapers))]);
		$result = [];
		foreach ($roles as $role) {
			$node = static fn(string $name): string => trim($xpath->evaluate("string(/*/interfaces/$role/$name)"));
			$device = AltqCapability::device($document, $role);
			$shaper = $shapers[$role] ?? null;
			$result[] = ['role' => $role, 'name' => $node('descr') !== '' ? $node('descr') : strtoupper($role), 'device' => $device,
				'capable' => $device !== null && AltqCapability::capable($device, $hypervisor),
				// 1.2 counts an interface with a gateway, or a dynamic address, as a WAN.
				'wan' => $role === 'wan' || $node('gateway') !== '' || $node('upstream4') !== '' || $node('upstream6') !== ''
					|| in_array($node('ipaddr'), ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'], true) || in_array($node('ipaddrv6'), ['dhcp6', 'slaac', '6rd', '6to4'], true),
				'shaper' => $shaper?->root->record(), 'skipped' => $skipped[$role] ?? null];
		}
		return $result;
	}

	/** @return array<string,array<string,string>> section => key => label */
	private static function labels(array $sections): array {
		return array_map(static fn(array $apps): array => array_map(static fn(array $app): string => $app[0], $apps), $sections);
	}
}
