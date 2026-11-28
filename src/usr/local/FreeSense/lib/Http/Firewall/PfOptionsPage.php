<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\PfOptions\PfOptions;
use FreeSense\Firewall\PfOptions\PfOptionsConfig;
use FreeSense\Firewall\PfOptions\StateTimeout;
use FreeSense\System\Native\PfFacts;
use FreeSense\System\Native\SystemFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/* Read operation of System > Advanced > Firewall & NAT: the saved options, their revision and the defaults to show while a field is empty. */
final readonly class PfOptionsPage implements PageReader {
	private PfFacts $pf;
	private SystemFacts $system;

	public function __construct(?PfFacts $pf = null, ?SystemFacts $system = null) {
		$native = new SystemInfo();
		$this->pf = $pf ?? $native;
		$this->system = $system ?? $native;
	}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return new ManagementResponse(200, ['data' => PfOptionsConfig::draft($document) + ['defaults' => $this->defaults()]]);
	}

	/**
	 * What the packet filter uses while a field is empty. The running kernel is asked first, the documented packet filter
	 * defaults and the memory based state limit fill in when it cannot answer.
	 * @return array<string,string>
	 */
	public function defaults(): array {
		$defaults = [];
		foreach (StateTimeout::cases() as $timeout) {
			$defaults[$timeout->element()] = (string)$timeout->packetFilterDefault();
		}
		$defaults += ['adaptivestart' => '', 'adaptiveend' => '', 'maximumtableentries' => '200000', 'maximumfrags' => '5000', 'maximumstates' => '25600'];
		try {
			$defaults['maximumstates'] = (string)PfOptions::defaultMaximumStates($this->system->memory()['physical']);
		} catch (RuntimeException) {
			// The static value above stays.
		}
		$states = (int)$defaults['maximumstates'];
		$defaults['adaptivestart'] = (string)intdiv($states * 6, 10);
		$defaults['adaptiveend'] = (string)intdiv($states * 12, 10);
		try {
			foreach ($this->pf->pfTimeouts() as $row) {
				foreach (StateTimeout::cases() as $timeout) {
					if ($row['name'] === $timeout->native() && $row['unit'] === 'seconds') {
						$defaults[$timeout->element()] = (string)$row['value'];
					}
				}
			}
			foreach ($this->pf->pfLimits() as $row) {
				$field = ['table-entries' => 'maximumtableentries', 'frags' => 'maximumfrags'][$row['name']] ?? null;
				if ($field !== null) {
					$defaults[$field] = (string)$row['limit'];
				}
			}
		} catch (RuntimeException) {
			// The documented defaults stay.
		}
		return $defaults;
	}
}
