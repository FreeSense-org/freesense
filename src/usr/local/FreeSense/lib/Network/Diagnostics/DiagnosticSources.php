<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Diagnostics;

use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use DOMDocument;

final readonly class DiagnosticSources {
	public const array FIELD = ['type'=>'string','format'=>'printableLine','maxBytes'=>80,'required'=>false,'label'=>'Source address'];
	public function __construct(private SnapshotCollector $collector = new SnapshotCollector()) {}

	public function choices(DOMDocument $document): object {
		$sources = [];
		foreach ($this->bindings($document) as $family=>$entries) {
			$sources[$family] = (object)array_map(static fn(array $binding): string => $binding['label'],$entries);
		}
		return (object)$sources;
	}

	public function bindings(DOMDocument $document, bool $includeLoopback = false): array {
		$interfaces = InterfaceBinding::selectableBindings($document);
		$assignments = array_map(static fn(InterfaceBinding $binding): string => $binding->device,$interfaces);
		if ($includeLoopback) $assignments['lo0'] = 'lo0';
		$result = ['ipv4'=>[],'ipv6'=>[]];
		if (!$assignments) return $result;
		$snapshot = $this->collector->collect()->devices;
		foreach ($assignments as $role=>$device) {
			$observed = $snapshot[$device] ?? [];
			if (!in_array('UP',$observed['flags'] ?? [],true)) continue;
			if ($role === 'lo0' && !in_array('LOOPBACK',$observed['flags'],true)) continue;
			foreach (['inet'=>'ipv4','inet6'=>'ipv6'] as $native=>$family) {
				$primary = $includeLoopback && isset($interfaces[$role]) ? IpLiteral::parse($interfaces[$role]->field($native === 'inet' ? 'ipaddr' : 'ipaddrv6') ?? '')?->selector() : null;
				foreach ($observed[$native] ?? [] as $entry) {
					if (count($result[$family]) >= 256 || array_intersect($entry['flags'] ?? [],['tentative','duplicated','detached','deprecated'])) continue;
					$literal = IpLiteral::parse($entry['address']);
					if ($literal === null) continue;
					$address = $literal->selector();
					if ($role === 'lo0' && !in_array($address,['127.0.0.1','::1'],true)) continue;
					if ($family === 'ipv6' && $literal->overlaps(IpLiteral::parse('fe80::/10'))) $address .= '%'.$device;
					$id = $role.'/'.$address;
					$result[$family][$id] = ['address'=>$address,'device'=>$device,'label'=>strtoupper($role).' ('.$address.')'];
					if ($primary === $address) $result[$family][$id]['primary'] = true;
				}
			}
		}
		return $result;
	}
}
