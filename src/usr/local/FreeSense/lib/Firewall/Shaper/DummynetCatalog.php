<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper;

/**
 * The dummynet queue management algorithms and schedulers of the 1.2 limiter pages, with their parameters, the dnctl words
 * that set them and which switches they offer. Defaults are the values FreeBSD ships (1.2 read them from sysctl).
 */
final class DummynetCatalog {
	/** Switches of an algorithm, each a 1.2 element holding `on`. */
	public const array SWITCHES = ['ecn', 'pie_onoff', 'pie_capdrop', 'pie_qdelay', 'pie_pderand'];
	private const array PIE_SWITCHES = ['ecn', 'pie_onoff', 'pie_capdrop', 'pie_qdelay', 'pie_pderand'];
	private const array PIE = ['target' => '15', 'tupdate' => '15', 'alpha' => '0.125', 'beta' => '1.25', 'max_burst' => '150', 'max_ecnth' => '0.1'];
	private const array RED = ['w_q' => '1', 'min_th' => '0', 'max_th' => '1', 'max_p' => '1'];
	private const array FLOWS = ['quantum' => '1514', 'limit' => '10240', 'flows' => '1024'];

	/** @return array<string,array{label:string,parameters:array<string,string>,format:string,switches:list<string>}> */
	public static function queueManagement(): array {
		return [
			'droptail' => ['label' => 'Tail Drop', 'parameters' => [], 'format' => 'droptail', 'switches' => []],
			'codel' => ['label' => 'CoDel', 'parameters' => ['target' => '5', 'interval' => '100'], 'format' => 'codel target %sms interval %sms',
				'switches' => ['ecn']],
			'pie' => ['label' => 'PIE', 'parameters' => self::PIE, 'format' => 'pie target %sms tupdate %sms alpha %s beta %s max_burst %sms max_ecnth %s',
				'switches' => self::PIE_SWITCHES],
			'red' => ['label' => 'Random Early Detection (RED)', 'parameters' => self::RED, 'format' => 'red %s/%s/%s/%s', 'switches' => ['ecn']],
			'gred' => ['label' => 'Gentle Random Early Detection (GRED)', 'parameters' => self::RED, 'format' => 'gred %s/%s/%s/%s', 'switches' => ['ecn']],
		];
	}

	/** @return array<string,array{label:string,parameters:array<string,string>,format:string,switches:list<string>}> */
	public static function schedulers(): array {
		$plain = static fn(string $type, string $label): array => ['label' => $label, 'parameters' => [], 'format' => "type $type", 'switches' => []];
		return [
			'wf2q+' => $plain('wf2q+', 'Worst-case Weighted fair Queueing (default)'),
			'fifo' => $plain('fifo', 'FIFO'),
			'qfq' => $plain('qfq', 'Quick Fair Queueing'),
			'rr' => $plain('rr', 'Round Robin'),
			'prio' => $plain('prio', 'PRIO'),
			'fq_codel' => ['label' => 'FQ_CODEL', 'parameters' => ['target' => '5', 'interval' => '100'] + self::FLOWS,
				'format' => 'type fq_codel target %sms interval %sms quantum %s limit %s flows %s', 'switches' => ['ecn']],
			'fq_pie' => ['label' => 'FQ_PIE', 'parameters' => self::PIE + self::FLOWS,
				'format' => 'type fq_pie target %sms tupdate %sms alpha %s beta %s max_burst %sms max_ecnth %s quantum %s limit %s flows %s',
				'switches' => self::PIE_SWITCHES],
		];
	}

	/** The element name of one algorithm parameter in config.xml, as 1.2 writes it. */
	public static function element(string $algorithm, string $parameter): string {
		return 'param_' . $algorithm . '_' . $parameter;
	}

	/** @return list<string> every parameter element of both lists */
	public static function elements(): array {
		$names = [];
		foreach (self::queueManagement() + self::schedulers() as $algorithm => $entry) {
			foreach (array_keys($entry['parameters']) as $parameter) {
				$names[self::element((string)$algorithm, $parameter)] = true;
			}
		}
		return array_map(strval(...), array_keys($names));
	}
}
