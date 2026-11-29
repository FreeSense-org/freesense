<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Shaper\DummynetCatalog;
use FreeSense\Firewall\Shaper\Limiter;
use FreeSense\Firewall\Shaper\ShaperEditor;
use FreeSense\Firewall\Shaper\ShaperReferences;
use FreeSense\Firewall\Shaper\ShaperUnits;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;

/** Firewall > Traffic Shaper > Limiters: save or delete a limiter or one of its queues. Apply Changes loads them. */
enum LimiterForm: string implements SystemCommand {
	case SaveLimiter = 'saveLimiter';
	case RemoveLimiter = 'removeLimiter';
	case ResetLimiters = 'resetLimiters';

	public const string PAGE = '/firewall/shaper/limiters';

	public function path(): string {
		return '/api/v1' . self::PAGE . match ($this) { self::SaveLimiter => '/save', self::RemoveLimiter => '/remove', self::ResetLimiters => '/reset' };
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditLimiters;
	}

	public function schema(?DOMDocument $document = null): array {
		$text = static fn(string $label, int $max = 63, bool $required = false): array
			=> ['type' => 'string', 'required' => $required, 'maxBytes' => $max, 'label' => $label];
		$switch = static fn(string $label): array => ['type' => 'boolean', 'required' => false, 'label' => $label];
		$choice = static fn(string $label, array $choices, bool $required = false): array
			=> ['type' => 'enum', 'required' => $required, 'choices' => $choices, 'label' => $label];
		$records = static fn(string $label, int $max, array $fields): array => ['type' => 'list', 'required' => false, 'label' => $label,
			'minItems' => 0, 'maxItems' => $max, 'items' => ['type' => 'record', 'fields' => $fields]];
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		$fields += match ($this) {
			self::SaveLimiter => ['parent' => $text('Limiter'), 'original' => $text('Saved limiter'), 'enabled' => $switch('Enable'),
				'newname' => $text('Name', 63, true),
				'bandwidth' => $records('Bandwidth', Limiter::MAX_BANDWIDTHS, ['bw' => $text('Bandwidth', 9, true),
					'burst' => $text('Burst', 9), 'bwscale' => $choice('Unit', ShaperUnits::absolute(), true), 'bwsched' => $text('Schedule', 31)]),
				'mask' => $choice('Mask', Limiter::MASKS), 'maskbits' => $text('IPv4 mask bits', 3), 'maskbitsv6' => $text('IPv6 mask bits', 3),
				'description' => $text('Description', 255), 'aqm' => $choice('Queue Management Algorithm', array_keys(DummynetCatalog::queueManagement())),
				'sched' => $choice('Scheduler', array_keys(DummynetCatalog::schedulers())), 'qlimit' => $text('Queue length', 9),
				'ecn' => $switch('ECN'), 'pie_onoff' => $switch('ONOFF'), 'pie_capdrop' => $switch('CAPDROP'), 'pie_qdelay' => $switch('QUEUE DELAY TYPE'),
				'pie_pderand' => $switch('PROB DERAND'), 'delay' => $text('Delay (ms)', 5), 'plr' => $text('Packet Loss Rate', 10),
				'buckets' => $text('Bucket size (slots)', 5), 'weight' => $text('Weight', 3)]
				+ array_combine(DummynetCatalog::elements(), array_map(static fn(string $element): array => $text($element, 16), DummynetCatalog::elements())),
			self::RemoveLimiter => ['name' => $text('Limiter', 63, true)],
			self::ResetLimiters => [],
		};
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$confirmation = match ($this) {
			self::RemoveLimiter => 'Delete this limiter? Firewall rules that use it lose their limiter.',
			self::ResetLimiters => 'Delete all limiters? Firewall rules that use them lose their limiter.',
			self::SaveLimiter => '',
		};
		if ($confirmation !== '') $schema['confirmation'] = $confirmation;
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		return (new ShaperTransaction($store))->run($values['revision'], $authorize, $this->schema()['fields'], function (DOMDocument $document) use ($store, $values): array {
			$editor = new ShaperEditor(new ShaperReferences($store));
			match ($this) {
				self::SaveLimiter => ($values['parent'] ?? '') === ''
					? $editor->saveLimiter($document, $values['original'] ?? '', self::limiter($values, true))
					: $editor->saveLimiterQueue($document, $values['parent'], $values['original'] ?? '', self::limiter($values, false)),
				self::RemoveLimiter => $editor->removeLimiter($document, $values['name']),
				self::ResetLimiters => $editor->resetLimiters($document),
			};
			return [];
		});
	}

	/** @return array<string,string> the set switches and texts as 1.2 element values */
	private static function queueValues(array $values, array $texts, array $flags): array {
		$result = [];
		foreach ($flags as $flag) {
			if ($values[$flag] ?? false) $result[$flag] = 'on';
		}
		foreach ($texts as $field) {
			if (($values[$field] ?? '') !== '') $result[$field] = $values[$field];
		}
		return $result;
	}

	private static function limiter(array $values, bool $pipe): Limiter {
		$fields = self::queueValues($values, [...Limiter::TEXTS, ...DummynetCatalog::elements()], ['enabled', ...DummynetCatalog::SWITCHES]);
		if ($pipe) unset($fields['weight']);
		else unset($fields['delay'], $fields['sched']);
		$bandwidth = [];
		foreach ($pipe ? ($values['bandwidth'] ?? []) : [] as $entry) {
			$bandwidth[] = ['bw' => $entry['bw'], 'burst' => $entry['burst'] ?? '', 'bwscale' => $entry['bwscale'],
				'bwsched' => ($entry['bwsched'] ?? '') ?: 'none'];
		}
		return new Limiter($values['newname'], 1, $pipe, $fields, $bandwidth);
	}
}
