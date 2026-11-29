<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Shaper\AltqQueue;
use FreeSense\Firewall\Shaper\AltqShaper;
use FreeSense\Firewall\Shaper\ShaperEditor;
use FreeSense\Firewall\Shaper\ShaperReferences;
use FreeSense\Firewall\Shaper\ShaperUnits;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;

/**
 * Firewall > Traffic Shaper: the actions of the By Interface and By Queue tabs. Each one stores the
 * configuration; Apply Changes puts it into effect.
 */
enum ShaperForm: string implements SystemCommand {
	case SaveInterface = 'saveShaperInterface';
	case SaveQueue = 'saveShaperQueue';
	case RemoveQueue = 'removeShaperQueue';
	case CloneQueue = 'cloneShaperQueue';
	case Reset = 'resetShaper';

	public const string PAGE = '/firewall/shaper';
	public const string QUEUES_PAGE = '/firewall/shaper/queues';

	public function path(): string {
		return '/api/v1' . match ($this) {
			self::SaveInterface => self::PAGE . '/interface', self::SaveQueue => self::PAGE . '/queue',
			self::RemoveQueue => self::PAGE . '/queue/remove', self::CloneQueue => self::PAGE . '/queue/clone', self::Reset => self::PAGE . '/reset',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditShaper;
	}

	public function schema(?DOMDocument $document = null): array {
		$text = static fn(string $label, int $max = 63, bool $required = false): array
			=> ['type' => 'string', 'required' => $required, 'maxBytes' => $max, 'label' => $label];
		$switch = static fn(string $label): array => ['type' => 'boolean', 'required' => false, 'label' => $label];
		$choice = static fn(string $label, array $choices, bool $required = false): array
			=> ['type' => 'enum', 'required' => $required, 'choices' => $choices, 'label' => $label];
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		$fields += match ($this) {
			self::SaveInterface => ['interface' => $text('Interface', 32, true), 'enabled' => $switch('Enable/Disable'),
				'scheduler' => $choice('Scheduler Type', AltqShaper::SCHEDULERS, true), 'bandwidth' => $text('Bandwidth', 16),
				'bandwidthtype' => $choice('Bandwidth unit', ShaperUnits::all()), 'qlimit' => $text('Queue Limit', 9),
				'tbrconfig' => $text('TBR Size', 9)],
			self::SaveQueue => ['interface' => $text('Interface', 32, true), 'parent' => $text('Parent queue'), 'original' => $text('Saved queue'),
				'enabled' => $switch('Enable/Disable'), 'newname' => $text('Name', 63, true), 'priority' => $text('Priority', 2),
				'qlimit' => $text('Queue Limit', 9), 'default' => $switch('Default Queue'), 'red' => $switch('Random Early Detection'),
				'rio' => $switch('Random Early Detection In and Out'), 'ecn' => $switch('Explicit Congestion Notification'),
				'codel' => $switch('Codel Active Queue'), 'description' => $text('Description', 255), 'bandwidth' => $text('Bandwidth', 16),
				'bandwidthtype' => $choice('Bandwidth unit', ShaperUnits::all()), 'borrow' => $switch('Borrow from other queues when available'),
				'buckets' => $text('Number of buckets', 9), 'hogs' => $text('Hogs', 24)]
				+ array_merge(...array_map(static fn(string $curve, string $label): array => [$curve => $switch($label),
					$curve . '1' => $text("$label m1", 24), $curve . '2' => $text("$label d", 24), $curve . '3' => $text("$label m2", 24)],
					AltqQueue::CURVES, ['Upper Limit', 'Real Time', 'Link Share'])),
			self::RemoveQueue => ['interface' => $text('Interface', 32, true), 'name' => $text('Queue')],
			self::CloneQueue => ['interface' => $text('Interface', 32, true), 'name' => $text('Queue', 63, true)],
			self::Reset => [],
		};
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$confirmation = match ($this) {
			self::RemoveQueue => 'Delete this queue? Its child queues are deleted too, and firewall rules that use it lose their queue.',
			self::Reset => 'Remove the traffic shaper? All queues on every interface are deleted, together with the firewall rules a shaper wizard created.',
			default => '',
		};
		if ($confirmation !== '') $schema['confirmation'] = $confirmation;
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		return (new ShaperTransaction($store))->run($values['revision'], $authorize, $this->schema()['fields'], function (DOMDocument $document) use ($store, $values): array {
			$editor = new ShaperEditor(new ShaperReferences($store));
			match ($this) {
				self::SaveInterface => $editor->saveInterface($document, $values['interface'], self::queueValues($values,
					['scheduler', 'bandwidth', 'bandwidthtype', 'qlimit', 'tbrconfig'], ['enabled'])),
				self::SaveQueue => $editor->saveQueue($document, $values['interface'], $values['parent'] ?? '', $values['original'] ?? '',
					self::queue($values)),
				self::RemoveQueue => $editor->removeQueue($document, $values['interface'], $values['name'] ?? ''),
				self::CloneQueue => $editor->cloneQueue($document, $values['name'], $values['interface']),
				self::Reset => $editor->resetShapers($document),
			};
			return [];
		});
	}

	/** @return array<string,string> the named texts and set switches as 1.2 element values */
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

	private static function queue(array $values): AltqQueue {
		$curves = [];
		foreach (AltqQueue::CURVES as $curve) {
			if ($values[$curve] ?? false) {
				$curves[$curve] = ['m1' => $values[$curve . '1'] ?? '', 'd' => $values[$curve . '2'] ?? '', 'm2' => $values[$curve . '3'] ?? ''];
			}
		}
		return new AltqQueue($values['newname'], self::queueValues($values,
			['priority', 'qlimit', 'description', 'bandwidth', 'bandwidthtype', 'buckets', 'hogs'], AltqQueue::FLAGS), $curves);
	}
}
