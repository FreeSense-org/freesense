<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\CaptivePortal\PortalRecords;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormInput;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use Throwable;

/** Add, edit and delete one entry of a captive portal list tab; changes apply at once. */
trait RecordCommand {
	abstract public function records(): PortalRecords;

	private function action(): string {
		return match (true) { str_starts_with($this->value, 'create') => 'create', str_starts_with($this->value, 'edit') => 'edit', default => 'remove' };
	}

	public function path(): string {
		return '/api/v1' . self::PAGE . match ($this->action()) { 'create' => '', 'edit' => '/edit', 'remove' => '/remove' };
	}

	public function permission(): ApiPermission {
		return match ($this->records()) {
			PortalRecords::Mac => ApiPermission::EditCaptivePortalMacs,
			PortalRecords::Ip => ApiPermission::EditCaptivePortalAllowedIps,
			PortalRecords::Hostname => ApiPermission::EditCaptivePortalAllowedHostnames,
		};
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = PortalChange::identity();
		if ($this->action() !== 'create') {
			$fields['index'] = ['type' => 'integer', 'required' => true, 'min' => 0, 'max' => PortalRecords::MAX_RECORDS - 1, 'label' => 'Entry'];
		}
		if ($this->action() !== 'remove') {
			$text = static fn(string $label, int $max): array => ['type' => 'string', 'required' => true, 'maxBytes' => $max, 'label' => $label];
			$number = static fn(string $label): array => ['type' => 'string', 'required' => true, 'maxBytes' => 6, 'format' => 'digitsOrEmpty', 'label' => $label];
			$direction = ['type' => 'enum', 'required' => true, 'choices' => PortalRecords::DIRECTIONS, 'label' => 'Direction'];
			$fields += match ($this->records()) {
				PortalRecords::Mac => ['action' => ['type' => 'enum', 'required' => true, 'choices' => ['pass', 'block'], 'label' => 'Action'],
					'mac' => $text('MAC Address', 20)],
				PortalRecords::Ip => ['ip' => $text('IP address', 15), 'sn' => $number('Subnet mask'), 'dir' => $direction],
				PortalRecords::Hostname => ['dir' => $direction, 'hostname' => $text('Hostname', 253)],
			} + ['descr' => $text('Description', 255), 'bw_up' => $number('Bandwidth up (Kbit/s)'), 'bw_down' => $number('Bandwidth down (Kbit/s)')];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$records = $this->records();
		$action = $this->action();
		return PortalChange::save($store, $values, $authorize, static function (DOMDocument $doc, string $zone) use ($values, $records, $action): array {
			if ($action === 'remove') {
				$records->remove($doc, $zone, (int)$values['index']);
			} else {
				$records->save($doc, $zone, $action === 'edit' ? (int)$values['index'] : null, $values,
					$records === PortalRecords::Mac ? self::ownMacs() : []);
			}
			return [];
		}, $action === 'remove' ? 'Entry deleted.' : 'Entry saved.');
	}

	/** @return list<string> */
	private static function ownMacs(): array {
		if (PHP_OS !== 'FreeBSD') return [];
		try {
			return array_values(array_filter(array_map(static fn(array $device): string => strtolower($device['mac'] ?? ''),
				(new SnapshotCollector())->collect()->devices)));
		} catch (Throwable) {
			return [];
		}
	}
}
