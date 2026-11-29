<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use DomainException;
use FreeSense\Network\VirtualIp\VirtualIp;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * `virtualip/vip` and the CARP maintenance mode. 2.0 keeps the 1.2 shape and identifiers (so `_vip<uniqid>` references stay);
 * each entry is accepted by the virtual IP owner on the imported interfaces, or reported. CARP addresses come first, as IP
 * Aliases may sit on them.
 */
final class VirtualIpConverter implements SectionConverter {
	public function sections(): array {
		return ['virtualip', 'virtualip_carp_maintenancemode'];
	}

	public function convert(ImportContext $context): void {
		if ($context->section('virtualip_carp_maintenancemode') !== null) {
			$context->element($context->target->documentElement, 'virtualip_carp_maintenancemode');
		}
		$entries = array_values(array_filter($context->entries('virtualip/vip'), static fn(DOMElement $vip): bool => ImportContext::children($vip) !== []));
		usort($entries, static fn(DOMElement $first, DOMElement $second): int
			=> (int)(ImportContext::text($second, 'mode') === 'carp') <=> (int)(ImportContext::text($first, 'mode') === 'carp'));
		$rows = [];
		foreach ($entries as $entry) {
			$address = ImportContext::text($entry, 'subnet');
			try {
				$row = $this->row($entry);
				VirtualIps::replace($context->target, VirtualIps::draft($context->target)['revision'], [...$rows, $row]);
				$rows = VirtualIps::entries($context->target);
			} catch (InvalidArgumentException | DomainException $error) {
				$context->unsupported('Virtual IP "' . ($address === '' ? '?' : $address) . '" is not configured: ' . $error->getMessage());
			}
		}
	}

	/** @return array<string,string> */
	private function row(DOMElement $entry): array {
		$text = static fn(string $name): string => ImportContext::text($entry, $name);
		$mode = $text('mode');
		$id = $text('uniqid');
		if ($id === '') {
			$id = md5(implode('|', [$mode, $text('interface'), $text('subnet'), $text('subnet_bits')]));
		}
		if (!VirtualIp::validId($id)) {
			throw new InvalidArgumentException('its identifier is not usable.');
		}
		$row = ['id' => $id, 'mode' => $mode === '' ? 'ipalias' : $mode, 'role' => $text('interface') === '' ? 'wan' : $text('interface'),
			'address' => $text('subnet'), 'description' => ImportContext::plain($text('descr'), 200)];
		if ($row['mode'] === 'carp') {
			$row += ['vhid' => $text('vhid'), 'advbase' => $text('advbase'), 'advskew' => $text('advskew'), 'password' => $text('password')];
		}
		if ($row['mode'] === 'proxyarp' || $row['mode'] === 'other') {
			if (ImportContext::has($entry, 'range')) {
				throw new InvalidArgumentException('address ranges are not supported.');
			}
			$row['type'] = $text('type') === 'network' ? 'network' : 'single';
			if (!in_array($text('noexpand'), ['', '0', 'false'], true)) {
				$row['noexpand'] = 'yes';
			}
		}
		if (($row['type'] ?? '') !== 'single') {
			$row['subnet_bits'] = $text('subnet_bits');
		}
		return array_filter($row, static fn(string $value): bool => $value !== '');
	}
}
