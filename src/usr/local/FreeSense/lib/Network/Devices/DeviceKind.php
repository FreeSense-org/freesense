<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Devices;

use DOMDocument;

/**
 * One kind of virtual network device (VLAN, QinQ, ...), stored in the Development 1.2 element shape. A record is the flat
 * element map of one entry (an empty string is a presence flag). Records are validated here only; DeviceService builds them.
 */
interface DeviceKind {
	/** Short key: vlan, qinq, lagg, wireless, bridge, gif, gre, vxlan. */
	public function key(): string;

	/** @return array{string,string} section and entry element, for example ['vlans','vlan'] */
	public function path(): array;

	/** @return list<string> the devices one record provides, the main device first */
	public function names(array $record): array;

	/** @return list<string> devices that must exist before this record can be built, and that it keeps in use */
	public function parents(array $record, DOMDocument $doc): array;

	/** The text of the assignment port list and of removal refusals. */
	public function label(string $name, array $record): string;

	/**
	 * The record for operator input. Throws InvalidField beside the field that is wrong.
	 * @param array<string,mixed> $values form values
	 * @param ?array<string,string> $previous the record being edited
	 * @param list<array<string,string>> $others the other records of this kind
	 * @param array<string,array<string,mixed>> $observed InterfaceSnapshot::$devices
	 * @return array<string,string>
	 */
	public function record(array $values, ?array $previous, array $others, DOMDocument $doc, array $observed): array;

	/** Page words: the list title and one entry, for example `VLAN Interfaces` and `VLAN`. @return array{string,string} */
	public function titles(): array;

	/** The editor fields of the command schema, in the pinned page order. @return array<string,array<string,mixed>> */
	public function schemaFields(?DOMDocument $doc = null): array;

	/** Options of the select and multiple choice fields. @return array<string,list<array{string,string}>> */
	public function choices(?array $previous, DOMDocument $doc, array $observed): array;

	/** Form values of a record, or the defaults of a new one. @return array<string,mixed> */
	public function values(?array $record): array;

	/** @return list<string> */
	public function columns(): array;

	/** @return list<string> one list row */
	public function cells(array $record, DOMDocument $doc): array;

	/** @return list<DeviceUnit> what to run for one record; a unit with `commands` null waits (its `pending` says why) */
	public function units(array $record, DOMDocument $doc, array $observed): array;
}
