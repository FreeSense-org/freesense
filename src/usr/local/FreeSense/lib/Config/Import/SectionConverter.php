<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

/**
 * Turns one or more Development 1.2 sections into what the 2.0 code reads.
 *
 * To add a section (VLANs, bridges, virtual IPs, ...):
 * 1. Implement this interface in its own file in this directory. `sections()` names the 1.2 top-level elements it owns:
 *    they are neither copied nor reported as a whole, so the converter must account for every populated entry in them.
 * 2. In `convert()` read with `$context->entries()` / `$context->text()`, write the 2.0 elements with `$context->element()`,
 *    and call `$context->unsupported()` for each entry or setting that cannot be applied exactly, or `$context->note()` for
 *    a difference that does not change behaviour. Never approximate towards a more permissive result.
 * 3. A converter that creates network devices calls `$context->provideDevice()` so interfaces on them are accepted.
 * 4. Add it to ImportConverters::all() before the converters that need its result (devices before interfaces,
 *    interfaces and aliases before rules, rules before NAT), and add its file to the System pkg-plist.
 * The importer compiles the result with the native owners afterwards; a converter does not need its own copy of their
 * rules: `$context->compileError()` says whether what it just added still compiles.
 */
interface SectionConverter {
	/** @return list<string> */
	public function sections(): array;

	public function convert(ImportContext $context): void;
}
