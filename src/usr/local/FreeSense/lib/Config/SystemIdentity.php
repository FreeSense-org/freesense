<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config;

use DOMDocument;
use DOMXPath;
use FreeSense\Validation\TextFormat;

/** The configured appliance name used by both authenticated page titles and System status. */
final class SystemIdentity {
	public static function name(DOMDocument $document): ?string {
		$sections = (new DOMXPath($document))->query('/freesense/system');
		if ($sections->length !== 1) return null;
		$system = $sections->item(0);
		$hostname = XmlFields::optionalText($system,'hostname') ?? '';
		$domain = XmlFields::optionalText($system,'domain') ?? '';
		$name = $hostname . ($domain === '' ? '' : '.' . $domain);
		return TextFormat::DnsLabel->accepts($hostname) && TextFormat::Hostname->accepts($name) ? $name : null;
	}
}
