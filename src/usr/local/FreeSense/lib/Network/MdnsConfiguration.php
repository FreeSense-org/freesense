<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use InvalidArgumentException;

/** Read the two saved discovery service selectors even when only one provider is installed. */
final class MdnsConfiguration {
	private static function one(DOMDocument $doc, string $path): ?DOMElement {
		$nodes = (new DOMXPath($doc))->query($path);
		if ($nodes->length > 1) {
			throw new InvalidArgumentException('Ambiguous multicast discovery settings.');
		}
		return $nodes->item(0);
	}

	public static function flag(?DOMElement $section, string $name): bool {
		return match ($section === null ? null : XmlFields::optionalText($section, $name)) {
			'yes', 'on', 'true' => true,
			null, '', 'no', 'off', 'false' => false,
			default => throw new InvalidArgumentException('Invalid discovery service enable flag.'),
		};
	}

	public static function avahiReflects(DOMDocument $doc): bool {
		$node = self::one($doc, '/freesense/installedpackages/avahi/config');
		return self::flag($node, 'enable') && self::flag($node, 'reflection');
	}

	public static function bridgeEnabled(DOMDocument $doc): bool {
		return self::flag(self::one($doc, '/freesense/installedpackages/mdnsbridge'), 'enabled');
	}
}
