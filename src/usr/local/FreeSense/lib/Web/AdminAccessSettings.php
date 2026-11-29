<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Web;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Config\SystemIdentity;

/** Admin Access settings for local webConfigurator sessions. */
final class AdminAccessSettings {
	public const array OPTIONS = [
		'webgui-login-messages' => ['quietlogin', 'Lower syslog level for successful GUI login events'],
		'pagenamefirst' => ['pagenamefirst', 'Display page name first in browser tab'],
		'webgui-api-key-sign-in' => ['apikeysignin', 'Allow API key sign-in'],
	];

	/**
	 * Whether the local sign-in page offers the API key form. Absent means off. The page is public, so an unreadable
	 * configuration answers off instead of failing the page.
	 * @param \Closure():DOMDocument $document
	 */
	public static function keySignInEnabled(\Closure $document): bool {
		try {
			$loaded = $document();
			// A pasted API key is external API access: do not offer it while System > REST API is off.
			return self::draft($loaded)['webgui-api-key-sign-in'] && (new \DOMXPath($loaded))->evaluate('boolean(/freesense/restapi/enable)');
		} catch (\Throwable) {
			return false;
		}
	}

	private static function section(DOMElement $parent, string $name): ?DOMElement {
		$found = null;
		foreach ($parent->childNodes as $child) {
			if ($child instanceof DOMElement && $child->tagName === $name) {
				if ($found !== null || $child->namespaceURI !== null) {
					throw new \InvalidArgumentException('Ambiguous administrative configuration.');
				}
				$found = $child;
			}
		}
		return $found;
	}

	public static function draft(DOMDocument $document): array {
		$system = self::section($document->documentElement, 'system');
		$webgui = $system === null ? null : self::section($system, 'webgui');
		$flags = [];
		foreach (self::OPTIONS as $name => [$element]) {
			$flags[$name] = $webgui !== null && XmlFields::optionalText($webgui, $element) !== null;
		}
		return ['revision' => hash('sha256', json_encode($flags, JSON_THROW_ON_ERROR))] + $flags;
	}

	/** Only the authenticated local session receives the appliance's display hostname. */
	public static function title(DOMDocument $document, string $username): array {
		$path = new DOMXPath($document);
		$host = SystemIdentity::name($document);
		$owner = $path->query('/freesense/system/user[name=' . DOMXPath::quote($username) . ']')->item(0);
		$pageFirst = $owner !== null && $path->evaluate('boolean(customsettings)', $owner)
			? $path->evaluate('boolean(pagenamefirst)', $owner) : self::draft($document)['pagenamefirst'];
		$title = ['host' => $host ?? 'FreeSense', 'pageFirst' => $pageFirst];
		if ($host === null) $title['fallback'] = true;
		return $title;
	}

	public static function recordLogin(DOMDocument $document, string $username, string $peer): void {
		// Use the authenticated owner and the checked transport address. No credentials or proxy headers enter the log.
		if (filter_var($peer, FILTER_VALIDATE_IP) === false) throw new \InvalidArgumentException('A GUI sign-in requires a checked peer address.');
		$account = AccountProfile::accountLabel($username);
		$priority = self::draft($document)['webgui-login-messages'] ? LOG_NOTICE : LOG_EMERG;
		syslog(LOG_AUTH | $priority, "webConfigurator: Successful login for user '$account' from: $peer");
	}
}
