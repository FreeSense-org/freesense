<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Logs;

use DOMDocument;
use FreeSense\Config\XmlFields;
use FreeSense\Web\LogDisplay;

/** How one log is shown: the general Log display settings, overridden by the log's own settings (pinned `{log}_settings`). */
final class LogPreferences {
	/** @return array{entries:int,limit:int,newestFirst:bool,raw:bool} */
	public static function forLog(DOMDocument $doc, LogDefinition $log): array {
		$global = LogDisplay::draft($doc);
		$section = XmlFields::child(XmlFields::child($doc->documentElement, 'syslog'), $log->settings);
		$text = static fn(string $name): ?string => $section === null ? null : XmlFields::optionalText($section, $name);
		$entries = $text('nentries');
		$entries = $entries !== null && ctype_digit($entries) && (int)$entries >= LogOverrides::MIN_ENTRIES ? (int)$entries : $global['nentries'];
		return ['entries' => $entries, 'limit' => min($entries, LogReader::MAX_ENTRIES),
			'newestFirst' => match ($text('cronorder')) {'reverse' => true, 'forward' => false, default => $global['reverse']},
			'raw' => $log->rawOnly || match ($text('format')) {'raw' => true, 'formatted' => false, default => $global['rawfilter']}];
	}
}
