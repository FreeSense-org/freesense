<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\FilterLog;

/** Only expose verbatim records matching the complete schema emitted by this System's collector. */
final class FilterLogRaw {
	public static function line(string $line, array $row): ?string {
		if (strlen($line) > 768) return null;
		$stamp = preg_quote($row['time'],'~');
		$host = '[a-zA-Z0-9][a-zA-Z0-9.:-]{0,252}';
		$prefix = $line[0] === '<' ? "<[0-9]{1,3}>1 $stamp $host filterlog (?:[0-9]{1,10}|-) - - " : "$stamp $host filterlog(?:\\[[0-9]{1,10}\\])?: ";
		if (!preg_match("~\\A$prefix~",$line,$parts)) return null;
		$csv = explode(',',substr($line,strlen($parts[0])));
		// parse() already checked the rule, tracker, interface, direction, family and numeric endpoints.
		if (!preg_match('/\A(?:[0-9]{1,10})?\z/',$csv[1]) || !preg_match('~\A[A-Za-z0-9_./:-]{0,16}\z~',$csv[2])
			|| !FilterLogFrame::validReason($csv[5]) || !in_array($csv[6],['pass','block'],true)) return null;
		$v4 = $csv[8] === '4';
		$proto = $v4 ? 15 : 13;
		if (!ctype_digit($csv[$proto]) || ($csv[$v4 ? 16 : 12] !== FilterLogIp::protocol((int)$csv[$proto]))) return null;
		$int = '[0-9]{1,5}';
		$header = $v4 ? "0x[0-9a-f]{2},(?:ECT\\(0\\)|ECT\\(1\\)|CE)?,[0-9]{1,3},$int,$int,(?:none|(?:rsvd|DF|MF)(?:\\+(?:DF|MF)){0,2})"
			: '0x[0-9a-f]{2},0x[0-9a-f]{5},[0-9]{1,3}';
		if (!preg_match("~\\A$header\\z~",implode(',',array_slice($csv,9,$v4 ? 6 : 3))) || !preg_match("~\\A$int\\z~",$csv[$v4 ? 17 : 14])) return null;
		$tail = array_slice($csv,$v4 ? 20 : 17);
		$transport = match ((int)$csv[$proto]) {
			6 => "(?:,|$int,$int,$int,[FSRPAUEW]{0,8})", 17 => "(?:,|$int,$int,$int)", 132 => "(?:,|$int,$int)",
			1, 58 => "(?:[0-9]{1,3},[0-9]{1,3}|(?:request|reply),$int,$int)?", default => '',
		};
		if ($tail === [''] || !preg_match("~\\A$transport\\z~",implode(',',$tail))) return null;
		return $line;
	}
}
