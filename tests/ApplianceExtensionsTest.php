<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

// The appliance runs the stock FreeBSD php86 packages: the interpreter (with openssl, hash, json, ...) plus exactly the
// extensions in the System port's USE_PHP: ctype dom filter iconv intl ldap openssl pcntl posix sodium sqlite3 zlib. The Docker
// image used by the portable check has more (mbstring, session, ...), so a call into a missing extension passes here and
// crashes on the box, as iconv() once did in the e-mail notifier. A file may call such a function only behind its own
// extension_loaded() or function_exists() check.

$missing = [
	'mbstring' => '/\bmb_[a-z_]+\s*\(/',
	'curl' => '/\bcurl_[a-z_]+\s*\(/',
	'gmp' => '/\bgmp_[a-z_]+\s*\(/',
	'bcmath' => '/\bbc(add|sub|mul|div|mod|pow|sqrt|comp|scale|powmod)\s*\(/',
	'zip' => '/\bZipArchive\b/',
	'gd' => '/\bimage(create|png|jpeg|gif|destroy)[a-z_]*\s*\(/',
	'gettext' => '/(?<![>:\w])gettext\s*\(/',
	'session' => '/(?<![>:\w])session_(start|destroy|regenerate_id|write_close|id|name|status|set_cookie_params)\s*\(/',
	'sockets' => '/(?<![>:\w])socket_(create|connect|bind|listen|accept|read|write|send|recv|select|set_option|import_stream)\w*\s*\(/',
	'fileinfo' => '/\bfinfo(_\w+)?\b|\bmime_content_type\s*\(/',
	'simplexml' => '/\bsimplexml_\w+\s*\(|\bSimpleXMLElement\b/',
];
$root = dirname(__DIR__) . '/src/usr/local';
$problems = [];
$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));
foreach ($files as $file) {
	$path = $file->getPathname();
	if (!str_ends_with($path, '.php') && !preg_match('#/(sbin|bin|libexec)/[^/]+$#', str_replace('\\', '/', $path))) continue;
	$code = file_get_contents($path);
	if (!is_string($code) || !str_contains($code, '<?php')) continue;
	// Comments and strings may name a function; only code counts.
	$tokens = token_get_all($code);
	$plain = '';
	foreach ($tokens as $token) {
		$plain .= is_array($token) ? (in_array($token[0], [T_COMMENT, T_DOC_COMMENT, T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE,
			T_INLINE_HTML], true) ? ' ' : $token[1]) : $token;
	}
	foreach ($missing as $extension => $pattern) {
		if (preg_match($pattern, $plain) !== 1) continue;
		if (preg_match('/\b(extension_loaded|function_exists|class_exists)\s*\(/', $plain) === 1) continue;
		$problems[] = substr($path, strlen($root) + 1) . " calls into the $extension extension, which the appliance PHP does not have";
	}
}
if ($problems) {
	throw new RuntimeException(implode("\n", $problems));
}
echo "Appliance PHP extensions: no unguarded call into an extension the appliance build lacks.\n";
