<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Notifications\Https\HttpsFailure;
use FreeSense\Notifications\Https\StreamHttpsTransport;
use FreeSense\System\Misc\ProxySettings;
use FreeSense\System\Packages\PackageCatalog;
use FreeSense\System\Update\CurlReleaseFetcher;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function proxyCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

const PROXY_SECRET = 'proxy-secret-9xQ';
$document = static fn(string $system): DOMDocument => ConfigurationDocument::parse('<freesense format="2.0"><system>' . $system . '</system></freesense>');

// The saved values: absent proxy, port default, login only with both parts, unsafe values dropped.
proxyCheck(ProxySettings::fromDocument($document('<hostname>fw</hostname>')) === null, 'No proxy saved means no proxy.');
$plain = ProxySettings::fromDocument($document('<proxyurl>proxy.lab.test</proxyurl>'));
proxyCheck($plain !== null && $plain->url() === 'http://proxy.lab.test:3128' && !$plain->hasLogin() && $plain->authorization() === null, 'The default port is 3128.');
$full = ProxySettings::fromDocument($document('<proxyurl>10.0.0.5</proxyurl><proxyport>8080</proxyport><proxyuser>svc</proxyuser><proxypass>' . PROXY_SECRET . '</proxypass>'));
proxyCheck($full->url() === 'http://10.0.0.5:8080' && $full->hasLogin() && $full->authorization() === 'Basic ' . base64_encode('svc:' . PROXY_SECRET), 'Port and login are read.');
proxyCheck(ProxySettings::fromDocument($document('<proxyurl>2001:db8::1</proxyurl><proxyport>3128</proxyport>'))->url() === 'http://[2001:db8::1]:3128', 'An IPv6 proxy is bracketed.');
proxyCheck(ProxySettings::fromDocument($document('<proxyurl>proxy.lab.test</proxyurl><proxyport>70000</proxyport>'))->port === 3128
	&& ProxySettings::fromDocument($document('<proxyurl>proxy.lab.test</proxyurl><proxyport>abc</proxyport>'))->port === 3128, 'A bad port falls back to the default.');
proxyCheck(ProxySettings::fromDocument($document('<proxyurl>proxy.lab.test</proxyurl><proxyuser>svc</proxyuser>'))?->hasLogin() === false, 'A user name without a password sends no login.');
proxyCheck(ProxySettings::create('bad host/with@chars', 80) === null && ProxySettings::create("proxy\nhost", 80) === null && ProxySettings::create('', 80) === null, 'Unsafe hosts are refused.');
proxyCheck(ProxySettings::create('proxy.lab.test', 80, 'a:b', 'x')?->hasLogin() === false, 'A user name with a colon is not used.');

// cURL options (update fetcher): proxy, port and the encoded login.
$curl = $full->curlOptions();
proxyCheck($curl[CURLOPT_PROXY] === 'http://10.0.0.5:8080' && $curl[CURLOPT_PROXYPORT] === 8080 && $curl[CURLOPT_PROXYUSERPWD] === 'svc:' . PROXY_SECRET, 'cURL options carry proxy and login.');
proxyCheck(!isset($plain->curlOptions()[CURLOPT_PROXYUSERPWD]), 'No login, no credentials option.');
proxyCheck(ProxySettings::create('p.lab.test', 80, 'a b', 'p@ss:w/rd')->curlOptions()[CURLOPT_PROXYUSERPWD] === 'a%20b:p%40ss%3Aw%2Frd', 'The login is percent-encoded for cURL.');
$fetcher = new CurlReleaseFetcher(5, $full);
proxyCheck($fetcher instanceof CurlReleaseFetcher, 'The release fetcher takes the proxy.');

// pkg (libfetch) environment.
$environment = $full->environment();
proxyCheck($environment === ['HTTP_PROXY' => 'http://10.0.0.5:8080', 'HTTP_PROXY_AUTH' => 'basic:*:svc:' . PROXY_SECRET] && $plain->environment() === ['HTTP_PROXY' => 'http://proxy.lab.test:3128'],
	'libfetch reads HTTP_PROXY and HTTP_PROXY_AUTH.');
proxyCheck(PackageCatalog::environment($full) === PackageCatalog::ENVIRONMENT + $environment && PackageCatalog::environment($plain)['LC_ALL'] === 'C'
	&& PackageCatalog::ENVIRONMENT === ['PATH' => '/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin', 'LC_ALL' => 'C'], 'pkg gets the fixed environment plus the proxy.');

// standard(): reads the saved configuration, quietly nothing when it is unreadable.
$directory = sys_get_temp_dir() . '/fs-proxy-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	proxyCheck(ProxySettings::standard($directory) === null, 'A directory without a configuration has no proxy.');
	file_put_contents($directory . '/config.xml', '<freesense format="2.0"><system><proxyurl>proxy.lab.test</proxyurl><proxyport>3129</proxyport></system></freesense>');
	proxyCheck(ProxySettings::standard($directory)?->url() === 'http://proxy.lab.test:3129', 'The saved proxy is found.');
	file_put_contents($directory . '/config.xml', 'not xml');
	proxyCheck(ProxySettings::standard($directory) === null, 'An unreadable configuration means no proxy, not an error.');
} finally {
	@unlink($directory . '/config.xml');
	@rmdir($directory);
}

// The CONNECT tunnel of the notification channels, over a stream pair that plays the proxy.
function tunnelAnswer(string $answer, ProxySettings $proxy): array {
	[$client, $server] = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
	fwrite($server, $answer);
	$error = null;
	try {
		StreamHttpsTransport::tunnel($client, $proxy, '203.0.113.7:443', 'hooks.lab.test');
	} catch (HttpsFailure $failure) {
		$error = $failure->getMessage();
	}
	$request = fread($server, 4096);
	fclose($client);
	fclose($server);
	return [$request, $error];
}
[$request, $error] = tunnelAnswer("HTTP/1.1 200 Connection established\r\nVia: x\r\n\r\n", $full);
proxyCheck($error === null && str_starts_with($request, "CONNECT 203.0.113.7:443 HTTP/1.1\r\nHost: 203.0.113.7:443\r\n")
	&& str_contains($request, 'Proxy-Authorization: Basic ' . base64_encode('svc:' . PROXY_SECRET)), 'CONNECT goes to the vetted address with the proxy login.');
[$request, $error] = tunnelAnswer("HTTP/1.0 200 OK\r\n\r\n", $plain);
proxyCheck($error === null && !str_contains($request, 'Proxy-Authorization'), 'Without a login no authorization header is sent.');
[, $error] = tunnelAnswer("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", $full);
proxyCheck($error === 'The proxy refused the saved login.' && !str_contains($error, PROXY_SECRET), 'A 407 names the login, never its value.');
[, $error] = tunnelAnswer("HTTP/1.1 403 Forbidden\r\n\r\n", $full);
proxyCheck($error === 'The proxy could not open a connection to hooks.lab.test.', 'Any other answer is a refusal.');
[, $error] = tunnelAnswer('garbage', $full);
proxyCheck($error !== null, 'An answer that is not HTTP is a refusal.');

echo "Proxy settings, cURL options, pkg environment and CONNECT tunnel checks passed.\n";
