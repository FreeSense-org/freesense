<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Dynamic DNS, RFC 2136 and Check IP with synthetic 1.2 settings; no request leaves this process. */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\DynamicDns\BackgroundUpdate;
use FreeSense\DynamicDns\CheckIpServices;
use FreeSense\DynamicDns\DynamicDnsClients;
use FreeSense\DynamicDns\Net\HttpClient;
use FreeSense\DynamicDns\Net\HttpRequest;
use FreeSense\DynamicDns\Net\HttpResponse;
use FreeSense\DynamicDns\Net\Route;
use FreeSense\DynamicDns\ProviderCatalog;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\PublicAddress;
use FreeSense\DynamicDns\Rfc2136Clients;
use FreeSense\DynamicDns\Rfc2136Updater;
use FreeSense\DynamicDns\SecretMask;
use FreeSense\DynamicDns\SourceAddresses;
use FreeSense\DynamicDns\StatusView;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\Updater;
use FreeSense\DynamicDns\UpdateState;
use FreeSense\Http\DynamicDns\DynamicDnsForm;
use FreeSense\Http\DynamicDns\DynamicDnsPage;
use FreeSense\Http\FormError;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\System\CommandOutput;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function ddCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

function ddRefused(callable $run, string $field): void {
	try {
		$run();
	} catch (InvalidField $error) {
		ddCheck($error->field === $field, "Wrong field refused: {$error->field} ({$error->getMessage()}), expected $field.");
		return;
	}
	throw new RuntimeException("Expected a refusal of $field.");
}

/** Records every request and answers from a list of [substring of the URL, response] rules. */
final class FakeDdnsHttp implements HttpClient {
	/** @var list<array{HttpRequest,Route}> */
	public array $sent = [];
	/** @var list<array{string,HttpResponse}> */
	public array $rules = [];

	public function send(HttpRequest $request, Route $route): HttpResponse {
		$this->sent[] = [$request, $route];
		foreach ($this->rules as [$part, $response]) {
			if (str_contains($request->url, $part)) return $response;
		}
		return new HttpResponse(200, '');
	}

	public function answer(string $part, string $body, int $status = 200, array $cookies = [], string $headers = ''): void {
		array_unshift($this->rules, [$part, new HttpResponse($status, $body, $cookies, '', '', $headers)]);
	}
}

$secret = 'Pa55-w0rd&secret';
$xml = '<?xml version="1.0"?><freesense format="2.0"><system><hostname>fw</hostname><domain>example.net</domain></system>'
	. '<interfaces><wan><enable/><if>em0</if><descr>WAN</descr><ipaddr>dhcp</ipaddr></wan>'
	. '<lan><enable/><if>em1</if><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan></interfaces>'
	. '<dyndnses><dyndns><type>dyndns</type><username>joe</username><password>' . base64_encode($secret) . '</password>'
	. '<host>home.example.org</host><domainname></domainname><mx></mx><enable/><interface>wan</interface><zoneid></zoneid><ttl></ttl>'
	. '<maxcacheage></maxcacheage><updateurl></updateurl><resultmatch></resultmatch><requestif>wan</requestif><descr>Home</descr>'
	. '<future>kept</future><id>0</id></dyndns></dyndnses><unrelated><keep a="1">x</keep></unrelated></freesense>';

$parse = static fn(?string $text = null): DOMDocument => ConfigurationDocument::parse($text ?? $GLOBALS['xml']);
$document = $parse();

// ---- Reading and saving the 1.2 form -------------------------------------------------------------------------------
$client = DynamicDnsClients::all($document)[0];
ddCheck($client->enabled() && $client->password() === $secret && $client->hostname() === 'home.example.org', 'The 1.2 client reads.');
$unrelated = $document->saveXML($document->getElementsByTagName('unrelated')->item(0));
$form = ['disable' => false, 'type' => 'dyndns', 'interface' => 'wan', 'requestif' => 'wan', 'check_ip_mode' => 'default',
	'host' => 'home.example.org', 'domainname' => '', 'mx' => '', 'wildcard' => true, 'proxied' => false, 'verboselog' => false,
	'curl_ipresolve_v4' => false, 'curl_ssl_verifypeer' => true, 'username' => 'joe', 'passwordfld' => '', 'passwordfld_confirm' => '',
	'zoneid' => '', 'updateurl' => '', 'resultmatch' => '', 'ttl' => '', 'maxcacheage' => '', 'descr' => 'Home'];
$revision = static fn(DOMDocument $doc): string => DynamicDnsClients::list()->revision($doc);
DynamicDnsClients::save($document, $revision($document), 0, null, $form);
$saved = DynamicDnsClients::all($document)[0];
ddCheck($saved->password() === $secret && $saved->flag('wildcard') && !$saved->flag('proxied') && $saved->text('future') === 'kept',
	'A blank password keeps the saved one, flags are presence and unknown fields stay.');
ddCheck($document->saveXML($document->getElementsByTagName('unrelated')->item(0)) === $unrelated, 'Unrelated sections are unchanged.');
DynamicDnsClients::save($document, $revision($document), 0, null, ['disable' => true] + $form);
ddCheck(!DynamicDnsClients::all($document)[0]->enabled(), '"Disable" removes the stored enable flag.');
$index = DynamicDnsClients::save($document, $revision($document), null, 0, ['host' => 'copy.example.org'] + $form);
ddCheck($index === 1 && DynamicDnsClients::all($document)[1]->password() === $secret && DynamicDnsClients::all($document)[1]->text('id') === '1',
	'A copy takes the password and its own position.');
ddRefused(fn() => DynamicDnsClients::save($document, $revision($document), 1, null, ['type' => 'namecheap', 'domainname' => 'example.org'] + $form), 'passwordfld');
ddRefused(fn() => DynamicDnsClients::save($document, $revision($document), null, null, ['passwordfld' => 'a', 'passwordfld_confirm' => 'b'] + $form),
	'passwordfld_confirm');
ddRefused(fn() => DynamicDnsClients::save($document, $revision($document), 0, null, ['host' => 'bad host'] + $form), 'host');
ddRefused(fn() => DynamicDnsClients::save($document, $revision($document), 0, null, ['interface' => 'opt9'] + $form), 'interface');
ddRefused(fn() => DynamicDnsClients::save($document, $revision($document), 0, null, ['type' => 'custom', 'updateurl' => 'ftp://x'] + $form), 'updateurl');
ddRefused(fn() => DynamicDnsClients::save($document, $revision($document), 0, null, ['maxcacheage' => '0'] + $form), 'maxcacheage');
DynamicDnsClients::remove($document, $revision($document), 1);
ddCheck(count(DynamicDnsClients::all($document)) === 1, 'Deleted.');

// ---- Every offered service type has a provider --------------------------------------------------------------------
$http = new FakeDdnsHttp();
$session = new ProviderSession($http, new Route('198.51.100.7', 4));
ddCheck(count(ProviderCatalog::labels()) === 81, 'The 1.2 service type list: ' . count(ProviderCatalog::labels()));
foreach (array_keys(ProviderCatalog::labels()) as $type) {
	$provider = ProviderCatalog::provider($type);
	if ($type === 'ods') continue;
	$family = ProviderCatalog::family($type);
	$request = new UpdateRequest($type, 'host', 'example.org', 'user', 'pass', $family === 6 ? '2001:db8::5' : '203.0.113.5', $family,
		'300', zoneId: 'Z123', updateUrl: 'https://update.example.org/?ip=%IP%');
	$before = count($http->sent);
	try {
		$result = $provider->update($request, $session);
		ddCheck(!str_contains($result->message, 'not supported'), "$type has no request.");
	} catch (FreeSense\DynamicDns\Providers\ProviderError $error) {
		ddCheck(!str_contains($error->getMessage(), 'not supported'), "$type has no request.");
	}
	// Azure first needs a resource ID of the right form.
	ddCheck(count($http->sent) > $before || in_array($type, ['azure', 'azurev6'], true), "$type sends nothing.");
}

$run = static function (string $type, array $rules, array $values = []): array {
	$http = new FakeDdnsHttp();
	foreach ($rules as $rule) $http->answer(...$rule);
	$family = ProviderCatalog::family($type);
	$request = new UpdateRequest(...($values + ['type' => $type, 'host' => 'host', 'domain' => 'example.org', 'username' => 'user',
		'password' => 'p w', 'address' => $family === 6 ? '2001:db8::5' : '203.0.113.5', 'family' => $family]));
	$result = ProviderCatalog::provider($type)->update($request, new ProviderSession($http, new Route()));
	return [$result, $http->sent];
};
[$result, $sent] = $run('dyndns', [['members.dyndns.org', 'good 203.0.113.5']]);
ddCheck($result->ok && $sent[0][0]->auth === ['user', 'p w'] && str_contains($sent[0][0]->url, 'hostname=host&myip=203.0.113.5&wildcard=OFF'), 'DynDNS2.');
[$result] = $run('noip', [['no-ip', 'badauth']]);
ddCheck(!$result->ok, 'A refusal is a failure.');
[$result, $sent] = $run('namecheap', [['park-your-domain', '<interface-response><ErrCount>0</ErrCount></interface-response>']]);
ddCheck($result->ok && str_contains($sent[0][0]->url, 'password=p%20w'), 'Namecheap encodes the password.');
[$result, $sent] = $run('desec-v6', [['update6.dedyn.io', 'good']]);
ddCheck($result->ok && $sent[0][0]->headers['Authorization'] === 'Token p w', 'deSEC sends a token header.');
[$result, $sent] = $run('custom', [['update.example.org', "OK 203.0.113.5\n"]],
	['updateUrl' => 'https://update.example.org/?a=%IP%', 'resultMatch' => 'nope|OK %IP%']);
ddCheck($result->ok && $sent[0][0]->url === 'https://update.example.org/?a=203.0.113.5', 'Custom replaces %IP% and matches one answer.');
[$result] = $run('custom', [['update.example.org', 'KO']], ['updateUrl' => 'https://update.example.org/', 'resultMatch' => 'OK']);
ddCheck(!$result->ok, 'An unmatched custom answer fails.');
[$result, $sent] = $run('cloudflare', [['/zones/?name', '{"result":[{"id":"z1"}]}'], ['dns_records?name', '{"result":[{"id":"r1"}]}'],
	['dns_records/r1', '{"success":true}']], ['username' => '', 'host' => 'www', 'proxied' => true]);
ddCheck($result->ok && $sent[2][0]->method === 'PUT' && json_decode($sent[2][0]->body, true)['proxied'] === true
	&& $sent[0][0]->headers['Authorization'] === 'Bearer p w', 'Cloudflare looks up zone and record.');
[$result, $sent] = $run('digitalocean', [['/records?per_page', '{"domain_records":[],"links":{"pages":{"next":"https://evil.example/x"}}}'],
	['/records', '{}', 201]]);
ddCheck(!array_any($sent, static fn(array $row): bool => str_contains($row[0]->url, 'evil.example')), 'The token follows no foreign address.');
[$result, $sent] = $run('route53', [['route53.amazonaws.com', '<ok/>']], ['zoneId' => 'Z123', 'host' => 'a<b']);
ddCheck($result->ok && str_starts_with($sent[0][0]->headers['Authorization'], 'AWS4-HMAC-SHA256 Credential=user/')
	&& str_contains($sent[0][0]->body, '<Name>a&lt;b</Name>'), 'Route 53 signs and escapes.');
[$result, $sent] = $run('porkbun', [['retrieve', '{"status":"SUCCESS","records":[{"id":"9","name":"host.example.org","type":"A"}]}'],
	['edit', '{"status":"SUCCESS"}']]);
ddCheck($result->ok && str_ends_with($sent[1][0]->url, '/edit/example.org/9'), 'Porkbun edits the record.');

// ---- Addresses -------------------------------------------------------------------------------------------------------
ddCheck(PublicAddress::parse('<body>Current IP Address: 203.0.113.9</body>', 4) === '203.0.113.9', 'Check IP answer.');
ddCheck(PublicAddress::parse('your address is 2001:db8::7 ok', 6) === '2001:db8::7', 'IPv6 answer.');
ddCheck(PublicAddress::isPublic('8.8.8.8') && !PublicAddress::isPublic('10.1.1.1') && !PublicAddress::isPublic('100.64.0.1')
	&& PublicAddress::isPublic('2001:db8::1') && !PublicAddress::isPublic('fd00::1'), 'Public address ranges.');
$snapshot = static fn(string $wan): InterfaceSnapshot => InterfaceSnapshot::fromRows([
	['name' => 'em0', 'flags' => ['UP'], 'addresses' => [['family' => 'inet', 'address' => $wan, 'prefix' => 24]]],
	['name' => 'em1', 'flags' => ['UP'], 'addresses' => [['family' => 'inet', 'address' => '192.168.1.1', 'prefix' => 24]]]]);
$wan = '10.0.0.2';
$sources = new SourceAddresses(static function () use (&$wan, $snapshot): InterfaceSnapshot { return $snapshot($wan); },
	static fn(): array => [], static fn(): bool => false);
ddCheck($sources->resolve($document, 'wan', 4)->address === '10.0.0.2', 'The WAN source address.');
ddCheck($sources->resolve($document, 'wan_stf', 4)->address === '10.0.0.2', 'The 6rd suffix is ignored.');
ddCheck($sources->resolve($document, 'nosuchgroup', 4)->address === null, 'An unknown group has no address.');
$down = new SourceAddresses(static fn(): InterfaceSnapshot => $snapshot('10.0.0.2'), static fn(): array => ['wan4' => 'down']);
ddCheck($down->resolve($document, 'wan', 4)->error === 'The gateway is not online.', 'A gateway that is down gives no address.');

// ---- Secrets --------------------------------------------------------------------------------------------------------
$mask = new SecretMask([$secret]);
$line = $mask->clean("u=x password=$secret " . rawurlencode($secret) . ' ' . base64_encode($secret) . ' https://a:b@h/ token=abc');
ddCheck(!str_contains($line, 'Pa55') && !str_contains($line, base64_encode($secret)) && !str_contains($line, 'a:b@') && !str_contains($line, 'token=abc'),
	'Every form of a secret is masked: ' . $line);

ddCheck((new SecretMask([]))->clean('?ip=203.0.113.5&p=abc') === '?ip=203.0.113.5&p=********', 'An address is no secret.');

// ---- Updating, caching and the list state -----------------------------------------------------------------------------
$directory = sys_get_temp_dir() . '/fs-ddns-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
$document = $parse(str_replace('<future>kept</future>', '<verboselog/>', $xml));
$http = new FakeDdnsHttp();
$http->answer('checkip.dyndns.org', 'Current IP Address: 203.0.113.20');
$http->answer('members.dyndns.org', "good $secret");
$log = [];
$now = 1000000;
$updater = new Updater(new UpdateState($directory), $sources, $http, static function (int $priority, string $line) use (&$log): void { $log[] = $line; },
	null, static function (): void {}, static function () use (&$now): int { return $now; });
$client = DynamicDnsClients::all($document)[0];
$result = $updater->update($document, $client);
ddCheck($result['ok'] && count($http->sent) === 2 && $http->sent[1][1]->source === '10.0.0.2', 'Private WAN asks Check IP, then updates from the WAN.');
ddCheck(!str_contains(implode("\n", $log), 'Pa55') && !str_contains(file_get_contents("$directory/" . UpdateState::FILE), 'Pa55'),
	'No password in the log or the state: ' . implode(' | ', $log));
$updater->update($document, $client);
ddCheck(count($http->sent) === 3, 'An unchanged address is not sent again.');
$updater->update($document, $client, true);
ddCheck(count($http->sent) === 5, 'A forced update is sent.');
$now += 26 * 86400;
$updater->update($document, $client);
ddCheck(count($http->sent) === 7, 'After the Max Cache Age the record is sent again.');
$view = (new StatusView(new UpdateState($directory), $sources))->dynamicDns($document);
ddCheck($view[0]['state'] === 'updated' && $view[0]['cached'] === '203.0.113.20', 'The list shows the cached address.');
$http->answer('members.dyndns.org', 'badauth');
ddCheck(!$updater->update($document, $client, true)['ok'], 'A refused update fails.');
ddCheck((new StatusView(new UpdateState($directory), $sources))->dynamicDns($document)[0]['state'] === 'failed', 'And is shown as failed.');
$http->answer('members.dyndns.org', 'good');
$before = count($http->sent);
$updater->watch($document);
ddCheck(count($http->sent) > $before, 'The watcher updates a client it has not seen.');
$before = count($http->sent);
$updater->watch($document);
ddCheck(count($http->sent) === $before, 'Nothing changed, nothing sent.');
$wan = '10.0.0.9';
// Each run of the program reads the interfaces anew.
$later = new SourceAddresses(static function () use (&$wan, $snapshot): InterfaceSnapshot { return $snapshot($wan); }, static fn(): array => []);
(new Updater(new UpdateState($directory), $later, $http, static function (): void {}, null, static function (): void {},
	static function () use (&$now): int { return $now; }))->watch($document);
ddCheck(count($http->sent) > $before, 'A new interface address is picked up.');

// ---- RFC 2136 -------------------------------------------------------------------------------------------------------------
$values = ['enable' => true, 'interface' => 'lan', 'host' => 'fw.example.org', 'zone' => 'example.org', 'ttl' => '60', 'keyname' => 'tsig',
	'keyalgorithm' => 'hmac-sha256', 'keydata' => 'c2VjcmV0a2V5', 'server' => 'ns.example.org 5353', 'usetcp' => true, 'usepublicip' => false,
	'recordtype' => 'A', 'updatesource' => '', 'updatesourcefamily' => '', 'descr' => 'dns', 'force' => false];
$revision2 = static fn(DOMDocument $doc): string => Rfc2136Clients::list()->revision($doc);
Rfc2136Clients::save($document, $revision2($document), null, null, $values);
Rfc2136Clients::save($document, $revision2($document), 0, null, ['keydata' => ''] + $values);
ddCheck(Rfc2136Clients::all($document)[0]->text('keydata') === 'c2VjcmV0a2V5', 'A blank key keeps the saved one.');
ddRefused(fn() => Rfc2136Clients::save($document, $revision2($document), 0, null, ['keydata' => 'a"b'] + $values), 'keydata');
ddRefused(fn() => Rfc2136Clients::save($document, $revision2($document), 0, null, ['server' => "ns\nupdate"] + $values), 'server');
$seen = [];
$nsupdate = new Rfc2136Updater($directory, new UpdateState($directory), $sources, $http, static function (array $argv) use (&$seen): CommandOutput {
	$seen = [$argv, file_get_contents($argv[4]), file_get_contents($argv[count($argv) - 1])];
	return new CommandOutput(0, '');
}, static function (): void {});
ddCheck($nsupdate->update($document, Rfc2136Clients::all($document)[0])['ok'], 'nsupdate succeeds.');
ddCheck($seen[0][0] === Rfc2136Updater::NSUPDATE && in_array('-v', $seen[0], true)
	&& str_contains($seen[1], "key \"tsig.\" {\n\talgorithm hmac-sha256;\n\tsecret \"c2VjcmV0a2V5\";"), 'Key file.');
ddCheck($seen[2] === "server ns.example.org 5353\nzone example.org\nupdate delete fw.example.org. A\nupdate add fw.example.org. 60 A 192.168.1.1\nlocal 192.168.1.1\n\n",
	'Commands: ' . $seen[2]);
ddCheck(!is_file($seen[0][4]), 'The key file is removed.');
$seen = [];
ddCheck(!$nsupdate->update($document, Rfc2136Clients::all($document)[0])['changed'] && $seen === [], 'Unchanged: nsupdate is not run.');

// ---- Check IP services ---------------------------------------------------------------------------------------------------
ddCheck(CheckIpServices::active($document)['url'] === CheckIpServices::FACTORY['url'], 'The factory default applies.');
$check = static fn(): string => CheckIpServices::list()->revision($document);
ddCheck(CheckIpServices::toggle($document, $check(), null) === false && CheckIpServices::active($document) === null, 'The factory default can be disabled.');
CheckIpServices::save($document, $check(), null, ['enable' => true, 'name' => 'mine', 'url' => 'https://ip.example.org/', 'username' => 'u',
	'passwordfld' => 'pw1', 'passwordfld_confirm' => 'pw1', 'verifysslpeer' => true, 'descr' => '']);
ddCheck(CheckIpServices::active($document)['name'] === 'mine', 'The first enabled service is used.');
ddRefused(fn() => CheckIpServices::save($document, $check(), 0, ['enable' => true, 'name' => 'bad name', 'url' => 'https://x/', 'username' => '',
	'passwordfld' => '', 'passwordfld_confirm' => '', 'verifysslpeer' => true, 'descr' => '']), 'name');

// ---- The command and page: write-only secrets -----------------------------------------------------------------------------
$store = new ConfigurationStore($directory);
$store->initialize();
$store->save($xml);
$background = new class extends BackgroundUpdate {
	public array $started = [];
	public function start(array $arguments): bool {
		$this->started[] = $arguments;
		return true;
	}
};
$page = (new DynamicDnsPage($sources))->read($store, $store->document(), '/api/v1/services/dynamic-dns');
$json = json_encode($page->packet(), JSON_UNESCAPED_SLASHES);
ddCheck(!str_contains($json, 'Pa55') && !str_contains($json, base64_encode($secret)) && str_contains($json, 'hasPassword'), 'The page never carries a password.');
$allow = static fn(DOMDocument $doc): null => null;
$answer = DynamicDnsForm::Save->execute($store, $form + ['revision' => $revision($store->document()), 'id' => 0, 'force' => true], $allow, $background);
ddCheck($background->started === [['client', '0', 'force']] && str_contains($answer['message'], 'background'), 'Save & Force Update starts a forced update.');
try {
	DynamicDnsForm::Save->execute($store, ['host' => 'bad host', 'force' => false, 'revision' => $revision($store->document()), 'id' => 0] + $form, $allow, $background);
	ddCheck(false, 'Expected a field error.');
} catch (FormError $error) {
	ddCheck($error->status === 422 && isset($error->fields['host']), 'The error is beside the field.');
}
$schema = DynamicDnsForm::Save->schema($store->document());
ddCheck($schema['fields']['passwordfld']['sensitive'] && !isset($schema['fields']['curl_proxy']), 'Sensitive password; no proxy choice without a proxy.');
array_map('unlink', glob("$directory/{,.}*[!.]*", GLOB_BRACE) ?: []);
echo "Dynamic DNS tests passed.\n";
