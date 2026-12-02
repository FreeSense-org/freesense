<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Fleet\NodeDnsTemplate;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function dnsExpect(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function dnsReject(Closure $operation, string $type): void {
	try { $operation(); } catch (Throwable $e) {
		if ($e instanceof $type) return;
		throw $e;
	}
	throw new RuntimeException("Expected $type.");
}

$xml = '<freesense format="2.0"><system><hostname>node</hostname><dnsserver>192.0.2.3</dnsserver></system></freesense>';
$doc = ConfigurationDocument::parse($xml);
$node = 'node-0123456789abcdef';
$preview = NodeDnsTemplate::snapshot($doc,$node);
dnsExpect($preview['owner'] === null && !$preview['conflict'] && $preview['dnsservers'] === ['192.0.2.3'],'Initial DNS inventory is wrong.');
$desired = ['template'=>bin2hex(random_bytes(16)),'operation'=>bin2hex(random_bytes(16)),'revision'=>$preview['revision'],
	'dnsservers'=>['2001:db8::53','192.0.2.53'],'dnsallowoverride'=>true];
foreach (['extra'=>false,'template'=>'bad','operation'=>null,'dnsallowoverride'=>'true','dnsservers'=>['bad']] as $key=>$value) {
	dnsReject(fn() => NodeDnsTemplate::apply($doc,$node,array_replace($desired,[$key=>$value])),InvalidArgumentException::class);
}
dnsReject(fn() => NodeDnsTemplate::apply($doc,$node,array_replace($desired,['revision'=>str_repeat('0',64)])),DomainException::class);
$persisted = [];
$save = static function (string $xml) use (&$persisted): void { $persisted[] = $xml; };
$ok = static fn(DOMDocument $doc): bool => true;
$result = NodeDnsTemplate::commit($doc,$xml,$save,$node,$desired,$ok);
dnsExpect($result['owner'] === $desired['template'] && !$result['conflict'] && $result['dnsservers'] === $desired['dnsservers']
	&& $result['dnsallowoverride'] && str_contains($doc->saveXML(),'<hostname>node</hostname>'),'Scoped DNS apply failed.');
dnsExpect(NodeDnsTemplate::commit($doc,$persisted[0],$save,$node,$desired,$ok) === $result && count($persisted) === 1,'Idempotent replay altered persisted state.');
dnsReject(fn() => NodeDnsTemplate::apply($doc,$node,array_replace($desired,['revision'=>$result['revision']])),DomainException::class);
dnsReject(fn() => NodeDnsTemplate::apply($doc,$node,array_replace($desired,['template'=>bin2hex(random_bytes(16)),'revision'=>$result['revision']])),DomainException::class);
$local = $doc->getElementsByTagName('dnsserver')->item(0);
$local->textContent = '192.0.2.19';
dnsExpect(NodeDnsTemplate::snapshot($doc,$node)['conflict'],'Local changes failed to flag conflict.');
dnsReject(fn() => NodeDnsTemplate::apply($doc,$node,$desired),DomainException::class);
NodeDnsTemplate::release($doc);
$released = NodeDnsTemplate::snapshot($doc,$node);
dnsExpect($released['owner'] === null && !$released['conflict'] && $released['dnsservers'][0] === '192.0.2.19','Releasing ownership must preserve local DNS.');
foreach (['<dns1host>resolver.example</dns1host>','<dns1gw>WAN_GW</dns1gw>','<dns9gw>none</dns9gw>'] as $localSetting) {
	$opaque = ConfigurationDocument::parse(str_replace('</system>',$localSetting . '</system>',$xml));
	$state = NodeDnsTemplate::snapshot($opaque,$node);
	dnsExpect($state['conflict'],'Locally configured TLS or gateway was not protected.');
	dnsReject(fn() => NodeDnsTemplate::apply($opaque,$node,array_replace($desired,['revision'=>$state['revision']])),DomainException::class);
}
$doc = ConfigurationDocument::parse($xml);
$calls = 0;
$resolver = static function (DOMDocument $config) use (&$calls): bool {
	$calls++;
	return $config->getElementsByTagName('dnsserver')->item(0)->textContent === '192.0.2.3';
};
dnsReject(fn() => NodeDnsTemplate::commit($doc,$xml,$save,$node,$desired,$resolver),RuntimeException::class);
dnsExpect(end($persisted) === $xml && $calls === 2,'Failed native DNS apply did not restore and reconcile the prior configuration.');
echo "Fleet managed DNS ownership, revision, replay, local conflicts, release and rollback passed.\n";
