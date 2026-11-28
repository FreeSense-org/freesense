<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Dns\{AccessLists,ResolverAccessPolicy,ResolverOptions,ResolverSettings};
use FreeSense\Http\Dns\AccessListForm;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
function requireAcl(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }
$doc = new DOMDocument();
$doc
	->loadXML(
	'<freesense format="2.0"><unbound><active_interface>lo0,lan</active_interface><hosts><host>seed</host><domain>testnet</domain><ip>192.0.2.5</ip></hosts></unbound></freesense>');
$current = fn() => AccessLists::draft($doc)['revision'];
$add = function(string $name, string $action, array $prefixes) use($doc,$current): array {
	return AccessLists::change($doc,$current(),null,['name'=>$name,'action'=>$action,'description'=>'Test',
		'networks'=>array_map(fn($network)=>['network'=>$network,'description'=>''], $prefixes)]);
};
$before = $current();
$first = $add('Office & campus','allow',['192.0.2.0/24','2001:0db8::/64']);
$second = $add('Exception','refuse',['192.0.2.2']);
requireAcl(array_keys($first) === ['revision','id'] && $second['revision'] === $current(),'Bad receipt.');
$draft = AccessLists::draft($doc);
requireAcl(array_column($draft['rows'],'name') === ['Office & campus','Exception'] && $draft['rows'][1]['networks'][0]['network'] === '192.0.2.2/32',
	'Lost order or host canonicalization.');
$xml = $doc->saveXML();
foreach ([['wrong prefix','deny',['2001:db8::2/64']],['dup','allow',['2001:db8::/64']],['bad action','allow;',['192.0.2.4']],
	["a\nserver:",'allow',['192.0.2.4']],['limit','deny',array_fill(0,51,'192.0.2.22')]] as [$name,$action,$nets]) {
	try { $add($name,$action,$nets); throw new RuntimeException('Unexpected ACL acceptance.'); }
	catch (InvalidField) { requireAcl($xml === $doc->saveXML(),'A rejected change modified configuration.'); }
}
try { AccessLists::change($doc,$before,$first['id'],null); throw new RuntimeException('Stale removal accepted.'); }
catch (DomainException) {}
$lines = $manual = $other = [];
$rules = AccessLists::rules($draft['rows']);
ResolverAccessPolicy::append($lines,$rules,false,'192.0.2.0/24','2001:db8::/64',true,true);
ResolverAccessPolicy::append($manual,$rules,true,'192.0.2.0/24','2001:db8::/64',true,true);
ResolverAccessPolicy::append($other,[],false,'192.0.2.0/25','2001:db8::/64',true,true);
$legacy =
	"  access-control: ::1/128 allow\n  access-control: 127.0.0.1/32 allow\n  access-control: 0.0.0.0/0 refuse\n  access-control: ::/0 refuse\n  access-control: 192.0.2.0/24 allow\n  access-control: 2001:db8::/64 allow";
$context = fn(array $source) => ResolverAccessPolicy::environment(implode("\n",$source));
requireAcl($context($lines) === ResolverAccessPolicy::environment($legacy) && $context($manual) !== $context($lines)
	&& $context($other) !== $context($lines),'ACL-only authorization lost binding, mode or existing-generation support.');
requireAcl(count(array_keys($lines,'  access-control: 192.0.2.0/24 allow',true))===1,'Equal automatic network emitted twice.');
$broad = [];
ResolverAccessPolicy::append($broad,['0.0.0.0/0'=>'deny','126.0.0.0/7'=>'allow','::/127'=>'allow_snoop'],true,null,null,true,true);
requireAcl(in_array('  access-control: 127.0.0.0/8 allow',$broad,true) && in_array('  access-control: ::1/128 allow_snoop',$broad,true),
	'Manual mode incorrectly overruled the longest explicit prefix covering loopback.');
$advanced = ResolverOptions::snapshot($doc);
ResolverOptions::replace($doc,['revision'=>$advanced['revision'],ResolverOptions::MANUAL_ACCESS=>true]);
requireAcl(ResolverOptions::snapshot($doc)[ResolverOptions::MANUAL_ACCESS] === true && $current() === $second['revision'],'ACL and advanced settings shared the wrong revision.');
foreach (['page-services-dnsresolver','page-services-dnsresolver-advanced'] as $grant) {
	requireAcl(!ApiPermission::DnsAccessLists->permits([$grant],['services.dns:write']),'Other page grant disclosed access lists.');
}
requireAcl(!AccessListForm::Apply->permission()->permits(['page-services-dnsresolver-acls'],['services.dns:read']),'Read scope allowed activation.');
requireAcl(array_keys(AccessListForm::Edit->schema()['choiceLabels']['action']) === array_keys(AccessLists::ACTIONS),'Action choices differ.');
AccessLists::change($doc,$current(),$first['id'],null);
requireAcl(count(ResolverSettings::fromDocument($doc)->hosts)===1 && array_column(AccessLists::draft($doc)['rows'],'id') === [$second['id']],'Removal changed another setting.');
echo "Resolver access list storage, canonical IPv4/IPv6 prefixes, six actions, rule precedence, grants and apply boundaries passed.\n";
