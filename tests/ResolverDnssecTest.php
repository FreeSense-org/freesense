<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Dns\{DnssecTrust,ResolverConfig,ResolverOptions,ResolverSettings};
use FreeSense\Http\Dns\ResolverOptionsForm;
use FreeSense\Http\ScalarInput;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__).'/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';
function dnssecCheck(bool $ok, string $message): void { if (!$ok) throw new RuntimeException($message); }
$doc = ConfigurationDocument::parse('<freesense format="2.0"><unbound><enable/><forward_tls_upstream/><forwarder>192.0.2.5#default.dns</forwarder>'
	.'<domainoverrides><domain>corp.example</domain><ip>192.0.2.6</ip><forward_tls_upstream/><tls_hostname>internal.dns</tls_hostname></domainoverrides></unbound></freesense>');
$settings = static fn()=>ResolverSettings::fromDocument($doc)->serviceSettings();
$compile = static fn()=>ResolverConfig::fromDocument($doc,IfconfigFixture::snapshot(''))->render('/var/run/freesense-resolver');
$options = static fn()=>ResolverOptions::snapshot($doc);
$set = static fn(array $flags)=>ResolverOptions::replace($doc,['revision'=>$options()['revision']] + $flags);
$before = $settings();
dnssecCheck($before['dnssec'] === false && $before['revision'] === hash('sha256','{"enabled":true,"interfaces":["lo0"],"outgoing":["all"],"strictout":false}'), 'Existing general revision changed.');
$originalText = $compile();
dnssecCheck(!str_contains($originalText,'anchor') && !str_contains($originalText,'domain-insecure'), 'Default resolver changed.');
$originalOptions = $options();
$form = (new ResolverOptionsForm())->schema($doc);
$check = ScalarInput::validateDescriptor($form['fields']['dnssecstripped']);
foreach ([[true,false],['true',true]] as [$value,$multipart]) {
	try { ScalarInput::normalize($value,$check,$multipart); throw new LogicException('Wire validator accepted an unavailable true value.'); }
	catch (InvalidArgumentException $expected) {}
}
dnssecCheck(ScalarInput::normalize('false',$check,true) === false,'Expected off to remain available.');
try { $set(['dnssecstripped'=>true]); throw new LogicException('Saved harden with validator disabled.'); }
catch (InvalidField $expected) { dnssecCheck($expected->field === 'dnssecstripped', 'Wrong field error.'); }
$enabled = ResolverSettings::replaceService($doc,$before['revision'],true,['lo0'],true);
dnssecCheck($enabled['dnssec'] && $options() === $originalOptions,'General changed advanced settings.');
try { ResolverSettings::replaceService($doc,$before['revision'],true,['lo0'],false); throw new LogicException('Accepted stale DNSSEC edit.'); }
catch (DomainException $expected) {}
dnssecCheck(ResolverSettings::replaceService($doc,$enabled['revision'],true,['lo0']) === $enabled,'Legacy client lost saved validator.');
$offFlags = $compile();
foreach (ResolverOptions::DNSSEC as $directive) dnssecCheck(str_contains($offFlags,"$directive: no\n"), 'Advanced defaults changed.');
$selected = $set(['prefetchkey'=>true,'dnssecstripped'=>true,'aggressivensec'=>true]);
$text = $compile();
foreach (['module-config: "validator iterator"','auto-trust-anchor-file: "'.DnssecTrust::file().'"',
	'domain-insecure: "corp.example."','forward-addr: 192.0.2.5@853#default.dns','forward-addr: 192.0.2.6@853#internal.dns'] as $line) {
	dnssecCheck(str_contains($text,$line."\n"),'Missing expected DNSSEC/TLS directive.');
}
dnssecCheck(!str_contains($text,'domain-insecure: "."') && substr_count($text,'domain-insecure:') === 1,'Default-forwarder validation lost.');
foreach (ResolverOptions::DNSSEC as $directive) dnssecCheck(str_contains($text,"$directive: yes\n"), 'Advanced selection lost.');
ResolverSettings::replaceService($doc,$enabled['revision'],true,['lo0'],false);
dnssecCheck($settings() === $before && $selected === $options() && $compile() === $originalText,'Disabling validation changed unrelated settings or native config.');
$ds = '. IN DS 2 8 2 '.str_repeat('A',64);
dnssecCheck(DnssecTrust::records("$ds\n\ncertificate\n") === "$ds\n",'Invalid offline bootstrap record.');
foreach (['',$ds."\n".$ds,'synthetic.local '.substr($ds,2),'. IN DS 2 8 4 '.str_repeat('0',64)] as $bad) {
	try { DnssecTrust::records($bad);throw new LogicException('Invalid bootstrap data accepted.'); }
	catch (RuntimeException $expected) {}
}
foreach (['<dnssec>on</dnssec>','<dnssec/><dnssec/>','<aggressivensec>yes</aggressivensec>','<prefetchkey/><prefetchkey/>'] as $bad) {
	try {ResolverSettings::fromDocument(ConfigurationDocument::parse('<freesense format="2.0"><unbound>'.$bad.'</unbound></freesense>'));
		throw new LogicException('Malformed DNSSEC XML accepted.');}
	catch (InvalidArgumentException $expected) {}
}
echo "DNSSEC validation, independent revisions, optional wire fields, TLS overrides, strict XML and offline root anchors passed.\n";

