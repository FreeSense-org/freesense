<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\ActivationJournal;
use FreeSense\Firewall\Automatic\DefaultRuleLogging;
use FreeSense\Firewall\Automatic\ManagementPermit;
use FreeSense\Firewall\Activation\PolicyActivation;
use FreeSense\Firewall\Automatic\RouterAdvertisementPermit;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Http\Logs\DefaultRuleLogForm;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Network\Interfaces\StaticIpv6;
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/fixtures/HostDefaultLines.php';
require __DIR__ . '/fixtures/TestPacketFilter.php';

function defaultLogCheck(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}
$fresh = ConfigurationDocument::parse(ConfigurationStore::INITIAL_XML);
defaultLogCheck(DefaultRuleLogging::fromDocument($fresh)->block && !DefaultRuleLogging::fromDocument($fresh)->pass,'New installation defaults');
$empty = ConfigurationDocument::parse('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan></interfaces></freesense>');
$emptyCandidate = SavedCandidate::fromDocument($empty);
DefaultRuleLogging::save($empty,['logdefaultblock'=>false,'logdefaultpass'=>true]+DefaultRuleLogging::fromDocument($empty)->draft());
$noPermits = SavedCandidate::fromDocument($empty);
defaultLogCheck($noPermits->input()['default_logging'] === ['pass'=>true] && $noPermits->text !== $emptyCandidate->text
	&& withoutHostDefaults(preg_replace('/^#.*\n/m','',$noPermits->text)) === withoutHostDefaults($emptyCandidate->text)
	&& str_contains($noPermits->text, 'pass out log inet from (self)'),'Review binds a pass-only change even without control permits');
DefaultRuleLogging::save($empty,['logdefaultblock'=>true,'logdefaultpass'=>false]+DefaultRuleLogging::fromDocument($empty)->draft());
defaultLogCheck(SavedCandidate::fromDocument($empty)->input()['default_logging'] === ['block'=>true],'Block-only selection clears pass logging');
$xml = '<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
	. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan></interfaces><syslog><filter_settings/><nologbogons/></syslog>'
	. '<firewall><rule id="'.str_repeat('a',32).'" enabled="true" action="block" source="any" destination="any"/>'
	. '<rule id="'.str_repeat('b',32).'" enabled="true" action="pass" family="inet6" log="true" source="any" destination="any"/></firewall></freesense>';
$doc = ConfigurationDocument::parse($xml);
StaticIpv6::save($doc,'2001:db8:1::1/64','2001:db8:2::1/64','fe80::1');
$historical = SavedCandidate::fromDocument($doc);
$replay = static fn(array $input): SavedCandidate => SavedCandidate::fromInput($historical->ruleRevision,$historical->natRevision,$input);
defaultLogCheck(!isset($historical->input()['default_logging']) && $replay($historical->input())->text === $historical->text,'Historical immutable replay');
$old = DefaultRuleLogging::fromDocument($doc)->draft();
$values = ['logdefaultblock'=>true,'logdefaultpass'=>true,'revision'=>$old['revision']];
$schema = (new DefaultRuleLogForm())->schema();
$parse = static fn(array $body): array => FormInput::read(['CONTENT_TYPE'=>'application/json'],$schema,json_encode($body,JSON_THROW_ON_ERROR));
DefaultRuleLogging::save($doc,$parse($values));
$candidate = SavedCandidate::fromDocument($doc);
defaultLogCheck($replay($candidate->input())->text === $candidate->text && $candidate->input()['default_logging'] === ['block'=>true,'pass'=>true],'Journaled selected defaults');
defaultLogCheck(str_contains($candidate->text,'block drop log all') && str_contains($candidate->text,'pass out log quick on em1 inet proto udp')
	&& str_contains($candidate->text,'pass in log quick on em0 inet6 proto ipv6-icmp')
		&& str_contains($candidate->text,'pass out log quick on em1 inet6 proto ipv6-icmp'),'Default controlled permits');
defaultLogCheck(str_contains($candidate->text,'block drop in quick on em0 inet ') && str_contains($candidate->text,'pass in log quick on em0 inet6 from any to any')
	&& str_contains($doc->saveXML(),'<nologbogons/>'),'Preserve explicit rule choices and other flags');
defaultLogCheck(str_contains(SavedCandidate::previewRules($doc,[]),'block drop log all'),'Unsaved rules preview uses the configured deny');
$permit = ManagementPermit::fromInput(['device'=>'em0','address'=>'192.0.2.1','prefix'=>24,'client'=>'192.0.2.2','port'=>8443]);
defaultLogCheck(str_starts_with($permit->render($candidate->logging),'pass in log quick')
	&& str_contains($permit->render($candidate->logging),'block drop in quick'),'Paired permit isolated from its explicit guard');
$ra = RouterAdvertisementPermit::fromInput(['device'=>'em0','network'=>'2001:db8:1::/64','source'=>'fe80::1','configuration'=>str_repeat('a',64)]);
$rendered = $ra->render($candidate->logging);
defaultLogCheck(substr_count($rendered,'pass in log quick') === 3 && substr_count($rendered,'pass out log quick') === 3
	&& substr_count($rendered,'block drop ') === 5 && !str_contains($rendered,'block drop log'),'RA permits isolated from explicit guards');
foreach ([[],null,['block'=>false],['pass'=>1],['block'=>true,'nat'=>true]] as $invalid) {
	try { $replay($historical->input()+['default_logging'=>$invalid]); throw new LogicException('Invalid journal accepted'); } catch (InvalidArgumentException) {}
}
try { DefaultRuleLogging::save($doc,$values); throw new LogicException('Stale form accepted'); } catch (DomainException) {}
foreach ([['logdefaultpass'=>'true'],['logdefaultblock'=>1],['logsnort2c'=>true],['default_log_level'=>'debug']] as $invalid) {
	try { $parse($invalid+$values); throw new LogicException('Invalid form accepted'); } catch (FormError $error) { defaultLogCheck($error->status === 422,'Field error'); }
}
$dir = realpath(sys_get_temp_dir()) . '/fs12-default-rule-log-' . bin2hex(random_bytes(8)); mkdir($dir,0700);
try {
	$store = new ConfigurationStore($dir);
	$store->save($xml);
	$kernel = new TestPacketFilter(); $service = new PolicyActivation($store,new ActivationJournal($dir),$kernel);
	$digest = static fn(): string => hash('sha256',SavedCandidate::fromDocument($store->document())->text);
	$before = $service->apply($digest()); $native = $kernel->native;
	(new DefaultRuleLogForm())->execute($store,$values,static function (): void {});
	$after = $digest();
	defaultLogCheck($before !== $after && $kernel->native === $native && $service->status()['active_sha256'] === $before,'Save did not clear live policy isolation');
	try { $service->apply($before); throw new LogicException('Stale pre-change digest accepted'); } catch (DomainException) {}
	defaultLogCheck($service->apply($after) === $after && $service->rollback($after) === $before,'Reviewed apply and rollback');
	$kernel->reset();
	defaultLogCheck($service->recover() === $before && $kernel->native === $native,'Cold recovery of prior silent generation');
} finally { foreach (glob($dir.'/*') as $path) unlink($path); rmdir($dir); }
echo "Fresh and previous logging defaults, data-plane rule isolation, immutable replay, stale review, apply, rollback and cold recovery passed.\n";
