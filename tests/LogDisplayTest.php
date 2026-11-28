<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Firewall\FilterLog\FilterLogRaw;
use FreeSense\Firewall\FilterLog\FilterLogRecord;
use FreeSense\Http\Logs\FilterLogView;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\Logs\LogDisplayForm;
use FreeSense\Web\LogDisplay;
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function verifyDisplay(bool $condition, string $message): void {
	if (!$condition) throw new RuntimeException($message);
}
$doc = ConfigurationDocument::parse('<freesense format="2.0"><syslog><rotatecount>7</rotatecount></syslog></freesense>');
$initial = LogDisplay::draft($doc);
verifyDisplay([$initial['nentries'],$initial['reverse'],$initial['rawfilter'],$initial['filterdescriptions']] === [500,false,false,'off'],'Pinned defaults');
$body = ['nentries'=>200000,'reverse'=>true,'rawfilter'=>true,'filterdescriptions'=>'column','revision'=>$initial['revision']];
$form = new LogDisplayForm();
$schema = $form->schema();
$parse = static fn(array $fields): array => FormInput::read(['CONTENT_TYPE'=>'application/json'],$schema,json_encode($fields,JSON_THROW_ON_ERROR));
$saved = LogDisplay::save($doc,$parse($body));
verifyDisplay(str_contains($doc->saveXML(),'<rotatecount>7</rotatecount>') && str_contains($doc->saveXML(),'<filterdescriptions>1</filterdescriptions>'),'Localized save');
try { LogDisplay::save($doc,$body); throw new RuntimeException('Stale settings accepted'); } catch (DomainException) {}
$global = LogDisplay::firewall($doc,false);
verifyDisplay($global === ['entries'=>200000,'limit'=>500,'newestFirst'=>true,'raw'=>true,'descriptions'=>'column'],'Bounded display');
verifyDisplay(!LogDisplay::firewall($doc,true)['raw'],'Live always formatted');
$specific = $doc->getElementsByTagName('syslog')->item(0)->appendChild($doc->createElement('filter_settings'));
foreach (['nentries'=>'9','cronorder'=>'forward','format'=>'formatted'] as $name=>$value) $specific->appendChild($doc->createElement($name,$value));
verifyDisplay(LogDisplay::firewall($doc,false) === ['entries'=>9,'limit'=>9,'newestFirst'=>false,'raw'=>false,'descriptions'=>'column'],'Per-log precedence');
verifyDisplay(FilterLogView::descriptor($doc)['fields']['limit']['default'] === 9,'Central filter default');
verifyDisplay(LogDisplay::save($doc,['revision'=>$saved['revision']] + $initial) === $initial && LogDisplay::firewall($doc,false)['limit'] === 9,'Preserve independent overrides');
foreach ([['nentries'=>4],['nentries'=>200001],['rawfilter'=>1],['filterdescriptions'=>'log'],['resetlogs'=>true]] as $bad) {
	try { $parse($bad + $body); throw new RuntimeException('Invalid settings accepted'); }
	catch (FormError $error) { verifyDisplay($error->status === 422,'Form field error'); }
}
$grant = ['page-diagnostics-logs-settings'];
verifyDisplay(ApiPermission::LogDisplay->permits($grant,['logs:read']) && ApiPermission::EditLogDisplay->permits($grant,['logs:write']),'Settings authorization');
foreach (['page-diagnostics-logs-firewall','api-logs-write','page-diagnostics-logs-firewall-summary'] as $other) {
	verifyDisplay(!ApiPermission::EditLogDisplay->permits([$other],['logs:write']),'Independent settings privilege');
}
verifyDisplay(!ApiPermission::EditLogDisplay->permits($grant,['logs:read']) && !ApiPermission::EditLogDisplay->permits($grant,['logs:write'],true),'Read-only ceiling');
$line = 'Nov 21 08:10:05 firewall filterlog[123]: 3,,,12,em0,match,pass,in,4,0x00,,64,123,0,none,17,udp,28,192.0.2.2,192.0.2.1,43100,33221,0';
$v6 = '<134>1 2026-11-21T08:10:06Z firewall filterlog 124 - - 4,,,23,em1,match,block,out,6,0x00,0x00000,64,ipv6-icmp,58,8,2001:db8::2,2001:db8::1,request,22,1';
$tcp = str_replace(['17,udp','43100,33221,0'],['6,tcp','43100,33221,0,SA'],$line);
foreach ([$line,$v6,$tcp] as $valid) verifyDisplay(FilterLogRaw::line($valid,FilterLogRecord::parse($valid)) === $valid,'Exact recorded metadata');
foreach ([$line . ',unexpected',str_replace('0x00','injected',$line),str_replace('firewall filterlog','<img> filterlog',$line),$v6 . ','] as $unsafe) {
	verifyDisplay(FilterLogRaw::line($unsafe,FilterLogRecord::parse($unsafe)) === null,'Unexpected raw data disclosed');
}
echo "Global and per-log precedence, bounded defaults, stale edits, grants, raw record schema and live formatting passed.\n";
