<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dns\HostOverrideCatalog;
use FreeSense\Dns\ResolverSettings;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\Dns\HostOverrideForm;
use FreeSense\Http\ScalarInput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function hostCheck(bool $ok, string $message): void {
	if (!$ok) { throw new RuntimeException($message); }
}
function hostReject(callable $run, int $code, ?string $field = null): void {
	try { $run(); } catch (FormError $error) {
		hostCheck($error->status === $code && ($field === null || isset($error->fields[$field])), $error->getMessage());
		return;
	}
	throw new RuntimeException('Expected host override refusal.');
}

$dir = sys_get_temp_dir() . '/fs12-dns-hosts-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save('<freesense format="2.0"><unbound><enable/><hosts><host>printer</host><domain>office.test</domain>'
		. '<ip>192.0.2.9</ip><descr>Printer &amp; queue</descr></hosts><forwarder>192.0.2.53</forwarder></unbound><other>keep</other></freesense>');
	$draft = fn(): array => HostOverrideCatalog::snapshot($store->document());
	$form = HostOverrideForm::Create;
	$submit = static function (HostOverrideForm $form, array $body, ?Closure $authorize = null) use ($store): array {
		$values = FormInput::read(['CONTENT_TYPE'=>'application/json'], $form->schema(), json_encode($body, JSON_THROW_ON_ERROR));
		return $form->execute($store,$values,$authorize ?? static fn() => null);
	};
	$initial = $draft();
	$base = ['revision'=>$initial['revision'],'domain'=>'lab.test','addresses'=>['192.0.2.30','2001:db8::30'],'description'=>'Lab & VPN',
		'aliases'=>[['host'=>'gate','domain'=>'lab.test','description'=>'Gateway'],['domain'=>'lab2.test','description'=>'Zone apex']]];
	$aliasSchema = ScalarInput::validateDescriptor($form->schema()['fields']['aliases']);
	hostCheck(count($aliasSchema['items']['fields']) === 3, 'Registered repeated fields missing.');
	foreach ([['nested' => ['type' => 'record','required' => true,'fields' => []]], ['file' => ['type' => 'file','required' => true]],
		['constructor' => ['type' => 'boolean','required' => true]], ['missing' => ['type' => 'boolean']]] as $badMembers) {
		try { ScalarInput::validateDescriptor(['type' => 'record','fields' => $badMembers]); throw new RuntimeException('Invalid record schema accepted.'); }
		catch (InvalidArgumentException) {}
	}
	try { FormInput::limits(['encoding'=>'multipart','fields'=>['aliases'=>$aliasSchema]]); throw new RuntimeException('Multipart accepted records.'); }
	catch (InvalidArgumentException) {}
	foreach ([['addresses'=>['2001:db8::30','2001:db8:0::30']],['addresses'=>['192.0.2.30/32']],['addresses'=>[]],
		['domain'=>'example.test.'],['host'=>'x.y'],['description'=>"row\nbreak"],
		['aliases'=>[['host'=>'bad.','domain'=>'x.test','description'=>'']]],
		['aliases'=>[['domain'=>'x.test','description'=>'','unknown'=>'value']]],
		['aliases'=>[['domain'=>str_repeat('a',63).'.'.str_repeat('b',63).'.'.str_repeat('c',63).'.'.str_repeat('d',60),
			'host'=>'large','description'=>'']]]] as $change) {
		hostReject(fn() => $submit($form,$change+$base),422,array_key_first($change));
	}
	hostReject(fn() => $submit($form,['aliases'=>[['host'=>'PRINTER','domain'=>'office.test','description'=>'']]]+$base),422,'aliases');
	hostReject(fn() => $submit($form,$base,static fn() => throw new FormError(403,'forbidden','Access withdrawn.')),403);
	hostCheck($draft() === $initial,'Refused write changed stored DNS.');
	$result = $submit($form,$base);
	hostCheck(array_keys($result) === ['revision','id'] && count($draft()['rows']) === 2,'Unexpected receipt or catalog length.');
	hostReject(fn() => $submit($form,$base),409);
	$now = ResolverSettings::fromDocument($store->document());
	hostCheck($now->hosts['gate.lab.test'] === ['192.0.2.30','2001:db8::30'] && $now->hosts['lab2.test'] === $now->hosts['lab.test'], 'Native projection lost aliases.');
	$before = $draft();
	$store->editDocument(static fn(DOMDocument $doc) => ResolverSettings::replaceForwarders($doc,$now->forwarding()['revision'],['192.0.2.54'],[]));
	hostCheck($draft() === $before,'Unrelated forwarder change invalidated a host editor.');
	$changed = $submit(HostOverrideForm::Edit,['id'=>$result['id'],'revision'=>$before['revision'],'host'=>'gateway']+$base);
	hostCheck($changed['id'] !== $result['id'] && $draft()['revision'] === $changed['revision'], 'Rename receipt mismatched stored state.');
	$delete = HostOverrideForm::Remove;
	hostReject(fn() => $submit($delete,['id'=>$changed['id'],'revision'=>$before['revision']]),409);
	$submit($delete,['id'=>$changed['id'],'revision'=>$changed['revision']]);
	hostCheck($draft() === $initial && str_contains($store->read(),'<other>keep</other>') && str_contains($store->read(),'192.0.2.54'), 'Deletion modified unrelated input.');
	$general = ['page-services-dnsresolver']; $edit = ['page-services-dnsresolver-edithost']; $rw = ['services.dns:write']; $ro = ['services.dns:read'];
	hostCheck($form->permission()->permits($edit,$rw) && !$form->permission()->permits($general,$rw)
		&& $delete->permission()->permits($general,$rw) && !$delete->permission()->permits($edit,$rw)
		&& !$form->permission()->permits($edit,$ro) && !$form->permission()->permits($edit,$rw,true)
		&& ApiPermission::Resolver->permits($general,$ro), 'Pinned resolver page grants changed.');
	echo "DNS host forms passed structured JSON validation, scoped grants, atomic revisions, aliases and independent edits.\n";
} finally {
	foreach (glob($dir.'/*') as $file) { unlink($file); }
	rmdir($dir);
}
