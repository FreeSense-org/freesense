<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Firewall\VirtualIpForm;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Validation\TextFormat;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
$directory = rtrim(sys_get_temp_dir(), '/').'/vip-forms-'.bin2hex(random_bytes(8));
mkdir($directory,0700);
try {
	$store = new ConfigurationStore($directory);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		.'<wan><enable/><if>em1</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet><upstream4>198.51.100.254</upstream4></wan></interfaces></freesense>');
	$revision = VirtualIps::draft($store->document())['revision'];
	$allow = static fn(DOMDocument $doc) => true;
	$add = static fn(string $role,string $address,string $revision) => VirtualIpForm::Create->execute($store,compact('role','address','revision'),$allow);
	$a = $add('lan','192.0.2.3',$revision);
	$b = $add('wan','198.51.100.3',$a['revision']);
	if (array_keys($a)!==['revision','id'] || array_keys($b)!==array_keys($a)) throw new RuntimeException('A single row response exposed the catalog.');
	$before = $store->read();
	$expectError = static function(callable $op, int $code, ?string $field=null) use ($store,$before): void {
		try { $op(); } catch (FormError $error) {
			if ($error->status===$code && ($field===null || isset($error->fields[$field])) && $store->read()===$before) return;
			throw $error;
		}
		throw new RuntimeException('Expected a rejected operation.');
	};
	$expectError(fn()=>$add('lan','192.0.2.4',$revision),409);
	$expectError(fn()=>$add('lan','192.0.2.1',$b['revision']),422,'address');
	$expectError(fn()=>$add('wan','198.51.100.254',$b['revision']),422,'address');
	$expectError(fn()=>$add('wan','198.51.100.3',$b['revision']),422,'address');
	foreach (VirtualIpForm::cases() as $operation) {
		$expectError(fn()=>$operation->execute($store,['revision'=>$b['revision']],static function(): never { throw new FormError(403,'forbidden','Forbidden'); }),403);
	}
	foreach (['192.0.2.4'=>true, '2001:db8::4'=>true, 'fe80::1'=>false, 'ff02::1'=>false, '192.0.2.4/24'=>false] as $value=>$valid) {
		if (TextFormat::RoutedHost->accepts($value)!==$valid) throw new RuntimeException('Invalid host format classification.');
	}
	$one = VirtualIpForm::editor($store->document(),VirtualIpForm::PATH.'/edit/'.$a['id'])->packet()['body']['data'];
	if (array_keys($one)!==['revision','row','defaults'] || $one['row']['id']!==$a['id']) throw new RuntimeException('Wrong edit projection.');
	$c = VirtualIpForm::Edit->execute($store,['id'=>$a['id'],'revision'=>$b['revision'],'address'=>'192.0.2.4','role'=>'lan','description'=>'Lab & test'],$allow);
	$d = VirtualIpForm::Remove->execute($store,['id'=>$a['id'],'revision'=>$c['revision']],$allow);
	$list = VirtualIpForm::listing($store,$store->document())->packet()['body']['data'];
	if ($list['revision']!==$d['revision'] || array_column($list['addresses'],'id')!==[$b['id']] || $list['confirmed']['addresses']!==[]) {
		throw new RuntimeException('The single-row edit changed another entry or reported an unapplied address.');
	}
	echo "Virtual IP form row isolation, under-lock grants, read projections and host validation passed.\n";
} finally {
	foreach (new DirectoryIterator($directory) as $file) if ($file->isFile()) unlink($file->getPathname());
	rmdir($directory);
}
