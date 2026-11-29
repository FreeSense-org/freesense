<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Dhcp\LeasePage;
use FreeSense\Http\Dhcp\DhcpLeaseView;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
$config = ['id'=>1,'subnet'=>'192.0.2.0/24','reservations'=>[['ip-address'=>'192.0.2.5','client-id'=>'01:02:03']]];
$record = ['ip-address'=>'192.0.2.5','hw-address'=>'02:00:00:00:00:01','client-id'=>'01:02:03','subnet-id'=>1,'valid-lft'=>30,'cltt'=>100,'state'=>0,'hostname'=>'private.example'];
$outside = ['ip-address'=>'198.51.100.1'] + $record;
$read = static fn(array $rows, ?string $after = null) => LeasePage::read(['result'=>$rows === [] ? 3 : 0, 'arguments'=>['leases'=>$rows]], [$config],$after,1,131);
$native = $read([$record,$outside]);
if ($native['next'] !== '192.0.2.5' || $native['leases'][0]['state'] !== 'expired' || !$native['leases'][0]['reserved']
	|| isset($native['leases'][0]['client-id']) || $read([$outside],'192.0.2.5')['leases'] !== [] || $read([])['next'] !== null) {
	throw new RuntimeException('Lease snapshot failed expiry, privacy, scope or paging.');
}
foreach ([[$outside,$record], [$record,$record], [array_replace($record,['hostname'=>'ok','state'=>'0'])]] as $invalid) {
	try {
		$read($invalid);
		throw new LogicException('Malformed native page was accepted.');
	} catch (RuntimeException) {}
}
$requests = 0;
$caller = static function (array $values) use (&$requests): array { ++$requests; return $values; };
if (DhcpLeaseView::snapshot(DhcpLeaseView::PATH . '?after=192.0.2.5&limit=1', $caller)->packet()['status'] !== 200
	|| DhcpLeaseView::snapshot(DhcpLeaseView::PATH . '?limit=101', $caller)->packet()['status'] !== 422
	|| DhcpLeaseView::snapshot(DhcpLeaseView::PATH . '?after=::1', $caller)->packet()['status'] !== 422
	|| DhcpLeaseView::snapshot(DhcpLeaseView::PATH . '?limit=1&limit=2', $caller)->packet()['status'] !== 400 || $requests !== 1) {
	throw new RuntimeException('The lease reader ran without validating a single typed page request.');
}

$exactReader = static fn(array $values) => LeasePage::read(['result'=>0,'arguments'=>['leases'=>[$record]]],
	[$config],$values['after'],1,131,$values['includeReservation'] ?? false);
$activeMapping = ['id'=>str_repeat('a',32),'address'=>'192.0.2.5','clientId'=>'01:02:03'];
if (DhcpLeaseView::reservedMapping('192.0.2.5',[$activeMapping],$exactReader) !== $activeMapping
	|| isset($native['leases'][0]['reservation'])
	|| DhcpLeaseView::snapshot(DhcpLeaseView::PATH.'?includeReservation=true',$exactReader)->packet()['status'] !== 400) {
	throw new RuntimeException('Private reservation lookup failed or exposed the client identifier.');
}
foreach ([array_replace($activeMapping,['clientId'=>'01:02:04']),$activeMapping + ['mac'=>'02:00:00:00:00:01']] as $pending) {
	try {
		DhcpLeaseView::reservedMapping('192.0.2.5',[$pending],$exactReader);
		throw new LogicException('A different reservation with the same address matched.');
	} catch (FreeSense\Http\FormError $error) {
		if ($error->status !== 404) throw $error;
	}
}
echo "DHCP lease ordering, paging, privacy, expiry and typed read request passed.\n";
