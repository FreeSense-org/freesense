<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Fleet\OverlayPlan;
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function check(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function refuses(Closure $operation): void {
	try { $operation(); } catch (DomainException) { return; }
	throw new RuntimeException('Invalid Fleet overlay was accepted.');
}
$controller = sodium_crypto_box_keypair();
$node = sodium_crypto_box_keypair();
$second = sodium_crypto_box_keypair();
$db = ['identity'=>['prefix'=>'fd11223344556677','private'=>base64_encode(sodium_crypto_box_secretkey($controller)),
	'public'=>base64_encode(sodium_crypto_box_publickey($controller))],
	'nodes'=>[['host'=>16,'public'=>base64_encode(sodium_crypto_box_publickey($node))]]];
$one = OverlayPlan::controller($db, 51830);
check($one->address === 'fd11:2233:4455:6677::1' && $one->port === 51830, 'Invalid controller allocation.');
$db['nodes'][] = ['host'=>17,'public'=>base64_encode(sodium_crypto_box_publickey($second))];
$two = OverlayPlan::controller($db, 51830);
check($two->previous($one->receipt())?->receipt() === $one->receipt(), 'An additive failure must preserve previous peers.');
check($one->previous($two->receipt()) === null && !str_contains(json_encode($two->receipt()), $db['identity']['private']), 'Unsafe rollback receipt.');
$identity = ['local_private_key'=>base64_encode(sodium_crypto_box_secretkey($node)), 'membership'=>[
	'overlay'=>'fd11:2233:4455:6677::10','allowed_ip'=>$one->address . '/128','controller_key'=>$one->publicKey(),'endpoint'=>'192.0.2.1:51830']];
$local = OverlayPlan::node($identity);
check($local->device === 'wgfleet0' && str_contains($local->configuration(),'PersistentKeepalive = 25'), 'Node transport differs.');
refuses(static fn()=>OverlayPlan::node(['retiring'=>true] + $identity));
foreach (['overlay'=>'2001:db8::1','allowed_ip'=>'fd11:2233:4455:6677::1/64','controller_key'=>$local->publicKey(),'endpoint'=>"192.0.2.1:51830\n"] as $field=>$value) {
	$bad = $identity;
	$bad['membership'][$field] = $value;
	refuses(static fn()=>OverlayPlan::node($bad));
}
$bad = $db;
$bad['nodes'][1]['host'] = 16;
refuses(static fn()=>OverlayPlan::controller($bad, 51830));
$bad['nodes'][1] = ['host'=>17,'public'=>$bad['nodes'][0]['public']];
refuses(static fn()=>OverlayPlan::controller($bad, 51830));
echo "Fleet overlay allocation, key custody, endpoint validation and safe additive recovery passed.\n";
