<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\CaptivePortal\Runtime\PortalDatabase;
use FreeSense\CaptivePortal\Voucher\Modulus64;
use FreeSense\CaptivePortal\Voucher\VoucherAuthority;
use FreeSense\CaptivePortal\Voucher\VoucherCodec;
use FreeSense\CaptivePortal\Voucher\VoucherKeys;
use FreeSense\CaptivePortal\Voucher\VoucherLedger;
use FreeSense\CaptivePortal\VoucherSettings;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$expect = static function (bool $matched, string $what): void {
	if (!$matched) throw new RuntimeException("Unexpected voucher result: $what");
};

// Unsigned 64 bit arithmetic against known values (2^64 - 59 is prime, so Fermat holds).
$prime = -59;
$modulus = new Modulus64($prime);
$expect($modulus->power(2, Modulus64::subtract($prime, 1)) === 1, 'Fermat on a modulus above 2^63');
$expect($modulus->multiply(-60, -60) === 1, '(n-1)^2');
$expect((new Modulus64(1000003))->power(3, 20) === (int)(3 ** 20 % 1000003), 'small power');
$expect(Modulus64::shift(-1, 63) === 1 && Modulus64::bits(-1) === 64, 'unsigned shift');

// A generated pair has a 64 bit modulus, round trips through its PEM forms and signs what its public key recovers.
for ($i = 0; $i < 5; ++$i) {
	$pair = VoucherKeys::generate($i === 0 ? 65537 : 12345 * 2 + 1);
	$public = VoucherKeys::publicKey($pair['public']);
	$private = VoucherKeys::privateKey($pair['private']);
	$expect($public['n'] === $private['n'] && Modulus64::bits($public['n']) === 64 && $public['e'] === $private['e'], 'key pair');
	$n = new Modulus64($public['n']);
	$message = random_int(1, PHP_INT_MAX >> 1);
	$expect($n->power($n->power($message, $private['d']), $public['e']) === $message, 'RSA round trip');
}
$expect(str_contains($pair['private'], 'BEGIN RSA PRIVATE KEY') && str_contains($pair['public'], 'BEGIN PUBLIC KEY'), 'PEM labels of 1.2');
// OpenSSL reads our structures as RSA keys (the forms 1.2 and its voucher program used).
if (extension_loaded('openssl')) {
	$loaded = openssl_pkey_get_public($pair['public']);
	$expect($loaded !== false && openssl_pkey_get_details($loaded)['bits'] === 64, 'OpenSSL reads the public key');
}

$charset = VoucherSettings::DEFAULTS['charset'];
$codec = new VoucherCodec($charset, 16, 10, 5, 987654321);
$codes = [];
foreach ([[1, 1], [1, 2], [200, 1023], [65534, 7]] as [$roll, $ticket]) {
	$code = $codec->encode($roll, $ticket, $pair['private']);
	$expect($codec->decode($code, $pair['public']) === ['roll' => $roll, 'ticket' => $ticket], "round trip $roll/$ticket");
	$codes[$code] = true;
}
$expect(count($codes) === 4, 'distinct codes');
$refused = static function (Closure $operation) use ($expect): void {
	try {
		$operation();
	} catch (InvalidArgumentException) {
		return;
	}
	$expect(false, 'a refused code was accepted');
};
$code = $codec->encode(3, 4, $pair['private']);
$refused(fn() => $codec->decode($code . '1', $pair['public']));
$refused(fn() => $codec->decode(strrev($code), $pair['public']));
$refused(fn() => (new VoucherCodec($charset, 16, 10, 5, 42))->decode($code, $pair['public']));
$refused(fn() => $codec->encode(1, 1024, $pair['private']));

// The authority: redeem, reuse while running, expiry, test mode and a seeded ledger.
$doc = new DOMDocument();
$doc->loadXML('<freesense format="2.0"><captiveportal><guest><zoneid>2</zoneid></guest></captiveportal></freesense>');
VoucherSettings::save($doc, 'guest', ['enable' => true, 'charset' => $charset, 'rollbits' => '16', 'ticketbits' => '10', 'checksumbits' => '5',
	'magic' => '987654321', 'publickey' => $pair['public'], 'privatekey' => $pair['private'], 'descrmsgnoaccess' => 'No', 'descrmsgexpired' => 'Over']);
$db = new PortalDatabase(':memory:');
$ledger = new VoucherLedger($db);
$authority = new VoucherAuthority($ledger);
VoucherSettings::saveRoll($doc, 'guest', null, ['number' => '1', 'count' => '5', 'minutes' => '10', 'descr' => 'Lobby'], null, 1000);
$codec = VoucherAuthority::codec(VoucherSettings::read($doc, 'guest'));
$export = VoucherAuthority::export($doc, 'guest', 1, 5);
$expect(preg_match_all('/^"([^"]+)"$/m', $export, $match) === 5, 'export holds five codes');
[$first, $second] = $match[1];
$test = $authority->redeem($doc, 'guest', $first, 1000, true);
$expect($test['minutes'] === 10 && str_contains(implode("\n", $test['lines']), '(1/1) good for 10 Minutes')
	&& str_contains(end($test['lines']), 'Access granted for 10 Minutes'), 'test mode lines');
$expect(!$ledger->used('guest', 1, 1), 'test mode marks nothing');
$both = $authority->redeem($doc, 'guest', "$first $second", 1000);
$expect($both['minutes'] === 20 && $both['voucher'] === $first && $ledger->used('guest', 1, 2), 'two codes add up');
$again = $authority->redeem($doc, 'guest', $first, 1000 + 300);
$expect($again['minutes'] === 15, 'the first code stays usable with the remaining time');
$expect($authority->redeem($doc, 'guest', $second, 1100)['minutes'] === -1, 'the second code is used up');
$expect($authority->redeem($doc, 'guest', $first, 1000 + 1201)['minutes'] === -1, 'expired');
$expect($authority->redeem($doc, 'guest', "{$match[1][2]} nonsense1", 1000)['minutes'] === 0, 'one bad code refuses all');
$expect(!$ledger->used('guest', 1, 3), 'a refused login marks nothing');
$expect($authority->redeem($doc, 'guest', $codec->encode(1, 6, $pair['private']), 1000)['minutes'] === 0, 'ticket beyond the roll');
$expect($authority->expire($doc, 'guest', $match[1][3]) === [$match[1][3]] && $ledger->used('guest', 1, 4), 'expire');
$expect(count($ledger->active($doc, 'guest', 1000)) === 1, 'one active voucher');

// Saving an unchanged count writes the runtime state into the configuration; a fresh ledger is seeded from it.
VoucherSettings::saveRoll($doc, 'guest', 0, ['number' => '1', 'count' => '5', 'minutes' => '10', 'descr' => 'Lobby'], $ledger->state($doc, 'guest', 1), 1001);
$fresh = new VoucherLedger(new PortalDatabase(':memory:'));
$expect($fresh->state($doc, 'guest', 1)['used'] === $ledger->bitmap('guest', 1) && $fresh->used('guest', 1, 1) && $fresh->used('guest', 1, 4)
	&& $fresh->running('guest', $first, 1002) !== null, 'seeded from the configuration');
$result = VoucherSettings::saveRoll($doc, 'guest', 0, ['number' => '1', 'count' => '6', 'minutes' => '10', 'descr' => ''], null, 1002);
$expect($result['reset'] === true, 'a new count marks all unused');

foreach ([['number' => '65535', 'count' => '1', 'minutes' => '1'], ['number' => '2', 'count' => '1024', 'minutes' => '1'],
	['number' => '2', 'count' => '1', 'minutes' => '0'], ['number' => '1', 'count' => '1', 'minutes' => '1']] as $bad) {
	try {
		VoucherSettings::saveRoll($doc, 'guest', null, $bad, null, 1);
		$expect(false, 'a bad roll was saved');
	} catch (InvalidField) {
	}
}
echo "Captive portal vouchers: OK\n";
