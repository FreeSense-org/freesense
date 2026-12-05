<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\Servers\MsChap;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function mschapCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
$hex = static fn(string $bytes): string => strtoupper(bin2hex($bytes));

// FIPS 46 worked example, so the DES here is DES.
mschapCheck($hex(MsChap::desEncrypt(hex2bin('133457799BBCDFF1'), hex2bin('0123456789ABCDEF'))) === '85E813540F0AB405', 'DES known answer.');
mschapCheck($hex(MsChap::desEncrypt(hex2bin('0101010101010101'), hex2bin('95F8A5E5DD31D900'))) === '8000000000000000', 'DES variable plaintext known answer.');

// RFC 2759 section 9.2 and RFC 2433 section 9: the published test values.
mschapCheck($hex(MsChap::ntPasswordHash('clientPass')) === '44EBBA8D5312B8D611474411F56989AE', 'NtPasswordHash of the RFC 2759 example.');
mschapCheck($hex(MsChap::ntPasswordHash('Clientpass')) !== '44EBBA8D5312B8D611474411F56989AE', 'The hash is case sensitive.');
$authenticator = hex2bin('5B5D7C7D7B3F2F3E3C2C602132262628');
$peer = hex2bin('21402324255E262A28295F2B3A337C7E');
mschapCheck($hex(MsChap::challengeHash($peer, $authenticator, 'User')) === 'D02E4386BCE91226', 'ChallengeHash of the RFC 2759 example.');
$response = MsChap::ntResponseV2($authenticator, $peer, 'User', 'clientPass');
mschapCheck($hex($response) === '82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF', 'NT-Response of the RFC 2759 example.');
mschapCheck(MsChap::authenticatorResponse('clientPass', $response, $peer, $authenticator, 'User') === 'S=407A5589115FD0D6209F510FE9C04566932CDA56',
	'Authenticator response of the RFC 2759 example.');
mschapCheck(MsChap::authenticatorResponse('clientPasS', $response, $peer, $authenticator, 'User') !== 'S=407A5589115FD0D6209F510FE9C04566932CDA56', 'A wrong password changes the proof.');
// RFC 2433 appendix: v1 response of "MyPw" to challenge 102DB5DF085D3041.
mschapCheck($hex(MsChap::challengeResponse(hex2bin('102DB5DF085D3041'), MsChap::ntPasswordHash('MyPw'))) === '4E9D3C8F9CFD385D5BF4D3246791956CA4C351AB409A3D61',
	'The MS-CHAPv1 response of "MyPw" (RFC 2433).');
// A password that is not UTF-8 is hashed byte by byte rather than refused.
mschapCheck(strlen(MsChap::ntPasswordHash("\xFF\xFE")) === 16, 'Invalid UTF-8 still hashes.');
echo "MS-CHAP calculation checks passed.\n";
