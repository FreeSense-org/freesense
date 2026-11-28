<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Certificates\AuthorityForm;
use FreeSense\Http\Certificates\AuthorityPage;
use FreeSense\Http\Certificates\CertificateForm;
use FreeSense\Http\Certificates\CertificatePage;
use FreeSense\Http\Certificates\CrlForm;
use FreeSense\Http\Certificates\CrlPage;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\PageCatalog;
use FreeSense\Http\PageTarget;
use FreeSense\Http\Certificates\RenewForm;
use FreeSense\Http\Certificates\RenewPage;
use FreeSense\System\Certificates\PkiSection;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

// Every key and certificate is generated here and discarded; no value is printed.
function formCheck(bool $ok, string $message): void {
	if (!$ok) { throw new RuntimeException($message); }
}
function formRefuse(callable $run, int $status, ?string $field = null, ?string $code = null): void {
	try { $run(); } catch (FormError $error) {
		formCheck($error->status === $status && ($field === null || isset($error->fields[$field])) && ($code === null || $error->reason === $code),
			"Refused with {$error->status} {$error->reason} " . json_encode(array_keys($error->fields)) . ", expected $status $field $code.");
		return;
	}
	throw new RuntimeException("Expected refusal $status.");
}

$dir = sys_get_temp_dir() . '/fs20-certs-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save('<freesense format="2.0"><system><hostname>fw</hostname></system><other>keep</other></freesense>');
	// The configuration without its certificate sections, in canonical form, to prove other sections stay byte-for-byte equal.
	$unrelated = static function () use ($store): string {
		$doc = $store->document();
		foreach (['ca', 'cert', 'crl'] as $tag) {
			foreach (iterator_to_array($doc->getElementsByTagName($tag)) as $node) {
				$node->parentNode->removeChild($node);
			}
		}
		return $doc->C14N();
	};
	$before = $unrelated();
	$submit = static function (BackedEnum $form, array $body, ?Closure $authorize = null) use ($store): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode($body, JSON_THROW_ON_ERROR));
		return $form->execute($store, $values, $authorize ?? static fn() => null);
	};
	$revision = static fn(): string => PkiSection::revision($store->document());
	$read = static fn(object $page, string $path): array => $page->read($store, $store->document(), $path)->packet()['body'];
	$ec = ['keytype' => 'ECDSA', 'ecname' => 'prime256v1', 'digest_alg' => 'sha256'];

	// Registration: write grants only, the registered paths, one schema per command.
	foreach ([...AuthorityForm::cases(), ...CertificateForm::cases(), ...CrlForm::cases(), ...RenewForm::cases()] as $form) {
		formCheck(str_ends_with($form->permission()->value, ':write') && $form->schema()['path'] === $form->path(), "Registration of {$form->value}.");
	}
	formCheck(AuthorityForm::Create->permission() === ApiPermission::EditCertificateAuthorities && CertificateForm::Create->permission() === ApiPermission::EditCertificates
		&& CrlForm::Create->permission() === ApiPermission::EditRevocation
			&& RenewForm::Renew->permission() === ApiPermission::EditCertificateRenewal, 'Each page has its own write grant.');

	// Authorities.
	$create = $submit(AuthorityForm::Create, ['revision' => $revision(), 'method' => 'internal', 'descr' => 'Lab root', 'lifetime' => 3650, 'dn_commonname' => 'Lab Root'] + $ec);
	$root = $create['refid'];
	formCheck(preg_match('/\A[a-f0-9]{13}\z/', $root) === 1 && $create['revision'] === $revision(), 'Authority created with a pinned-style reference.');
	formRefuse(fn() => $submit(AuthorityForm::Create, ['revision' => str_repeat('0', 64), 'method' => 'internal', 'descr' => 'x', 'lifetime' => 10,
		'dn_commonname' => 'x'] + $ec), 409, null, 'revision_conflict');
	formRefuse(fn() => $submit(AuthorityForm::Create, ['revision' => $revision(), 'method' => 'internal', 'descr' => 'x', 'lifetime' => 0,
		'dn_commonname' => 'x'] + $ec), 422, 'lifetime');
	formRefuse(fn() => $submit(AuthorityForm::Create, ['revision' => $revision(), 'method' => 'internal', 'descr' => 'x', 'lifetime' => 10,
		'dn_commonname' => '', 'keytype' => 'RSA', 'keylen' => '1024']), 422, 'keylen');
	formRefuse(fn() => $submit(AuthorityForm::Create, ['revision' => $revision(), 'method' => 'internal', 'descr' => 'x', 'lifetime' => 10,
		'dn_commonname' => '', 'digest_alg' => 'md5']), 422, 'digest_alg');
	formRefuse(fn() => $submit(AuthorityForm::Create, ['revision' => $revision(), 'method' => 'internal', 'descr' => 'x', 'lifetime' => 10,
		'dn_commonname' => '', 'extra' => 1] + $ec), 422);
	formRefuse(fn() => $submit(AuthorityForm::Create, ['revision' => $revision(), 'method' => 'internal', 'descr' => 'x', 'lifetime' => 10,
		'dn_commonname' => ''] + $ec), 422, 'dn_commonname');
	formRefuse(fn() => $submit(AuthorityForm::Create, ['revision' => $revision(), 'method' => 'existing', 'descr' => 'x', 'cert' => 'junk']), 422, 'cert');
	formRefuse(fn() => $submit(AuthorityForm::Create, ['revision' => $revision(), 'method' => 'internal', 'descr' => 'x', 'lifetime' => 10, 'dn_commonname' => 'x'] + $ec,
		static fn() => throw new FormError(403, 'forbidden', 'Access withdrawn.')), 403);
	formCheck(count((new PkiSection($store->document(), 'ca'))->all()) === 1, 'A refused command changed nothing.');
	$submit(AuthorityForm::Edit, ['revision' => $revision(), 'id' => $root, 'descr' => 'Lab root CA', 'trust' => true, 'serial' => 9]);
	$list = $read(new AuthorityPage(), AuthorityForm::PATH)['data'];
	formCheck($list['rows'][0]['descr'] === 'Lab root CA' && $list['rows'][0]['trust'] && $list['rows'][0]['serial'] === 9 && $list['signers'][0]['refid'] === $root
		&& $list['revision'] === $revision() && !str_contains(json_encode($list), 'PRIVATE KEY') && !str_contains(json_encode($list), 'BEGIN CERTIFICATE'), 'Authority list read.');
	$exported = $submit(AuthorityForm::Export, ['id' => $root, 'part' => 'key'])['content'];
	formCheck(str_contains($exported, 'PRIVATE KEY') && str_contains($submit(AuthorityForm::Export, ['id' => $root, 'part' => 'cert'])['content'],
		'BEGIN CERTIFICATE'), 'Authority export.');
	formRefuse(fn() => $submit(AuthorityForm::Export, ['id' => $root, 'part' => 'pfx']), 422, 'part');
	formRefuse(fn() => $submit(AuthorityForm::Export, ['id' => 'abcdef0123456', 'part' => 'cert']), 409, null, 'conflict');

	// Certificates.
	$cert = $submit(CertificateForm::Create, ['revision' => $revision(), 'method' => 'internal', 'descr' => 'Lab web', 'caref' => $root, 'lifetime' => 398, 'type' => 'server',
		'dn_commonname' => 'fw.lab.test', 'altnames' => [['type' => 'DNS', 'value' => 'fw.lab.test'], ['type' => 'IP', 'value' => '192.0.2.1']], 'autorenew' => true] + $ec)['refid'];
	formRefuse(fn() => $submit(CertificateForm::Create, ['revision' => $revision(), 'method' => 'internal', 'descr' => 'x', 'caref' => $root, 'lifetime' => 5, 'type' => 'server',
		'dn_commonname' => 'x', 'altnames' => [['type' => 'DNS', 'value' => 'bad name']]] + $ec), 422, 'altnames');
	formRefuse(fn() => $submit(CertificateForm::Create, ['revision' => $revision(), 'method' => 'internal', 'descr' => 'x', 'caref' => $root, 'lifetime' => 5, 'type' => 'server',
		'altnames' => [['type' => 'FAX', 'value' => 'x']]] + $ec), 422, 'altnames');
	formRefuse(fn() => $submit(CertificateForm::Create, ['revision' => $revision(), 'method' => 'internal', 'descr' => 'x', 'caref' => $root,
		'lifetime' => 5000, 'type' => 'user', 'dn_commonname' => 'x'] + $ec), 422, 'lifetime');
	$certificates = $read(new CertificatePage(), CertificateForm::PATH)['data'];
	formCheck($certificates['rows'][0]['purpose'] === 'server' && $certificates['rows'][0]['autorenew'] && $certificates['rows'][0]['issuer'] === 'Lab root CA'
		&& in_array('IP Address:192.0.2.1', $certificates['rows'][0]['altNames'], true) && !str_contains(json_encode($certificates), 'PRIVATE KEY'), 'Certificate list read.');
	$p12 = $submit(CertificateForm::Export, ['id' => $cert, 'part' => 'p12', 'exportpass' => 'correct horse']);
	formCheck($p12['encoding'] === 'base64' && $p12['filename'] === 'Lab-web.p12' && strlen(base64_decode($p12['content'], true)) > 400, 'PKCS#12 export through the command.');
	$request = $submit(CertificateForm::Create, ['revision' => $revision(), 'method' => 'external', 'descr' => 'Pending', 'type' => 'user', 'csr_dn_commonname' => 'pending',
		'csr_keytype' => 'ECDSA', 'csr_ecname' => 'prime256v1', 'csr_digest_alg' => 'sha256'])['refid'];
	formCheck($read(new CertificatePage(), CertificateForm::PATH)['data']['pending'][0]['refid'] === $request, 'Pending requests are offered for signing.');
	formCheck(str_contains($submit(CertificateForm::Export, ['id' => $request, 'part' => 'csr'])['content'], 'CERTIFICATE REQUEST'), 'Request export.');
	$signed = $submit(CertificateForm::Create, ['revision' => $revision(), 'method' => 'sign', 'descr' => 'Signed', 'catosignwith' => $root, 'csrtosign' => $request,
		'csrsign_lifetime' => 90, 'csrsign_digest_alg' => 'sha384', 'type' => 'user'])['refid'];
	$submit(CertificateForm::Complete, ['revision' => $revision(), 'id' => $request, 'cert' => $submit(CertificateForm::Export, ['id' => $signed, 'part' => 'cert'])['content']]);
	formCheck(isset((new PkiSection($store->document(), 'cert'))->find($request)['crt']), 'Completing a request.');
	$submit(CertificateForm::Edit, ['revision' => $revision(), 'id' => $cert, 'descr' => 'Lab web 2', 'autorenew' => false]);
	formCheck((new PkiSection($store->document(), 'cert'))->find($cert)['descr'] === 'Lab web 2', 'Certificate edit.');

	// Use by a service blocks deletion, with the reason; the lock owner sees the change.
	$store->update(static fn(string $xml): string => str_replace('</system>', '<webgui><ssl-certref>' . $cert . '</ssl-certref></webgui></system>', $xml));
	formRefuse(fn() => $submit(CertificateForm::Remove, ['revision' => $revision(), 'id' => $cert]), 409, null, 'conflict');
	formRefuse(fn() => $submit(AuthorityForm::Remove, ['revision' => $revision(), 'id' => $root]), 409, null, 'conflict');
	$store->update(static fn(string $xml): string => str_replace('<webgui><ssl-certref>' . $cert . '</ssl-certref></webgui>', '', $xml));
	formRefuse(fn() => $submit(AuthorityForm::Remove, ['revision' => $revision(), 'id' => $root]), 409, null, 'conflict');
	$submit(CertificateForm::Remove, ['revision' => $revision(), 'id' => $cert]);

	// Revocation.
	$crl = $submit(CrlForm::Create, ['revision' => $revision(), 'caref' => $root, 'method' => 'internal', 'descr' => 'Lab CRL', 'lifetime' => 30])['refid'];
	formRefuse(fn() => $submit(CrlForm::Create, ['revision' => $revision(), 'caref' => $root, 'method' => 'internal', 'descr' => 'x', 'lifetime' => 4000]), 422, 'lifetime');
	formRefuse(fn() => $submit(CrlForm::Create, ['revision' => $revision(), 'caref' => $root, 'method' => 'existing', 'descr' => 'x', 'crltext' => 'junk']), 422, 'crltext');
	$added = $submit(CrlForm::Revoke, ['revision' => $revision(), 'id' => $crl, 'crlreason' => '1', 'certref' => [$signed], 'revokeserial' => '77'])['added'];
	formCheck($added === 2, 'Revoking two entries.');
	formRefuse(fn() => $submit(CrlForm::Revoke, ['revision' => $revision(), 'id' => $crl, 'crlreason' => '7', 'certref' => [$request]]), 422, 'crlreason');
	formRefuse(fn() => $submit(CrlForm::Revoke, ['revision' => $revision(), 'id' => $crl, 'crlreason' => '1', 'certref' => [$signed]]), 422, 'certref');
	$overview = $read(new CrlPage(), CrlForm::PATH)['data'];
	formCheck(count($overview['rows'][0]['crls'][0]['revoked']) === 2 && $overview['reasons'][0]['value'] === '-1'
		&& $overview['rows'][0]['candidates'] === [], 'Revocation read: both holders of the revoked certificate are off the candidate list.');
	$serial = $overview['rows'][0]['crls'][0]['revoked'][1]['serial'];
	$submit(CrlForm::Reinstate, ['revision' => $revision(), 'id' => $crl, 'serial' => $serial]);
	formCheck(str_contains($submit(CrlForm::Export, ['id' => $crl])['content'], 'BEGIN X509 CRL'), 'CRL export.');
	$submit(CrlForm::Edit, ['revision' => $revision(), 'id' => $crl, 'descr' => 'Lab CRL 2', 'lifetime' => 60, 'serial' => 20]);
	formCheck((new PkiSection($store->document(), 'crl'))->find($crl)['serial'] === '21', 'CRL edit rebuilds and advances the serial.');

	// Renewal: the review page, the command, and the sub-path routing of the catalogue.
	$catalog = PageCatalog::standard();
	formCheck($catalog->match('/api/v1/system/certificates/renew/cert/' . $request)?->target === PageTarget::Editor
		&& $catalog->match('/system/certificates/renew/ca/' . $root)?->target === PageTarget::Shell
			&& $catalog->match('/api/v1/system/certificates/renew/cert/XYZ') === null, 'Renew sub-path routing.');
	$plan = $read(new RenewPage(), '/api/v1/system/certificates/renew/ca/' . $root)['data'];
	formCheck($plan['canRenew'] && count($plan['rows']) === 3 && $plan['rows'][0]['property'] === 'Key', 'Renewal review.');
	formCheck((new RenewPage())->read($store, $store->document(), '/api/v1/system/certificates/renew/cert/aaaaaaaaaaaaa')->packet()['status'] === 404,
		'An unknown entry answers 404.');
	$renewed = $submit(RenewForm::Renew, ['revision' => $revision(), 'type' => 'cert', 'refid' => $signed, 'reusekey' => true, 'reuseserial' => false, 'strictsecurity' => false]);
	formCheck(preg_match('/\A[0-9A-F]+\z/', $renewed['serial']) === 1, 'Renewal command.');
	formRefuse(fn() => $submit(RenewForm::Renew, ['revision' => $revision(), 'type' => 'cert', 'refid' => 'aaaaaaaaaaaaa']), 409, null, 'conflict');
	formRefuse(fn() => $submit(RenewForm::Renew, ['revision' => $revision(), 'type' => 'ca', 'refid' => $root, 'reusekey' => false]), 422, 'reusekey');
	$list = $read(new RenewPage(), RenewForm::PATH)['data'];
	formCheck(count($list['rows']) === 3 && $list['rows'][0]['renewable'], 'Renew list.');

	// Deleting the lists and the authority leaves the unrelated sections as they were, byte for byte.
	$submit(CrlForm::Remove, ['revision' => $revision(), 'id' => $crl]);
	foreach ([$request, $signed] as $refid) {
		$submit(CertificateForm::Remove, ['revision' => $revision(), 'id' => $refid]);
	}
	$submit(AuthorityForm::Remove, ['revision' => $revision(), 'id' => $root]);
	formCheck($unrelated() === $before && !str_contains($store->read(), '<ca>') && !str_contains($store->read(), '<cert>'), 'Unrelated sections changed.');

	// A configuration in the pinned layout (a revoked entry that is a copy of the certificate, 13-digit references) is read and re-saved intact.
	$pinned = AuthorityForm::Create;
	$one = $submit($pinned, ['revision' => $revision(), 'method' => 'internal', 'descr' => 'Old CA', 'lifetime' => 100, 'dn_commonname' => 'Old CA'] + $ec)['refid'];
	$xml = $store->read();
	preg_match('~<ca>.*?</ca>~s', $xml, $block);
	$store->save(str_replace($block[0], $block[0] . '<noise>kept</noise>', $xml));
	$submit(AuthorityForm::Edit, ['revision' => $revision(), 'id' => $one, 'descr' => 'Old CA renamed']);
	formCheck(str_contains($store->read(), '<noise>kept</noise>') && str_contains($store->read(), '<descr>Old CA renamed</descr>'), 'Saving again keeps unknown neighbours.');
} finally {
	foreach (glob($dir . '/*') ?: [] as $file) {
		@unlink($file);
	}
	@rmdir($dir);
}
echo "ok\n";
