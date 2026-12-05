<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/*
 * System > User Manager > Settings and Authentication Servers: the pinned `system/authserver` records, the LDAP and RADIUS clients over
 * fake transports (synthetic data only), the external sign-in with its local fallback and remote group privileges, the session
 * timeout, shell authentication files, and the registered commands. Every secret here is a synthetic marker.
 */
use FreeSense\Auth\Accounts\BcryptHasher;
use FreeSense\Auth\Accounts\PrivilegeCatalog;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Auth\LoginThrottle;
use FreeSense\Auth\PasswordSignIn;
use FreeSense\Auth\Servers\AuthServer;
use FreeSense\Auth\Servers\AuthServers;
use FreeSense\Auth\Servers\ConfiguredCaRefids;
use FreeSense\Auth\Servers\ExternalAuthenticator;
use FreeSense\Auth\Servers\LdapClient;
use FreeSense\Auth\Servers\LdapConnection;
use FreeSense\Auth\Servers\LdapEndpoint;
use FreeSense\Auth\Servers\LdapFailure;
use FreeSense\Auth\Servers\LdapTransport;
use FreeSense\Auth\Servers\MsChap;
use FreeSense\Auth\Servers\RadiusChallenges;
use FreeSense\Auth\Servers\RadiusClient;
use FreeSense\Auth\Servers\RadiusFailure;
use FreeSense\Auth\Servers\RadiusTransport;
use FreeSense\Auth\Servers\ShellAuthPlan;
use FreeSense\Auth\Servers\ShellAuthService;
use FreeSense\Auth\Servers\WebGuiAuthSettings;
use FreeSense\Auth\SessionKeys;
use FreeSense\Auth\SignInRefused;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\Accounts\AuthServerForm;
use FreeSense\Http\Accounts\AuthSettingsForm;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\PageCatalog;
use FreeSense\Http\SignInRoutes;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function asCheck(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}
function asClean(string $dir): void {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		if (is_dir($file) && !in_array(basename($file), ['.', '..'], true)) asClean($file);
		elseif (is_file($file)) unlink($file);
	}
	is_dir($dir) && rmdir($dir);
}
function asThrows(Closure $run, string $class, ?string $field = null): Throwable {
	try {
		$run();
	} catch (Throwable $error) {
		asCheck($error instanceof $class, 'Expected ' . $class . ' but got ' . $error::class . ': ' . $error->getMessage());
		asCheck($field === null || ($error instanceof InvalidField && $error->field === $field)
			|| ($error instanceof FormError && isset($error->fields[$field])), "The refusal must name $field.");
		return $error;
	}
	throw new RuntimeException('Expected ' . $class . '.');
}

function refused(Closure $run): string {
	try {
		$run();
	} catch (SignInRefused $refusal) {
		return $refusal->reason;
	}
	return 'accepted';
}

const BIND_SECRET = 'synthetic-bind-marker-7731';
const RADIUS_SECRET = 'synthetic-radius-marker-4410';
const NEW_SECRET = 'synthetic-new-marker-9902';

/** An in-memory directory. It answers an empty-password bind with success like a real server would, so the client must never send one. */
final class FakeDirectory implements LdapTransport {
	public bool $down = false;
	public int $opens = 0;
	public int $emptyBinds = 0;
	/** @var list<string> */
	public array $searches = [];
	/** @var list<LdapEndpoint> */
	public array $endpoints = [];
	/** @var array<string,array{attributes:array<string,list<string>>,password:string}> */
	public array $users = [];
	/** @var list<array{dn:string,cn:string,members:list<string>}> */
	public array $groups = [];
	/** @var list<string> */
	public array $units = ['OU=Staff,DC=example,DC=net', 'CN=Users,DC=example,DC=net'];

	public function open(LdapEndpoint $endpoint): LdapConnection {
		$this->opens++;
		$this->endpoints[] = $endpoint;
		if ($this->down) throw new LdapFailure(LdapFailure::CONNECT, 'The server could not be reached.');
		$directory = $this;
		return new class($directory) implements LdapConnection {
			public function __construct(private FakeDirectory $directory) {}

			public function bind(?string $dn, ?string $password): bool {
				if ($dn === null) return true;
				if ($password === '' || $password === null) $this->directory->emptyBinds++;
				if ($dn === 'CN=svc,DC=example,DC=net') return $password === BIND_SECRET;
				return isset($this->directory->users[$dn]) && ($password === '' || $this->directory->users[$dn]['password'] === $password);
			}

			public function search(string $base, string $filter, array $attributes, string $scope, int $limit): array {
				$this->directory->searches[] = $base . ' | ' . $filter . ' | ' . $scope;
				if (str_contains($filter, 'organizationalUnit')) return array_map(static fn(string $dn): array => ['dn' => $dn, 'attributes' => []], $this->directory->units);
				$value = static fn(string $escaped): string => preg_replace_callback('/\\\\([0-9a-f]{2})/', static fn(array $m): string => chr((int)hexdec($m[1])), $escaped);
				if (str_contains($filter, 'posixGroup')) {
					preg_match('/\(memberuid=((?:[^()\\\\]|\\\\[0-9a-f]{2})*)\)/', $filter, $m);
					$who = $value($m[1] ?? '');
					return array_values(array_map(static fn(array $g): array => ['dn' => $g['dn'], 'attributes' => ['cn' => [$g['cn']]]],
						array_filter($this->directory->groups, static fn(array $g): bool => in_array($who, $g['members'], true))));
				}
				preg_match('/\((\w+)=((?:[^()\\\\]|\\\\[0-9a-f]{2})*)\)/', $filter, $m);
				$attribute = strtolower($m[1] ?? '');
				$wanted = $value($m[2] ?? '');
				$found = [];
				foreach ($this->directory->users as $dn => $user) {
					if (in_array($wanted, $user['attributes'][$attribute] ?? [], true) && str_ends_with(strtolower($dn), strtolower($base))) {
						$found[] = ['dn' => $dn, 'attributes' => $user['attributes']];
					}
				}
				return $found;
			}

			public function close(): void {}
		};
	}
}

/** A RADIUS server that signs its answers with the shared secret and checks what the client sent. */
final class FakeRadius implements RadiusTransport {
	public bool $silent = false;
	public bool $wrongSecret = false;
	public bool $challenge = false;
	/** The text a user types to answer the challenge. */
	public string $answer = 'token-123';
	/** A wrong MS-CHAPv2 proof in the Access-Accept. */
	public bool $badProof = false;
	public bool $omitProof = false;
	public bool $wrongIdent = false;
	public bool $omitMac = false;
	public bool $badMessageAuthenticator = false;
	public int $calls = 0;
	/** @var array<string,string> user => password */
	public array $users = ['alice' => 'alice-pass'];
	/** @var list<string> */
	public array $classes = ['OU=netops;staff'];
	/** @var list<array<int,list<string>>> attributes of each request */
	public array $seen = [];
	public ?string $requestError = null;

	public function exchange(string $host, int $port, string $packet, int $timeout): ?string {
		$this->calls++;
		if ($this->silent) return null;
		$header = unpack('Ccode/Cid/nlength', $packet);
		$authenticator = substr($packet, 4, 16);
		$attributes = [];
		for ($offset = 20; $offset < $header['length'];) {
			$type = ord($packet[$offset]);
			$size = ord($packet[$offset + 1]);
			$attributes[$type][] = substr($packet, $offset + 2, $size - 2);
			$offset += $size;
		}
		$this->seen[] = $attributes;
		$secret = RADIUS_SECRET;
		if (isset($attributes[80])) {
			$zeroed = substr($packet, 0, 20) . preg_replace('/\x50\x12.{16}/s', "\x50\x12" . str_repeat("\0", 16), substr($packet, 20));
			if (!hash_equals(hash_hmac('md5', $zeroed, $secret, true), $attributes[80][0])) $this->requestError = 'request message authenticator';
		}
		$user = $attributes[1][0] ?? '';
		$ok = false;
		if (isset($attributes[2])) {
			$plain = '';
			$previous = $authenticator;
			foreach (str_split($attributes[2][0], 16) as $block) {
				$plain .= $block ^ md5($secret . $previous, true);
				$previous = $block;
			}
			$ok = isset($this->users[$user]) && rtrim($plain, "\0") === $this->users[$user];
		} elseif (isset($attributes[3])) {
			$id = $attributes[3][0][0];
			$ok = isset($this->users[$user]) && substr($attributes[3][0], 1) === md5($id . $this->users[$user] . $attributes[60][0], true);
		}
		$microsoft = [];
		foreach ($attributes[26] ?? [] as $value) {
			if (unpack('N', substr($value, 0, 4))[1] === 311) $microsoft[ord($value[4])] = substr($value, 6);
		}
		$extra = '';
		if (isset($microsoft[1], $microsoft[11])) {
			// MS-CHAPv1: ident, flags, 24 bytes LM, 24 bytes NT.
			$nt = substr($microsoft[1], 26, 24);
			$ok = isset($this->users[$user]) && $nt === MsChap::challengeResponse(substr($microsoft[11], 0, 8), MsChap::ntPasswordHash($this->users[$user]));
		} elseif (isset($microsoft[25], $microsoft[11])) {
			// MS-CHAPv2: ident, flags, 16-byte peer challenge, 8 reserved, 24-byte NT response.
			$peer = substr($microsoft[25], 2, 16);
			$nt = substr($microsoft[25], 26, 24);
			$ok = isset($this->users[$user]) && $nt === MsChap::ntResponseV2($microsoft[11], $peer, $user, $this->users[$user]);
			if ($ok && !$this->omitProof) {
				$proof = MsChap::authenticatorResponse($this->users[$user], $nt, $peer, $microsoft[11], $user);
				if ($this->badProof) $proof = 'S=' . str_repeat('0', 40);
				$success = ($this->wrongIdent ? ~$microsoft[25][0] : $microsoft[25][0]) . $proof;
				$extra = chr(26) . chr(2 + 6 + strlen($success)) . pack('N', 311) . chr(26) . chr(2 + strlen($success)) . $success;
			}
		}
		$state = $attributes[24][0] ?? null;
		if ($this->challenge && $state === null) {
			// Only a correct password is challenged, as a token server does.
			$code = $ok ? 11 : 3;
			if ($ok) $extra = chr(24) . chr(2 + 5) . 'st-42' . chr(18) . chr(2 + 11) . 'Enter token';
		} elseif ($this->challenge) {
			$ok = $state === 'st-42' && isset($plain) && rtrim($plain, "\0") === $this->answer && isset($this->users[$user]);
			$code = $ok ? 2 : 3;
		} else {
			$code = $ok ? 2 : 3;
		}
		$body = $extra;
		$ok = $ok && $code === 2;
		if ($ok) {
			foreach ($this->classes as $class) $body .= chr(25) . chr(2 + strlen($class)) . $class;
		}
		if (!$this->omitMac) $body .= chr(80) . chr(18) . str_repeat("\0", 16);
		$length = 20 + strlen($body);
		$head = pack('CCn', $code, $header['id'], $length);
		$mac = hash_hmac('md5', $head . $authenticator . $body, $secret, true);
		if ($this->badMessageAuthenticator) $mac = str_repeat("\x07", 16);
		if (!$this->omitMac) $body = substr($body, 0, -16) . $mac;
		$sign = $this->wrongSecret ? 'a-different-secret' : $secret;
		return $head . md5($head . $authenticator . $body . $sign, true) . $body;
	}
}

// ---- 1. Server records: read, masked view, byte-identical rest, validation ---------------------------------------------------
$pinned = '<freesense format="2.0"><system><hostname>fw</hostname>'
	. '<authserver><refid>5f3a9c1e2b4d7</refid><type>ldap</type><name>Corp LDAP</name><ldap_caref>global</ldap_caref><host>ldap.example.net</host>'
	. '<ldap_port>636</ldap_port><ldap_urltype>SSL/TLS Encrypted</ldap_urltype><ldap_protver>3</ldap_protver><ldap_scope>subtree</ldap_scope>'
	. '<ldap_basedn>DC=example,DC=net</ldap_basedn><ldap_authcn>CN=Users;OU=Staff</ldap_authcn><ldap_extended_enabled></ldap_extended_enabled>'
	. '<ldap_attr_user>samAccountName</ldap_attr_user><ldap_attr_group>cn</ldap_attr_group><ldap_attr_member>memberOf</ldap_attr_member>'
	. '<ldap_attr_groupobj>posixGroup</ldap_attr_groupobj><ldap_utf8></ldap_utf8><ldap_binddn>CN=svc,DC=example,DC=net</ldap_binddn>'
	. '<ldap_bindpw>' . BIND_SECRET . '</ldap_bindpw><ldap_timeout>25</ldap_timeout><vendor_extra>kept</vendor_extra></authserver>'
	. '<authserver><refid>6a4b0d2f3c5e8</refid><type>radius</type><name>Corp RADIUS</name><radius_protocol>PAP</radius_protocol><host>radius.example.net</host>'
	. '<radius_secret>' . RADIUS_SECRET
		. '</radius_secret><radius_timeout>5</radius_timeout><radius_auth_port>1812</radius_auth_port><radius_acct_port>1813</radius_acct_port></authserver>'
	. '<webgui><protocol>https</protocol><pwhash>bcrypt</pwhash><authmode>Corp LDAP</authmode></webgui></system>'
	. '<interfaces><wan><if>em0</if><descr>WAN</descr></wan><lan><if>em1</if><descr>LAN</descr><ipaddr>192.168.1.1</ipaddr></lan></interfaces>'
	. '<openvpn><openvpn-server><vpnid>1</vpnid><authmode>Corp RADIUS,Local Database</authmode></openvpn-server></openvpn>'
	. '<ca><refid>5aabbccddeeff</refid><descr>Corp Root CA</descr><crt>'
		. base64_encode("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n") . '</crt></ca></freesense>';
$doc = ConfigurationDocument::parse($pinned);
$servers = new AuthServers(new ConfiguredCaRefids());
$all = $servers->all($doc);
asCheck(count($all) === 2 && $all[0]->name() === 'Corp LDAP' && $all[1]->type() === 'radius'
	&& $servers->names($doc) === ['Corp LDAP', 'Corp RADIUS', 'Local Database'], 'The pinned records and the built-in Local Database are listed.');
$masked = $all[0]->masked();
asCheck(!isset($masked['ldap_bindpw']) && $masked['ldap_bindpw_set'] === true && $masked['ldap_utf8'] === true && $masked['ldap_extended_enabled'] === true
	&& $masked['ldap_rfc2307'] === false && !str_contains(json_encode($masked), BIND_SECRET), 'The masked view says whether a secret is set and never carries it.');
asCheck(!str_contains(json_encode($all[1]->masked()), RADIUS_SECRET) && $all[1]->masked()['radius_secret_set'] === true, 'The RADIUS secret is masked too.');
asCheck($servers->usedBy($doc, 'Corp LDAP') === ['web sign-in (User Manager settings)']
	&& $servers->usedBy($doc, 'Corp RADIUS') === ['an OpenVPN server'], 'The places that use a server are found.');
asCheck(array_keys($servers->caChoices($doc)) === ['global', '5aabbccddeeff'] && str_contains((string)(new ConfiguredCaRefids())->pem($doc, '5aabbccddeeff'), 'BEGIN CERTIFICATE')
	&& (new ConfiguredCaRefids())->pem($doc, 'nope') === null, 'The authority choices and PEM come from the configured <ca> records.');

$ldapFields = [
	'id' => '', 'name' => 'Branch LDAP', 'ldap_host' => 'ldap2.example.net', 'ldap_port' => 389, 'ldap_urltype' => 'STARTTLS Encrypted', 'ldap_caref' => '5aabbccddeeff',
	'ldap_protver' => '3', 'ldap_timeout' => 10, 'ldap_scope' => 'one', 'ldap_basedn' => 'DC=branch,DC=example,DC=net', 'ldapauthcontainers' => ' OU=Staff ; CN=Users ;',
	'ldap_extended_enabled' => true, 'ldap_extended_query' => 'memberOf=CN=Vpn,DC=example,DC=net', 'ldap_anon' => false, 'ldap_binddn' => 'CN=svc,DC=example,DC=net',
	'ldap_bindpw' => NEW_SECRET, 'ldap_tmpltype' => 'msad', 'ldap_attr_user' => 'samAccountName', 'ldap_attr_group' => 'cn', 'ldap_attr_member' => 'memberOf',
	'ldap_rfc2307' => false, 'ldap_rfc2307_userdn' => false, 'ldap_rfc2307_basedn_groups' => false, 'ldap_attr_groupobj' => '', 'ldap_pam_groupdn' => '',
	'ldap_utf8' => true, 'ldap_nostrip_at' => false, 'ldap_allow_unauthenticated' => false,
];
$revision = $servers->revision($doc);
$before = [];
foreach (['hostname', 'webgui', 'authserver'] as $name) $before[$name] = $doc->saveXML((new DOMXPath($doc))->query('/freesense/system/' . $name)->item(0));
$id = $servers->saveLdap($doc, $revision, '', $ldapFields);
$created = $servers->findByRefid($doc, $id);
asCheck($created !== null && $created->name() === 'Branch LDAP' && $created->text('ldap_authcn') === 'OU=Staff;CN=Users' && $created->text('ldap_attr_groupobj') === 'posixGroup'
	&& $created->flag('ldap_utf8') && !$created->flag('ldap_nostrip_at') && $created->text('ldap_bindpw') === NEW_SECRET && $created->text('ldap_extended_enabled') === 'yes'
	&& $created->host() === 'ldap2.example.net' && $created->text('ldap_caref') === '5aabbccddeeff' && $created->number('ldap_timeout', 0) === 10,
		'A new LDAP server is stored in the pinned elements.');
asCheck($doc->saveXML((new DOMXPath($doc))->query('/freesense/system/hostname')->item(0)) === $before['hostname']
	&& $doc->saveXML((new DOMXPath($doc))->query('/freesense/system/webgui')->item(0)) === $before['webgui']
	&& $doc->saveXML((new DOMXPath($doc))->query('/freesense/system/authserver')->item(0)) === $before['authserver']
	&& (new DOMXPath($doc))->evaluate('count(/freesense/openvpn)') === 1.0, 'Other sections and the other servers stay byte identical.');
$kept = $servers->saveLdap($doc, $servers->revision($doc), '5f3a9c1e2b4d7',
	['id' => '5f3a9c1e2b4d7', 'name' => 'Corp LDAP', 'ldap_bindpw' => '', 'ldap_anon' => false, 'ldap_host' => 'ldap.example.net',
	'ldap_port' => 636,
	'ldap_utf8' => false, 'ldap_pam_groupdn' => 'CN=Shell,DC=example,DC=net', 'ldapauthcontainers' => 'CN=Users'] + $ldapFields);
$edited = $servers->findByRefid($doc, $kept);
asCheck($kept === '5f3a9c1e2b4d7' && $edited->text('ldap_bindpw') === BIND_SECRET && !$edited->flag('ldap_utf8') && $edited->text('vendor_extra') === 'kept'
	&& $edited->text('ldap_pam_groupdn') === 'CN=Shell,DC=example,DC=net', 'An empty bind password keeps the stored one; unknown children stay.');
$servers->saveLdap($doc, $servers->revision($doc), '5f3a9c1e2b4d7', ['id' => '5f3a9c1e2b4d7', 'name' => 'Corp LDAP', 'ldap_anon' => true] + $ldapFields);
asCheck($servers->find($doc, 'Corp LDAP')->text('ldap_binddn') === '' && $servers->find($doc, 'Corp LDAP')->text('ldap_bindpw') === '',
	'Anonymous binds drop the bind credentials.');

$refuseLdap = static function (array $override, string $field) use ($servers, $doc, $ldapFields): void {
	$text = $doc->saveXML();
	asThrows(fn() => $servers->saveLdap($doc, $servers->revision($doc), (string)($override['id'] ?? ''),
		$override + ['name' => 'Fresh LDAP'] + $ldapFields), InvalidField::class, $field);
	asCheck($doc->saveXML() === $text, "A refused $field writes nothing.");
};
$refuseLdap(['name' => 'Corp LDAP'], 'name');
$refuseLdap(['name' => 'local database'], 'name');
$refuseLdap(['name' => 'a,b'], 'name');
$refuseLdap(['name' => ' padded '], 'name');
$refuseLdap(['ldapauthcontainers' => ' ; '], 'ldapauthcontainers');
$refuseLdap(['ldapauthcontainers' => implode(';', array_fill(0, 17, 'OU=x'))], 'ldapauthcontainers');
$refuseLdap(['ldap_caref' => 'unknownref'], 'ldap_caref');
$refuseLdap(['ldap_extended_query' => ' '], 'ldap_extended_query');
$refuseLdap(['ldap_anon' => false, 'ldap_binddn' => ''], 'ldap_binddn');
$refuseLdap(['ldap_anon' => false, 'ldap_bindpw' => ''], 'ldap_bindpw');
$refuseLdap(['id' => '5f3a9c1e2b4d7', 'name' => 'Renamed'], 'name');
asThrows(fn() => $servers->saveLdap($doc, str_repeat('0', 64), '', $ldapFields), DomainException::class);
asThrows(fn() => $servers->saveLdap($doc, $servers->revision($doc), '6a4b0d2f3c5e8', ['name' => 'Corp RADIUS'] + $ldapFields), DomainException::class);
asThrows(fn() => $servers->saveLdap($doc, $servers->revision($doc), 'doesnotexist00', $ldapFields), DomainException::class);
$shellDoc = ConfigurationDocument::parse(str_replace('</webgui>', '<shellauth/></webgui>', $pinned));
asThrows(fn() => $servers->saveLdap($shellDoc, $servers->revision($shellDoc), '5f3a9c1e2b4d7',
	['id' => '5f3a9c1e2b4d7', 'name' => 'Corp LDAP', 'ldap_pam_groupdn' => ''] + $ldapFields), InvalidField::class, 'ldap_pam_groupdn');

$radiusFields = ['id' => '', 'name' => 'Branch RADIUS', 'radius_protocol' => 'CHAP_MD5', 'radius_host' => '2001:db8::53',
	'radius_secret' => NEW_SECRET, 'disable_radius_msg_auth' => true,
	'radius_srvcs' => 'auth', 'radius_auth_port' => 1645, 'radius_acct_port' => 1646, 'radius_timeout' => 8, 'radius_nasip_attribute' => 'lan'];
$rid = $servers->saveRadius($doc, $servers->revision($doc), '', $radiusFields);
$radius = $servers->findByRefid($doc, $rid);
asCheck($radius->text('radius_auth_port') === '1645' && $radius->text('radius_acct_port') === '' && $radius->flag('disable_radius_msg_auth')
	&& $radius->text('radius_secret') === NEW_SECRET
	&& $radius->text('radius_nasip_attribute') === 'lan' && $radius->host() === '2001:db8::53',
		'A RADIUS server keeps only the ports of its services and the disabled authenticator flag.');
$servers->saveRadius($doc, $servers->revision($doc), $rid, ['id' => $rid, 'radius_secret' => '', 'radius_srvcs' => 'both', 'disable_radius_msg_auth' => false] + $radiusFields);
$radius = $servers->findByRefid($doc, $rid);
asCheck($radius->text('radius_secret') === NEW_SECRET && $radius->text('radius_acct_port') === '1646' && !$radius->flag('disable_radius_msg_auth'),
	'An empty shared secret keeps the stored one.');
asThrows(fn() => $servers->saveRadius($doc, $servers->revision($doc), '', ['radius_secret' => ''] + $radiusFields), InvalidField::class, 'name');
asThrows(fn() => $servers->saveRadius($doc, $servers->revision($doc), '', ['name' => 'No secret', 'radius_secret' => ''] + $radiusFields), InvalidField::class, 'radius_secret');
asThrows(fn() => $servers->saveRadius($doc, $servers->revision($doc), '',
	['name' => 'Bad nas', 'radius_nasip_attribute' => 'LAN; DROP'] + $radiusFields), InvalidField::class, 'radius_nasip_attribute');

asThrows(fn() => $servers->delete($doc, $servers->revision($doc), '5f3a9c1e2b4d7'), DomainException::class);
asThrows(fn() => $servers->delete($doc, $servers->revision($doc), '6a4b0d2f3c5e8'), DomainException::class);
asThrows(fn() => $servers->delete($doc, str_repeat('0', 64), $id), DomainException::class);
$servers->delete($doc, $servers->revision($doc), $id);
asCheck($servers->findByRefid($doc, $id) === null && count($servers->all($doc)) === 3, 'An unused server is deleted.');

// ---- 2. LDAP client over the fake directory ---------------------------------------------------------------------------------
$directory = new FakeDirectory();
$directory->users = [
	'CN=Alice,OU=Staff,DC=example,DC=net' => ['password' => 'alice-pass',
		'attributes' => ['samaccountname' => ['alice'], 'memberof' =>
		['CN=Staff,OU=G,DC=example,DC=net', 'CN=Net Ops\, East,OU=G,DC=example,DC=net']]],
	'CN=Bob,CN=Users,DC=example,DC=net' => ['password' => 'bob-pass', 'attributes' => ['samaccountname' => ['bob'], 'uid' => ['bob']]],
	'CN=Bob2,OU=Staff,DC=example,DC=net' => ['password' => 'other', 'attributes' => ['samaccountname' => ['dupe']]],
	'CN=Bob3,CN=Users,DC=example,DC=net' => ['password' => 'other', 'attributes' => ['samaccountname' => ['dupe']]],
];
$directory->groups = [['dn' => 'CN=ops,DC=example,DC=net', 'cn' => 'ops', 'members' => ['bob']],
	['dn' => 'CN=dev,DC=example,DC=net', 'cn' => 'dev', 'members' => ['bob', 'carol']]];
$ldap = new LdapClient($directory);
$corp = $servers->find($doc, 'Corp LDAP');
asCheck(LdapClient::escape('a*(b)\\c' . "\0") === 'a\\2a\\28b\\29\\5cc\\00', 'Filter values are escaped (RFC 4515).');
asCheck(LdapClient::normalizeUser($corp, 'alice@example.net') === 'alice' && LdapClient::normalizeUser($corp, 'EXAMPLE\\alice') === 'alice'
	&& LdapClient::normalizeUser(new AuthServer($corp->values + ['ldap_nostrip_at' => '']), 'alice@example.net') === 'alice@example.net',
		'The user name loses its domain parts unless the server keeps them.');
asCheck(LdapClient::firstValue('CN=Net Ops\, East,OU=G,DC=x') === 'Net Ops, East' && LdapClient::firstValue('plain') === 'plain', 'The group name is the first value of the DN.');
$staffServer = new AuthServer(['refid' => 'x', 'name' => 'S', 'type' => 'ldap', 'host' => 'h', 'ldap_basedn' => 'DC=example,DC=net',
	'ldap_authcn' => 'OU=Staff; CN=Users,DC=example,DC=net', 'ldap_attr_user' => 'samAccountName',
	'ldap_attr_group' => 'cn', 'ldap_attr_member' => 'memberOf', 'ldap_scope' => 'subtree', 'ldap_binddn' => 'CN=svc,DC=example,DC=net',
		'ldap_bindpw' => BIND_SECRET, 'ldap_port' => '389', 'ldap_urltype' => 'STARTTLS Encrypted']);
asCheck(LdapClient::containerBases($staffServer) === ['OU=Staff,DC=example,DC=net', 'CN=Users,DC=example,DC=net'], 'A container without dc= is placed under the base DN.');
$identity = $ldap->authenticate($staffServer, null, 'alice@example.net', 'alice-pass');
asCheck($identity !== null && $identity->dn === 'CN=Alice,OU=Staff,DC=example,DC=net' && $identity->groups === ['Staff', 'Net Ops, East'],
	'A user signs in and gets the groups of the member attribute.');
asCheck($directory->endpoints[0]->startTls && !$directory->endpoints[0]->tls && $directory->endpoints[0]->port === 389
	&& $directory->endpoints[0]->uri() === 'ldap://h:389', 'STARTTLS opens a plain URI and upgrades.');
asCheck($ldap->authenticate($staffServer, null, 'alice', 'wrong') === null && $ldap->authenticate($staffServer, null, 'nobody', 'x') === null
	&& $ldap->authenticate($staffServer, null, 'dupe', 'other') === null, 'A wrong password, an unknown user and an ambiguous name are refused.');
$emptyBefore = $directory->emptyBinds;
asCheck($ldap->authenticate($staffServer, null, 'alice', '') === null && $directory->emptyBinds === $emptyBefore, 'An empty password never reaches the directory.');
asCheck($ldap->authenticate($staffServer, null, str_repeat('a', 300), 'x') === null
	&& $ldap->authenticate($staffServer, null, 'alice', str_repeat('p', 2000)) === null, 'Over-long input is refused before any search.');
$injected = $directory->searches;
$ldap->authenticate($staffServer, null, 'a)(uid=*', 'x');
asCheck(str_contains(end($directory->searches), '(samaccountname=a\\29\\28uid=\\2a)'), 'A user name cannot change the filter.');
$extended = new AuthServer($staffServer->values + ['ldap_extended_enabled' => 'yes', 'ldap_extended_query' => 'memberOf=CN=Vpn,DC=example,DC=net']);
$ldap->authenticate($extended, null, 'alice', 'alice-pass');
asCheck(str_contains(end($directory->searches), '(&(samaccountname=alice)(memberOf=CN=Vpn,DC=example,DC=net))'), 'The extended query narrows the user search.');
$rfc = new AuthServer(['ldap_rfc2307' => '', 'ldap_attr_member' => 'memberUid', 'ldap_attr_user' => 'uid', 'ldap_attr_groupobj' => 'posixGroup',
	'ldap_authcn' => 'CN=Users', 'ldap_attr_group' => 'cn'] + $staffServer->values);
$bob = $ldap->authenticate($rfc, null, 'bob', 'bob-pass');
asCheck($bob !== null && $bob->groups === ['ops', 'dev'] && str_contains(implode("\n", $directory->searches),
	'(&(objectClass=posixGroup)(memberuid=bob))'), 'RFC 2307 groups are searched as group objects.');
$report = $ldap->check($staffServer, null);
asCheck(array_column($report['steps'], 'ok') === [true, true, true]
	&& $report['containers'] === ['CN=Users,DC=example,DC=net', 'OU=Staff,DC=example,DC=net'], 'The test connects, binds and lists the containers.');
$directory->down = true;
$down = $ldap->check($staffServer, null);
asCheck($down['steps'] === [['step' => 'connect', 'ok' => false, 'detail' => 'The server could not be reached.']], 'An unreachable server is reported at the connect step.');
asThrows(fn() => $ldap->authenticate($staffServer, null, 'alice', 'alice-pass'), LdapFailure::class);
$directory->down = false;
$badBind = new AuthServer(['ldap_bindpw' => 'wrong'] + $staffServer->values);
asCheck($ldap->check($badBind, null)['steps'][1] === ['step' => 'bind', 'ok' => false, 'detail' => 'The directory refused the bind credentials.'],
	'A refused service account is reported at the bind step.');
if (!\FreeSense\Auth\Servers\NativeLdapTransport::available()) {
	$native = (new LdapClient(new \FreeSense\Auth\Servers\NativeLdapTransport()))->check($staffServer, null);
	asCheck(count($native['steps']) === 1 && $native['steps'][0]['ok'] === false && str_contains($native['steps'][0]['detail'], 'ldap extension'),
		'Without the PHP ldap extension the test says so.');
}

// ---- 3. RADIUS client over the fake server ----------------------------------------------------------------------------------
$radiusServer = new AuthServer(['refid' => 'r', 'name' => 'R', 'type' => 'radius', 'host' => 'radius.example.net', 'radius_secret' => RADIUS_SECRET, 'radius_protocol' => 'PAP',
	'radius_auth_port' => '1812', 'radius_timeout' => '5']);
$fakeRadius = new FakeRadius();
$fakeRadius->users['long'] = str_repeat('p', 40);
$radiusClient = new RadiusClient($fakeRadius);
$reply = $radiusClient->authenticate($radiusServer, 'alice', 'alice-pass', ['identifier' => 'webConfigurator-fw', 'ip' => '192.168.1.1']);
asCheck($reply->accepted && $reply->groups() === ['netops', 'staff'] && $fakeRadius->requestError === null,
	'PAP is accepted; the Class attribute names the groups; the request is signed.');
$seen = $fakeRadius->seen[0];
asCheck($seen[4][0] === inet_pton('192.168.1.1') && $seen[32][0] === 'webConfigurator-fw' && isset($seen[80]) && !isset($seen[3]),
	'The NAS attributes and the message authenticator are sent.');
asCheck(!$radiusClient->authenticate($radiusServer, 'alice', 'wrong')->accepted
	&& !$radiusClient->authenticate($radiusServer, 'nobody', 'x')->accepted, 'A wrong password and an unknown user are rejected.');
asCheck($radiusClient->authenticate($radiusServer, 'long', str_repeat('p', 40))->accepted, 'A password longer than one block is hidden in several blocks.');
$chap = new AuthServer(['radius_protocol' => 'CHAP_MD5'] + $radiusServer->values);
asCheck($radiusClient->authenticate($chap, 'alice', 'alice-pass')->accepted && !$radiusClient->authenticate($chap, 'alice', 'wrong')->accepted
	&& isset($fakeRadius->seen[count($fakeRadius->seen) - 1][3]), 'CHAP-MD5 is accepted and rejected correctly.');
$fakeRadius->omitMac = true;
asThrows(fn() => $radiusClient->authenticate($radiusServer, 'alice', 'alice-pass'), RadiusFailure::class);
$noMac = new AuthServer(['disable_radius_msg_auth' => ''] + $radiusServer->values);
$radiusClient->authenticate($noMac, 'alice', 'alice-pass');
asCheck(!isset($fakeRadius->seen[count($fakeRadius->seen) - 1][80]), 'The message authenticator can be turned off.');
$fakeRadius->omitMac = false;
$calls = $fakeRadius->calls;
$error = asThrows(fn() => $radiusClient->authenticate(new AuthServer(['radius_protocol' => 'EAP'] + $radiusServer->values), 'alice', 'alice-pass'), RadiusFailure::class);
asCheck(str_contains($error->getMessage(), 'not supported') && $fakeRadius->calls === $calls, 'An unknown protocol is refused without a request and without a PAP fallback.');
// MS-CHAP v1 and v2: the password never travels, the Microsoft attributes do, and the server's proof is checked.
foreach (['MSCHAPv1' => [1, 11], 'MSCHAPv2' => [25, 11]] as $protocol => $types) {
	$server = new AuthServer(['radius_protocol' => $protocol] + $radiusServer->values);
	$reply = $radiusClient->authenticate($server, 'alice', 'alice-pass');
	$sent = $fakeRadius->seen[count($fakeRadius->seen) - 1];
	asCheck($reply->accepted && $reply->groups() === ['netops', 'staff'] && !isset($sent[2]) && !isset($sent[3]) && isset($sent[26]) && count($sent[26]) === 2
		&& !str_contains(json_encode(array_map('bin2hex', $sent[26])), bin2hex('alice-pass')), "$protocol is accepted with the Microsoft attributes and no password.");
	asCheck(strlen($sent[26][0]) - 6 === ($protocol === 'MSCHAPv1' ? 8 : 16), "$protocol sends the native challenge length.");
	asCheck(!$radiusClient->authenticate($server, 'alice', 'wrong')->accepted && !$radiusClient->authenticate($server, 'nobody', 'x')->accepted, "$protocol rejects a wrong password and an unknown user.");
}
$v2 = new AuthServer(['radius_protocol' => 'MSCHAPv2'] + $radiusServer->values);
$fakeRadius->badProof = true;
$error = asThrows(fn() => $radiusClient->authenticate($v2, 'alice', 'alice-pass'), RadiusFailure::class);
asCheck(str_contains($error->getMessage(), 'did not prove') && !str_contains($error->getMessage(), 'alice-pass'), 'A wrong MS-CHAPv2 proof of the server is refused.');
$fakeRadius->badProof = false;
foreach (['omitProof', 'wrongIdent'] as $problem) {
	$fakeRadius->$problem = true;
	asThrows(fn() => $radiusClient->authenticate($v2, 'alice', 'alice-pass'), RadiusFailure::class);
	$fakeRadius->$problem = false;
}
// Access-Challenge: the reply carries State and prompt; the answer goes back as User-Password with that State.
$fakeRadius->challenge = true;
$first = $radiusClient->authenticate($radiusServer, 'alice', 'alice-pass');
asCheck(!$first->accepted && $first->challenge === ['state' => 'st-42', 'prompt' => 'Enter token'], 'An Access-Challenge is returned with its State and prompt.');
$answered = $radiusClient->authenticate($radiusServer, 'alice', 'token-123', [], $first->challenge['state']);
$sentBack = $fakeRadius->seen[count($fakeRadius->seen) - 1];
asCheck($answered->accepted && $answered->groups() === ['netops', 'staff'] && $sentBack[24] === ['st-42'], 'The right answer with the State is accepted.');
asCheck(!$radiusClient->authenticate($radiusServer, 'alice', 'nope', [], 'st-42')->accepted && !$radiusClient->authenticate($radiusServer, 'alice', 'token-123', [], 'other')->accepted,
	'A wrong answer or a wrong State is rejected.');
$authenticated = new ExternalAuthenticator(new ConfiguredCaRefids(), new LdapClient(new FakeDirectory()), $radiusClient);
$prompts = [];
$groups = $authenticated->authenticate(ConfigurationDocument::parse('<freesense format="2.0"><system/></freesense>'), $radiusServer, 'alice', 'alice-pass', 0, 100,
	static function (string $state, string $prompt) use (&$prompts): void { $prompts[] = [$state, $prompt]; });
asCheck($groups === null && $prompts === [['st-42', 'Enter token']], 'The authenticator hands the challenge to its caller and gives no groups.');
$fakeRadius->challenge = false;
$failures = [
	'silent' => ['did not answer', 'silent'], 'wrongSecret' => ['not signed with this shared secret', 'wrongSecret'],
	'badMessageAuthenticator' => ['message authenticator is wrong', 'badMessageAuthenticator'],
];
foreach ($failures as $name => [$text, $flag]) {
	$fakeRadius->$flag = true;
	$error = asThrows(fn() => $radiusClient->authenticate($radiusServer, 'alice', 'alice-pass'), RadiusFailure::class);
	asCheck(str_contains($error->getMessage(), $text) && !str_contains($error->getMessage(), RADIUS_SECRET)
		&& !str_contains($error->getMessage(), 'alice-pass'), "$name gives a clear message without secrets.");
	$fakeRadius->$flag = false;
}
asThrows(fn() => $radiusClient->authenticate($radiusServer, 'alice', str_repeat('x', 129)), RadiusFailure::class);
asThrows(fn() => $radiusClient->authenticate($radiusServer, '', 'x'), RadiusFailure::class);
asThrows(fn() => $radiusClient->authenticate(new AuthServer(['radius_secret' => ''] + $radiusServer->values), 'alice', 'alice-pass'), RadiusFailure::class);
asCheck($radiusClient->authenticate($radiusServer, 'alice', 'alice-pass')->accepted, 'The server answers again once the fault is gone.');

// ---- 4. External authenticator: sign-in answers, Test reports, log hygiene ---------------------------------------------------
$log = [];
$external = new ExternalAuthenticator(new ConfiguredCaRefids(), $ldap, $radiusClient, 'webConfigurator-fw', static function (string $line) use (&$log): void { $log[] = $line; });
$corpRadius = $servers->find($doc, 'Corp RADIUS');
asCheck($external->authenticate($doc, $corpRadius, 'alice', 'alice-pass') === ['netops', 'staff']
	&& $external->authenticate($doc, $corpRadius, 'alice', 'bad') === null, 'RADIUS answers become group lists or a refusal.');
asCheck($external->authenticate($doc, $staffServer, 'alice', 'alice-pass') === ['Staff', 'Net Ops, East'], 'LDAP answers become group lists.');
$fakeRadius->silent = true;
$directory->down = true;
asCheck($external->authenticate($doc, $corpRadius, 'alice', 'alice-pass') === null
	&& $external->authenticate($doc, $staffServer, 'alice', 'alice-pass') === null && count($log) === 2,
	'An unreachable server is a refusal and a log line.');
asCheck(!str_contains(implode("\n", $log), 'alice') && !str_contains(implode("\n", $log), RADIUS_SECRET)
	&& !str_contains(implode("\n", $log), BIND_SECRET), 'The log names neither the user nor a secret.');
$fakeRadius->silent = false;
$directory->down = false;
$nasServer = new AuthServer(['radius_nasip_attribute' => 'lan'] + $radiusServer->values);
$external->authenticate($doc, $nasServer, 'alice', 'alice-pass');
asCheck(end($fakeRadius->seen)[4][0] === inet_pton('192.168.1.1'), 'An interface name as NAS attribute sends that interface address.');
$test = $external->test($doc, $staffServer, 'alice', 'alice-pass');
asCheck(array_column($test['steps'], 'step') === ['connect', 'bind', 'containers', 'user']
	&& !in_array(false, array_column($test['steps'], 'ok'), true) && $test['groups'] === ['Staff', 'Net Ops, East'],
	'The LDAP test reports four steps and the groups.');
asCheck(count($external->test($doc, $staffServer)['steps']) === 3, 'Without a user the LDAP test stops after the containers.');
$radiusTest = $external->test($doc, $corpRadius, 'alice', 'alice-pass');
asCheck(array_column($radiusTest['steps'], 'ok') === [true, true] && $radiusTest['groups'] === ['netops', 'staff'], 'The RADIUS test reports the server and the user.');
asCheck($external->test($doc, $corpRadius, 'alice', 'bad')['steps'][1]['ok'] === false, 'A rejected RADIUS user fails the user step only.');
$fakeRadius->wrongSecret = true;
asCheck($external->test($doc, $corpRadius, 'alice', 'alice-pass')['steps'][0]['ok'] === false, 'A wrong shared secret fails the server step.');
$fakeRadius->wrongSecret = false;

// ---- 5. Settings: values, idle time, validation ------------------------------------------------------------------------------
$fresh = WebGuiAuthSettings::read(ConfigurationDocument::parse('<freesense format="2.0"><system/></freesense>'));
asCheck($fresh->timeoutMinutes === 30 && $fresh->authmode === 'Local Database' && !$fresh->shellAuth && $fresh->refreshSeconds === 30
	&& $fresh->idleSeconds() === 1800, 'Absent settings read as the defaults (30 minute idle time).');
$set = WebGuiAuthSettings::read(ConfigurationDocument::parse(
	'<freesense format="2.0"><system><webgui><session_timeout>240</session_timeout><authmode>Corp RADIUS</authmode><shellauth/><auth_refresh_time>90</auth_refresh_time></webgui></system></freesense>'));
asCheck($set->timeoutMinutes === 240 && $set->idleSeconds() === 14400 && $set->authmode === 'Corp RADIUS' && $set->shellAuth
	&& $set->refreshSeconds === 90, 'The pinned elements are read.');
$never = WebGuiAuthSettings::read(ConfigurationDocument::parse('<freesense format="2.0"><system><webgui><session_timeout>0</session_timeout></webgui></system></freesense>'));
asCheck($never->timeoutMinutes === 0 && $never->idleSeconds() > 86400 * 365 * 10, 'Zero means no idle limit.');
$junk = WebGuiAuthSettings::read(ConfigurationDocument::parse(
	'<freesense format="2.0"><system><webgui><session_timeout>abc</session_timeout><auth_refresh_time>99999</auth_refresh_time></webgui></system></freesense>'));
asCheck($junk->timeoutMinutes === 30 && $junk->refreshSeconds === 30, 'Invalid stored numbers read as the defaults.');
$settingsDoc = ConfigurationDocument::parse($pinned);
$draft = WebGuiAuthSettings::draft($settingsDoc);
$webguiBefore = (new DOMXPath($settingsDoc))->query('/freesense/system/webgui/pwhash')->item(0)->textContent
	. (new DOMXPath($settingsDoc))->query('/freesense/system/webgui/protocol')->item(0)->textContent;
$saved = WebGuiAuthSettings::replace($settingsDoc, $draft['revision'],
	['session_timeout' => 45, 'authmode' => 'Corp RADIUS', 'shellauth' => true, 'auth_refresh_time' => 60], $servers);
$xp = new DOMXPath($settingsDoc);
asCheck($saved['session_timeout'] === 45 && $xp->evaluate('string(/freesense/system/webgui/session_timeout)') === '45'
	&& $xp->evaluate('string(/freesense/system/webgui/authmode)') === 'Corp RADIUS'
	&& $xp->evaluate('count(/freesense/system/webgui/shellauth)') === 1.0 && $xp->evaluate('string(/freesense/system/webgui/auth_refresh_time)') === '60'
	&& $xp->evaluate('string(/freesense/system/webgui/pwhash)') . $xp->evaluate('string(/freesense/system/webgui/protocol)') === $webguiBefore,
		'Four elements are written; pwhash and the other webgui children stay.');
$off = WebGuiAuthSettings::replace($settingsDoc, $saved['revision'],
	['session_timeout' => 45, 'authmode' => 'Local Database', 'shellauth' => false, 'auth_refresh_time' => 60], $servers);
asCheck($off['authmode'] === 'Local Database' && $xp->evaluate('count(/freesense/system/webgui/shellauth)') === 0.0, 'Turning shell authentication off removes the flag.');
$current = $off['revision'];
$good = ['session_timeout' => 45, 'authmode' => 'Local Database', 'shellauth' => false, 'auth_refresh_time' => 60];
foreach ([['authmode' => 'Nope', 'authmode'], ['session_timeout' => -1, 'session_timeout'], ['session_timeout' => 525601, 'session_timeout'],
	['auth_refresh_time' => 3601, 'auth_refresh_time'],
	['auth_refresh_time' => -5, 'auth_refresh_time'], ['authmode' => 'Corp LDAP', 'shellauth' => true, 'shellauth']] as $case) {
	$field = array_pop($case);
	$text = $settingsDoc->saveXML();
	asThrows(fn() => WebGuiAuthSettings::replace($settingsDoc, $current, $case + $good, $servers), InvalidField::class, $field);
	asCheck($settingsDoc->saveXML() === $text, "A refused $field writes nothing.");
}
$acctOnly = ConfigurationDocument::parse(str_replace('<radius_auth_port>1812</radius_auth_port>', '', $pinned));
asThrows(fn() => WebGuiAuthSettings::replace($acctOnly, WebGuiAuthSettings::draft($acctOnly)['revision'], ['authmode' => 'Corp RADIUS'] + $good,
	$servers), InvalidField::class, 'authmode');
asThrows(fn() => WebGuiAuthSettings::replace($settingsDoc, str_repeat('0', 64), $good, $servers), DomainException::class);
$noSystem = ConfigurationDocument::parse('<freesense format="2.0"/>');
asThrows(fn() => WebGuiAuthSettings::replace($noSystem, WebGuiAuthSettings::draft($noSystem)['revision'], $good, $servers), DomainException::class);
$noWebgui = ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>fw</hostname></system></freesense>');
WebGuiAuthSettings::replace($noWebgui, WebGuiAuthSettings::draft($noWebgui)['revision'], $good, $servers);
asCheck((new DOMXPath($noWebgui))->evaluate('string(/freesense/system/webgui/session_timeout)') === '45', 'A missing webgui section is created.');

// ---- 6. Shell authentication files -------------------------------------------------------------------------------------------
$plan = new ShellAuthPlan(true, $corpRadius);
$files = $plan->files();
asCheck($plan->radius() && array_keys($files) === ['/etc/pam.d/sshd', '/etc/pam.d/system', '/etc/radius.conf', '/etc/nsswitch.conf'] && $files['/etc/radius.conf']['mode'] === 0600
	&& str_contains($files['/etc/radius.conf']['content'], 'auth radius.example.net:1812 ' . RADIUS_SECRET . " 5\n")
		&& str_contains($files['/etc/radius.conf']['content'], 'acct radius.example.net:1813 ')
	&& str_contains($files['/etc/pam.d/sshd']['content'], 'pam_radius.so')
		&& str_starts_with($files['/etc/pam.d/system']['content'], ShellAuthPlan::MARKER),
		'A RADIUS plan writes the PAM stacks and radius.conf (0600).');
$localPlan = (new ShellAuthPlan(true, $servers->find($doc, 'Corp LDAP')))->files();
asCheck(array_keys($localPlan) === ['/etc/pam.d/sshd', '/etc/pam.d/system', '/etc/nsswitch.conf']
	&& !str_contains($localPlan['/etc/nsswitch.conf']['content'], 'ldap') && !str_contains($localPlan['/etc/pam.d/sshd']['content'], 'radius')
	&& !(new ShellAuthPlan(true, null))->radius() && !(new ShellAuthPlan(false, $corpRadius))->radius(),
	'LDAP, the Local Database and a disabled option give the local-only stacks.');
$root = sys_get_temp_dir() . '/fs20-shell-' . bin2hex(random_bytes(8));
mkdir($root, 0700);
try {
	$service = new ShellAuthService($root);
	asCheck($service->apply($plan) === ['/etc/pam.d/sshd', '/etc/pam.d/system', '/etc/nsswitch.conf', '/etc/radius.conf']
		&& $service->apply($plan) === [], 'Applying writes four files, and again writes nothing.');
	asCheck((fileperms($root . '/etc/radius.conf') & 0777) === 0600 && str_contains((string)file_get_contents($root . '/etc/radius.conf'), RADIUS_SECRET), 'radius.conf is private.');
	asCheck($service->apply(new ShellAuthPlan(false, null)) === ['/etc/pam.d/sshd', '/etc/pam.d/system', '/etc/radius.conf'] && !is_file($root . '/etc/radius.conf')
		&& !str_contains((string)file_get_contents($root . '/etc/pam.d/sshd'), 'radius'), 'Turning the option off restores the local stacks and removes radius.conf.');
	$foreign = sys_get_temp_dir() . '/fs20-shell-' . bin2hex(random_bytes(8));
	mkdir($foreign . '/etc/pam.d', 0700, true);
	file_put_contents($foreign . '/etc/pam.d/sshd', "# stock\nauth required pam_unix.so\n");
	asCheck((new ShellAuthService($foreign))->apply(new ShellAuthPlan(false, null)) === []
		&& str_starts_with((string)file_get_contents($foreign . '/etc/pam.d/sshd'), '# stock'),
		'A stock PAM file that no plan wrote is left alone while the option is off.');
	asClean($foreign);
	file_put_contents($root . '/blocked', 'x');
	asCheck((new ShellAuthService($root . '/blocked'))->tryApply($plan) === false, 'A failing write is reported, not thrown.');
} finally {
	asClean($root);
}

// ---- 7. Commands against a store ---------------------------------------------------------------------------------------------
foreach (AuthServerForm::cases() as $form) {
	$schema = $form->schema();
	asCheck($form->permission() === ApiPermission::EditAuthServers && str_starts_with($form->path(), '/api/v1/system/user-manager/authservers/') && $schema['method'] === 'PUT'
		&& $schema['maxRequestBytes'] === FormInput::limits($schema)[0] && $schema['path'] === $form->path()
			&& ManagementRouter::systemCommands()[$form->value] === $form, "{$form->value} is registered under its page.");
	foreach ($schema['fields'] as $name => $spec) {
		asCheck(is_bool($spec['required']), "$name declares required.");
		if (in_array($name, ['ldap_bindpw', 'radius_secret', 'test_password'], true)) asCheck(($spec['sensitive'] ?? false) === true, "$name is sensitive.");
	}
}
foreach (AuthSettingsForm::cases() as $form) {
	asCheck($form->permission() === ApiPermission::EditUserManagerSettings && str_starts_with($form->path(), '/api/v1/system/user-manager/settings')
		&& ManagementRouter::systemCommands()[$form->value] === $form
		&& $form->schema()['maxRequestBytes'] === FormInput::limits($form->schema())[0], "{$form->value} is registered under its page.");
}
asCheck(isset(AuthServerForm::Delete->schema()['confirmation']) && !isset(AuthServerForm::SaveLdap->schema()['confirmation'])
	&& AuthServerForm::TestRadius->schema()['fields']['test_username']['minBytes'] === 1
	&& AuthServerForm::TestLdap->schema()['fields']['test_username']['minBytes'] === 0, 'The delete confirmation and the test user rules are declared.');

$dir = sys_get_temp_dir() . '/fs20-authsrv-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
$shellRoot = sys_get_temp_dir() . '/fs20-authshell-' . bin2hex(random_bytes(8));
mkdir($shellRoot, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save($pinned);
	$authorized = 0;
	$authorize = static function (DOMDocument $document) use (&$authorized): void { $authorized++; };
	$submit = static function (AuthServerForm|AuthSettingsForm $form, array $body, ?callable $authorizer = null, array $extra = []) use ($store, $authorize, $servers): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode($body, JSON_THROW_ON_ERROR));
		return $form->execute($store, $values, $authorizer ?? $authorize, $servers, ...$extra);
	};
	$reject = static function (Closure $run, int $status, ?string $field = null): FormError {
		try {
			$run();
		} catch (FormError $error) {
			asCheck($error->status === $status && ($field === null || isset($error->fields[$field])), "Unexpected refusal {$error->status}: {$error->getMessage()}");
			return $error;
		}
		throw new RuntimeException('Expected a refusal.');
	};
	$directory->down = false;
	$testExternal = new ExternalAuthenticator(new ConfiguredCaRefids(), $ldap, $radiusClient, 'webConfigurator-fw');
	$rev = static fn(): string => $servers->revision($store->document());

	$saved = $submit(AuthServerForm::SaveLdap, ['revision' => $rev()] + $ldapFields);
	asCheck($authorized === 1 && $saved['message'] === 'The authentication server was saved.' && $saved['name'] === 'Branch LDAP'
		&& strlen($saved['id']) === 14 && $saved['revision'] === $rev()
		&& !str_contains(json_encode($saved), NEW_SECRET) && str_contains($store->read(), NEW_SECRET), 'Saving stores the secret and answers without it.');
	$reject(fn() => $submit(AuthServerForm::SaveLdap, ['revision' => $rev()] + $ldapFields), 422, 'name');
	$reject(fn() => $submit(AuthServerForm::SaveLdap, ['revision' => str_repeat('0', 64)] + ['name' => 'Another'] + $ldapFields), 409);
	$reject(fn() => $submit(AuthServerForm::SaveLdap, ['revision' => $rev(), 'ldap_port' => 70000, 'name' => 'Port'] + $ldapFields), 422, 'ldap_port');
	$reject(fn() => $submit(AuthServerForm::SaveLdap, ['revision' => $rev(), 'ldap_host' => 'bad host!', 'name' => 'Host'] + $ldapFields), 422, 'ldap_host');
	$reject(fn() => $submit(AuthServerForm::SaveLdap, ['revision' => $rev(), 'unknown' => 1] + $ldapFields), 422);
	$denied = static function (DOMDocument $document): never { throw new FormError(403, 'forbidden', 'Access changed. Sign in again.'); };
	$text = $store->read();
	$reject(fn() => $submit(AuthServerForm::SaveLdap, ['revision' => $rev(), 'name' => 'Denied'] + $ldapFields, $denied), 403);
	asCheck($store->read() === $text, 'A refused grant writes nothing.');
	$submit(AuthServerForm::SaveRadius, ['revision' => $rev()] + $radiusFields);
	$reject(fn() => $submit(AuthServerForm::Delete, ['revision' => $rev(), 'id' => '5f3a9c1e2b4d7']), 409);
	$deleted = $submit(AuthServerForm::Delete, ['revision' => $rev(), 'id' => $saved['id']]);
	asCheck($deleted['name'] === 'Branch LDAP' && $servers->findByRefid($store->document(), $saved['id']) === null, 'An unused server is deleted through the command.');

	// Test: values of the form, the stored secret when none is typed, never a stored change, never a secret in the answer.
	$config = $store->read();
	$typed = ['ldap_anon' => false, 'ldap_bindpw' => '', 'id' => '5f3a9c1e2b4d7', 'name' => 'Corp LDAP', 'ldap_host' => 'ldap.example.net',
		'ldap_port' => 636, 'ldap_urltype' => 'SSL/TLS Encrypted',
		'ldap_caref' => 'global', 'ldapauthcontainers' => 'OU=Staff', 'ldap_basedn' => 'DC=example,DC=net', 'test_username' => 'alice',
			'test_password' => 'alice-pass', 'ldap_extended_enabled' => false] + $ldapFields;
	$result = $submit(AuthServerForm::TestLdap, $typed, null, [$testExternal]);
	asCheck($result['ok'] === true && array_column($result['steps'], 'step') === ['connect', 'bind', 'containers', 'user']
		&& $result['groups'] === ['Staff', 'Net Ops, East'] && $store->read() === $config
		&& $directory->endpoints[count($directory->endpoints) - 1]->tls, 'The LDAP test uses the stored bind password and changes nothing.');
	$wrong = $submit(AuthServerForm::TestLdap, ['ldap_bindpw' => 'typed-wrong-marker-1'] + $typed, null, [$testExternal]);
	asCheck($wrong['ok'] === false && $wrong['steps'][1] === ['step' => 'bind', 'ok' => false,
		'detail' => 'The directory refused the bind credentials.'] && !str_contains(json_encode($wrong), 'typed-wrong-marker-1'),
		'A typed password replaces the stored one for the test and is not echoed.');
	$reject(fn() => $submit(AuthServerForm::TestLdap, ['id' => 'doesnotexist00'] + $typed, null, [$testExternal]), 409);
	$reject(fn() => $submit(AuthServerForm::TestLdap, ['ldap_anon' => false, 'ldap_binddn' => '', 'id' => ''] + $typed, null, [$testExternal]), 422, 'ldap_binddn');
	$radiusTyped = ['id' => '6a4b0d2f3c5e8', 'name' => 'Corp RADIUS', 'radius_secret' => '', 'radius_protocol' => 'PAP',
		'radius_host' => 'radius.example.net', 'radius_auth_port' => 1812,
		'radius_srvcs' => 'both', 'radius_acct_port' => 1813, 'radius_timeout' => 5, 'radius_nasip_attribute' => '',
			'disable_radius_msg_auth' => false, 'test_username' => 'alice', 'test_password' => 'alice-pass'];
	$radiusResult = $submit(AuthServerForm::TestRadius, $radiusTyped, null, [$testExternal]);
	asCheck($radiusResult['ok'] === true && $radiusResult['groups'] === ['netops', 'staff']
		&& !str_contains(json_encode($radiusResult), RADIUS_SECRET) && $store->read() === $config, 'The RADIUS test uses the stored secret.');
	asCheck($submit(AuthServerForm::TestRadius, ['test_password' => 'bad'] + $radiusTyped, null, [$testExternal])['ok'] === false, 'A rejected user makes the RADIUS test fail.');
	$reject(fn() => $submit(AuthServerForm::TestRadius, ['test_username' => ''] + $radiusTyped, null, [$testExternal]), 422, 'test_username');

	// Settings form: save, refusals, shell authentication files, Test.
	$shell = new ShellAuthService($shellRoot);
	$settingsBody = static fn(array $override = []): array => $override + ['revision' => WebGuiAuthSettings::draft($store->document())['revision'], 'session_timeout' => 45,
		'authmode' => 'Corp RADIUS', 'shellauth' => true, 'auth_refresh_time' => 60];
	$result = $submit(AuthSettingsForm::Save, $settingsBody(), null, [null, $shell]);
	asCheck($result['message'] === 'The user manager settings were saved.' && $result['authmode'] === 'Corp RADIUS' && $result['shellApplied'] === true
		&& str_contains((string)file_get_contents($shellRoot . '/etc/radius.conf'), 'auth radius.example.net:1812 ')
			&& !str_contains(json_encode($result), RADIUS_SECRET), 'Saving applies shell authentication and echoes no secret.');
	$reject(fn() => $submit(AuthSettingsForm::Save, $settingsBody(['authmode' => 'Corp LDAP']), null, [null, $shell]), 422, 'shellauth');
	$reject(fn() => $submit(AuthSettingsForm::Save, $settingsBody(['authmode' => 'Missing']), null, [null, $shell]), 422, 'authmode');
	$reject(fn() => $submit(AuthSettingsForm::Save, $settingsBody(['revision' => str_repeat('1', 64)]), null, [null, $shell]), 409);
	$reject(fn() => $submit(AuthSettingsForm::Save, $settingsBody(['session_timeout' => 999999999]), null, [null, $shell]), 422, 'session_timeout');
	$off = $submit(AuthSettingsForm::Save, $settingsBody(['shellauth' => false, 'authmode' => 'Local Database']), null, [null, $shell]);
	asCheck($off['shellApplied'] === true && !is_file($shellRoot . '/etc/radius.conf')
		&& !isset($submit(AuthSettingsForm::Save, $settingsBody(['shellauth' => false]), null, [null, $shell])['shellApplied']),
		'Turning shell authentication off restores the stacks; with it off nothing is touched.');
	$tested = $submit(AuthSettingsForm::Test, ['authmode' => 'Corp RADIUS', 'test_username' => 'alice', 'test_password' => 'alice-pass'], null, [$testExternal]);
	asCheck($tested['ok'] === true && $tested['groups'] === ['netops', 'staff'], 'The settings test runs the chosen server.');
	$reject(fn() => $submit(AuthSettingsForm::Test, ['authmode' => 'Local Database', 'test_username' => '', 'test_password' => ''], null, [$testExternal]), 422, 'authmode');
	$reject(fn() => $submit(AuthSettingsForm::Test, ['authmode' => 'Corp RADIUS', 'test_username' => '', 'test_password' => ''], null, [$testExternal]), 422, 'test_username');
} finally {
	asClean($dir);
	asClean($shellRoot);
}

// ---- 8. Sign-in with a server: fallback, local account, privileged names, remote groups, idle time ------------------------------
const NOW = 1_800_000_000;
$hasher = new BcryptHasher(4);
$accounts = ['ops' => [2000, ['page-system-restapi-keys'], $hasher->hash('ops-local-pass')],
	'alice' => [2001, ['page-system-restapi-keys'], $hasher->hash('alice-local-never-used')],
	'admin' => [0, [], $hasher->hash('admin-local-pass')], 'bob' => [2002, ['page-system-restapi-keys'], $hasher->hash('bob-local-pass')]];
$signinXml = str_replace(['<system><hostname>fw</hostname>', '</system><interfaces>'],
	['<system><hostname>fw</hostname>',
	'<group><name>Net Ops, East</name><scope>remote</scope><gid>2100</gid><priv>page-system-usermanager-settings</priv></group>'
	. '<group><name>Staff</name><scope>local</scope><gid>2101</gid><priv>page-system-authservers</priv></group></system><restapi><enable/></restapi><interfaces>'], $pinned);
$signinXml = str_replace('<system><hostname>fw</hostname>', '<system><hostname>fw</hostname>' . implode('', array_map(
	static fn(string $name, array $a): string => "<user><name>$name</name><scope>" . ($name === 'admin' ? 'system' : 'user') . "</scope><uid>{$a[0]}</uid>"
		. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $a[1])) . "<bcrypt-hash>{$a[2]}</bcrypt-hash></user>",
			array_keys($accounts), $accounts)), $signinXml);
$signinDir = sys_get_temp_dir() . '/fs20-authsign-' . bin2hex(random_bytes(8));
mkdir($signinDir, 0700);
try {
	$signinStore = new ConfigurationStore($signinDir);
	$signinStore->initialize();
	$signinStore->save($signinXml);
	unset($directory->users['CN=Bob,CN=Users,DC=example,DC=net']);
	$directory->users['CN=Admin,OU=Staff,DC=example,DC=net'] = ['password' => 'dir-admin-pass', 'attributes' => ['samaccountname' => ['admin']]];
	$directory->users['CN=Bob,OU=Staff,DC=example,DC=net'] = ['password' => 'bob-pass', 'attributes' => ['samaccountname' => ['bob'], 'memberof' => ['CN=Other,DC=example,DC=net']]];
	$directory->users['CN=Ghost,OU=Staff,DC=example,DC=net'] = ['password' => 'ghost-pass', 'attributes' => ['samaccountname' => ['ghost']]];
	$directory->users['CN=Ops,OU=Staff,DC=example,DC=net'] = ['password' => 'ops-dir-pass', 'attributes' => ['samaccountname' => ['ops']]];
	// The fake directory serves the Corp LDAP record of the fixture: OU=Staff and CN=Users under DC=example,DC=net, attribute samAccountName.
	$signinLog = [];
	$serviceFor = static function () use ($signinStore, $signinDir, $hasher, $external, $servers, &$signinLog): PasswordSignIn {
		return new PasswordSignIn($signinStore, $hasher, new LoginThrottle($signinDir), new SessionKeys($signinDir),
			static function (string $line) use (&$signinLog): void { $signinLog[] = $line; }, $external, $servers, challenges: new RadiusChallenges($signinDir));
	};
	$service = $serviceFor();
	$permissionOf = static fn(array $session): ApiIdentity => ApiIdentity::authenticate($signinStore->document(), 'Bearer ' . $session['token'], NOW);
	$opens = $directory->opens;
	$session = $service->login('alice', 'alice-pass', '203.0.113.5', NOW);
	$identity = $permissionOf($session);
	asCheck($directory->opens > $opens && $identity->username === 'alice' && $identity->allows(ApiPermission::UserManagerSettings) && !$identity->allows(ApiPermission::AuthServers),
		'A directory user with a local account signs in; the remote group of the same name as a directory group grants its privileges.');
	$stored = $signinStore->read();
	asCheck(str_contains($stored, '<extgroups>["Staff","Net Ops, East"]</extgroups>') && !str_contains($stored, 'alice-pass'),
		'The session keeps the group names and never the password.');
	$promoted = $signinStore->document();
	$alice = (new DOMXPath($promoted))->query('/freesense/system/user[name="alice"]')->item(0);
	$alice->appendChild($promoted->createElement('priv', 'page-all'));
	asCheck(ApiIdentity::authenticate($promoted, 'Bearer ' . $session['token'], NOW) === null, 'Promotion to a privileged local account ends its directory session.');
	$bobSession = $service->login('bob', 'bob-pass', '203.0.113.6', NOW);
	asCheck(!$permissionOf($bobSession)->allows(ApiPermission::UserManagerSettings), 'A group the directory does not report grants nothing.');
	asCheck(refused(fn() => $service->login('alice', 'wrong', '203.0.113.7', NOW)) === 'invalid_credentials',
		'A wrong directory password is refused (the random local password does not match).');
	asCheck(refused(fn() => $service->login('ghost', 'ghost-pass', '203.0.113.8', NOW)) === 'invalid_credentials', 'A directory user without a local account gets no session.');
	$adminOpens = $directory->opens;
	asCheck(refused(fn() => $service->login('admin', 'dir-admin-pass', '203.0.113.9', NOW)) === 'invalid_credentials'
		&& str_contains(implode("\n", $signinLog), 'privileged local account'), 'A directory answer never signs in a privileged local account.');
	asCheck($service->login('admin', 'admin-local-pass', '203.0.113.10', NOW)['id'] !== '', 'A privileged account signs in with its local password.');
	asCheck($directory->opens === $adminOpens, 'A local administrator password must never be offered to the directory.');
	asCheck($service->login('ops', 'ops-local-pass', '203.0.113.11', NOW)['id'] !== '', 'The Local Database is the fallback when the directory refuses the user.');
	$directory->down = true;
	asCheck($service->login('ops', 'ops-local-pass', '203.0.113.12', NOW)['id'] !== ''
		&& refused(fn() => $service->login('alice', 'alice-pass', '203.0.113.13', NOW)) === 'invalid_credentials',
		'With the directory down the local fallback works and directory users are refused.');
	$directory->down = false;
	$emptyBefore = $directory->emptyBinds;
	refused(fn() => $service->login('alice', '', '203.0.113.14', NOW));
	asCheck($directory->emptyBinds === $emptyBefore, 'An empty password never reaches the directory.');
	$opens = $directory->opens;
	refused(fn() => $service->login('nobody', 'x', '203.0.113.15', NOW));
	asCheck($directory->opens > $opens, 'A name without a local account is asked of the directory (a directory-only user), and refused when the directory refuses it.');
	// Local Database mode and RADIUS mode.
	$signinStore->save(str_replace('<authmode>Corp LDAP</authmode>', '<authmode>Local Database</authmode>', $signinStore->read()));
	$opens = $directory->opens;
	asCheck(refused(fn() => $service->login('alice', 'alice-pass', '203.0.113.16', NOW)) === 'invalid_credentials' && $directory->opens === $opens,
		'With the Local Database selected no server is asked.');
	$signinStore->save(str_replace('<authmode>Local Database</authmode>', '<authmode>Corp RADIUS</authmode>', $signinStore->read()));
	$fakeRadius->classes = ['OU=Net Ops, East;other'];
	$radiusSession = $service->login('alice', 'alice-pass', '203.0.113.17', NOW);
	asCheck($permissionOf($radiusSession)->allows(ApiPermission::UserManagerSettings)
		&& str_contains($signinStore->read(), '"Net Ops, East","other"'), 'A RADIUS sign-in carries the Class groups; "OU=" is dropped.');
	// A directory-only user: no local account, the privileges come from the remote groups the server reports.
	$fakeRadius->users['carol'] = 'carol-pass';
	$carol = $service->login('carol', 'carol-pass', '203.0.113.20', NOW);
	$carolIdentity = $permissionOf($carol);
	asCheck($carolIdentity->username === 'carol' && !$carolIdentity->localAccount && $carolIdentity->allows(ApiPermission::UserManagerSettings)
		&& !$carolIdentity->allows(ApiPermission::AuthServers) && preg_match('#<external(/>|></external>)#', $signinStore->read()) === 1 && !str_contains($signinStore->read(), 'carol-pass'),
		'A directory-only user signs in with the privileges of the remote groups and without a local account.');
	$fakeRadius->classes = ['unmapped'];
	asCheck(refused(fn() => $service->login('carol', 'carol-pass', '203.0.113.21', NOW)) === 'invalid_credentials',
		'A directory-only user whose groups give no privilege gets no session.');
	$fakeRadius->classes = ['OU=Net Ops, East;other'];
	asCheck(refused(fn() => $service->login('carol', 'wrong', '203.0.113.22', NOW)) === 'invalid_credentials', 'A wrong directory password of a directory-only user is refused.');
	$beforeTotp = $signinStore->read();
	$signinStore->save(str_replace('<group><name>Net Ops, East</name>', '<group><totprequired/><name>Net Ops, East</name>', $beforeTotp));
	asCheck(ApiIdentity::authenticate($signinStore->document(), 'Bearer ' . $carol['token'], NOW) === null
		&& refused(fn() => $service->login('carol', 'carol-pass', '203.0.113.24', NOW)) === 'invalid_credentials',
		'A directory-only identity cannot use a group that requires local TOTP, even with an existing session.');
	$signinStore->save($beforeTotp);
	$signinStore->save(str_replace('<system>', '<system><user><name>carol</name><scope>user</scope><uid>2050</uid><disabled/></user>', $signinStore->read()));
	asCheck(ApiIdentity::authenticate($signinStore->document(), 'Bearer ' . $carol['token'], NOW) === null
		&& refused(fn() => $service->login('carol', 'carol-pass', '203.0.113.23', NOW)) === 'invalid_credentials',
		'A local account of the same name, even a disabled one, ends the directory-only session and blocks a new one.');
	// A RADIUS Access-Challenge: the first answer asks the question, the next call of the same client answers it once.
	$fakeRadius->users['dave'] = 'dave-pass';
	$fakeRadius->challenge = true;
	$askedBefore = $fakeRadius->calls;
	$prompt = refused(fn() => $service->login('dave', 'dave-pass', '203.0.113.30', NOW));
	asCheck($prompt === 'radius_challenge' && $fakeRadius->calls === $askedBefore + 1 && !str_contains($signinStore->read(), 'dave'), 'A challenge is shown to the user and creates no session.');
	try {
		$service->login('dave', 'dave-pass', '203.0.113.30', NOW);
	} catch (SignInRefused $asked) {
		asCheck($asked->getMessage() === 'Enter token' && $asked->status === 401, 'The prompt is the one the server sent.');
	}
	asCheck(refused(fn() => $service->login('dave', 'x', '203.0.113.31', NOW, 'token-123')) === 'invalid_credentials', 'An answer from another client address has nothing to answer.');
	asCheck(refused(fn() => $service->login('dave', 'x', '203.0.113.30', NOW, 'wrong-token')) === 'invalid_credentials', 'A wrong answer is refused.');
	refused(fn() => $service->login('dave', 'dave-pass', '203.0.113.30', NOW));
	$challengeRecord = new RadiusChallenges($signinDir);
	$oldServer = $servers->find($signinStore->document(), 'Corp RADIUS');
	$newServer = new AuthServer(['host' => '192.0.2.99'] + $oldServer->values);
	asCheck($challengeRecord->take('203.0.113.30', 'dave', $newServer, NOW) === null, 'A different server cannot receive a pending challenge.');
	$daveSession = $service->login('dave', 'ignored', '203.0.113.30', NOW, 'token-123');
	asCheck($permissionOf($daveSession)->username === 'dave', 'The right answer to the challenge signs the user in.');
	refused(fn() => $service->login('dave', 'dave-pass', '203.0.113.30', NOW));
	asCheck(refused(fn() => $service->login('dave', 'ignored', '203.0.113.30', NOW + RadiusChallenges::LIFETIME + 1, 'token-123')) === 'invalid_credentials',
		'A late answer has expired.');
	$fakeRadius->challenge = false;
} finally {
	asClean($signinDir);
}

// ---- 9. Session timeout reaches the session keys, and the routes ------------------------------------------------------------------
$idleDir = sys_get_temp_dir() . '/fs20-authidle-' . bin2hex(random_bytes(8));
mkdir($idleDir, 0700);
try {
	$idleStore = new ConfigurationStore($idleDir);
	$idleStore->initialize();
	$idleXml = static fn(string $minutes): string =>
		'<freesense format="2.0"><system><hostname>fw</hostname><user><name>ops</name><scope>user</scope><uid>2000</uid><priv>page-system-restapi-keys</priv><bcrypt-hash>'
		. $hasher->hash('ops-local-pass') . '</bcrypt-hash></user><webgui><session_timeout>' . $minutes . '</session_timeout></webgui></system><restapi><enable/></restapi></freesense>';
	$idleStore->save($idleXml('60'));
	$login = SignInRoutes::passwordSignIn($idleStore);
	$session = $login->login('ops', 'ops-local-pass', '203.0.113.20', NOW);
	asCheck($session['idle'] === 3600, 'The sign-in route builds its session keys with the saved idle time.');
	$header = 'Bearer ' . $session['token'];
	$keys = new SessionKeys($idleDir, SessionKeys::LIFETIME, WebGuiAuthSettings::read($idleStore->document())->idleSeconds());
	asCheck(!$keys->active($idleStore->document(), $header, NOW + 3601) && $keys->active($idleStore->document(), $header, NOW + 3599), 'A session ends after the saved idle time.');
	$idleStore->save(str_replace('<session_timeout>60</session_timeout>', '<session_timeout>0</session_timeout>', $idleStore->read()));
	$never = new SessionKeys($idleDir, SessionKeys::LIFETIME, WebGuiAuthSettings::read($idleStore->document())->idleSeconds());
	asCheck($never->active($idleStore->document(), $header, NOW + 86400 * 30), 'Zero minutes never ends an idle session.');
} finally {
	asClean($idleDir);
}

$routeDir = sys_get_temp_dir() . '/fs20-authroute-' . bin2hex(random_bytes(8));
mkdir($routeDir, 0700);
try {
	$secret = str_repeat('R', 43);
	$grants = ['reader' => ['page-system-usermanager-settings', 'page-system-authservers'], 'plain' => ['page-system-update-settings']];
	$userXml = '';
	$keys = '';
	$n = 0;
	foreach ($grants as $name => $list) {
		$userXml .= "<user><name>$name</name><scope>user</scope><uid>" . (3000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
			. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $list)) . '</user>';
		$keys .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
	}
	$routeStore = new ConfigurationStore($routeDir);
	$routeStore->initialize();
	$routeStore->save(str_replace(['<system><hostname>fw</hostname>', '</system><interfaces>'],
		['<system><hostname>fw</hostname>' . $userXml, '</system><restapi><enable/>' . $keys . '</restapi><interfaces>'], $pinned));
	$bearer = static fn(string $name): string => 'Bearer fsk_' . sprintf('%012x', array_search($name, array_keys($grants), true) + 1) . '_' . $secret;
	$router = new ManagementRouter(dirname(__DIR__) . '/src/usr/local', $routeDir, '', '', 0);
	$call = static function (string $method, string $uri, ?string $user = null, array $extra = []) use ($router, $bearer): array {
		$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $extra;
		if ($user !== null) $server['HTTP_AUTHORIZATION'] = $bearer($user);
		return $router->dispatch($server)->packet();
	};
	foreach (['/system/user-manager/settings' => 'auth-settings', '/system/user-manager/authservers' => 'auth-servers'] as $page => $module) {
		asCheck(ManagementRoute::resolve($page) === ManagementRoute::Shell && ManagementRoute::resolve('/api/v1' . $page) === ManagementRoute::CatalogData
			&& ManagementRoute::resolve("/assets/system/$module.js") === ManagementRoute::CatalogAsset
				&& PageCatalog::standard()->match($page) !== null, "$page resolves through the catalogue.");
		asCheck($call('GET', $page)['status'] === 200 && $call('GET', "/assets/system/$module.js")['status'] === 200 && $call('GET', '/api/v1' . $page)['status'] === 401
			&& $call('GET', '/api/v1' . $page, 'plain')['status'] === 403, "$page needs the page grant for its data.");
	}
	$list = $call('GET', '/api/v1/system/user-manager/authservers', 'reader');
	$data = $list['body']['data'];
	asCheck($list['status'] === 200 && count($data['servers']) === 2 && $data['servers'][0]['values']['ldap_bindpw_set'] === true && $data['servers'][1]['canDelete'] === false
		&& array_keys($data['options']['caChoices']) === ['global', '5aabbccddeeff']
			&& $data['options']['nasChoices'] === ['lan' => 'LAN - 192.168.1.1'] && strlen($data['revision']) === 64
		&& !str_contains(json_encode($list), BIND_SECRET) && !str_contains(json_encode($list), RADIUS_SECRET),
			'The list carries masked records, choices and a revision, never a secret.');
	$settings = $call('GET', '/api/v1/system/user-manager/settings', 'reader');
	asCheck($settings['status'] === 200 && $settings['body']['data']['authmode'] === 'Corp LDAP'
		&& $settings['body']['data']['servers'] === ['Corp LDAP' => 'Corp LDAP (LDAP)', 'Corp RADIUS' => 'Corp RADIUS (RADIUS)',
		'Local Database' => 'Local Database']
		&& $settings['body']['data']['session_timeout'] === 30, 'The settings read carries the values and the choices.');
	foreach (array_merge(AuthServerForm::cases(), AuthSettingsForm::cases()) as $form) {
		$put = $call('PUT', $form->path(), 'plain', ['HTTP_X_FREESENSE_COMMAND' => $form->value, 'HTTP_ORIGIN' => 'http://127.0.0.1', 'CONTENT_TYPE' => 'application/json']);
		asCheck($put['status'] === 403 && !isset($put['body']['data']), "{$form->value} answers 403 without the grant.");
	}
	asCheck(PrivilegeCatalog::standard()->ids() !== [] && in_array('page-system-usermanager-settings', PrivilegeCatalog::standard()->ids(), true)
		&& in_array('page-system-authservers', PrivilegeCatalog::standard()->ids(), true), 'Both page grants are in the privilege catalogue.');
	asCheck(ApiPermission::AuthServers->permits(['page-system-authservers'], []) && !ApiPermission::EditAuthServers->permits(['page-system-authservers', 'user-config-readonly'], [])
		&& !ApiPermission::UserManagerSettings->permits(['page-system-authservers'], [])
			&& ApiPermission::UserManagerSettings->permits(['page-system-usermanager-settings'], ['system.usermanager-settings:read'])
			&& !ApiPermission::UserManagerSettings->permits(['page-system-usermanager-settings'], ['interfaces:read']),
			'The page grants, the read-only rule and the scopes govern the pages.');
} finally {
	asClean($routeDir);
}
// ---- 11. Auth Refresh Time cache, UTF8 Encode and unauthenticated bind --------------------------------------------------------
$cacheDir = sys_get_temp_dir() . '/fs20-authcache-' . bin2hex(random_bytes(8));
mkdir($cacheDir, 0700);
try {
	$cachedDirectory = new FakeDirectory();
	$cachedDirectory->users = ['CN=Alice,OU=Staff,DC=example,DC=net' =>
		['password' => 'alice-pass', 'attributes' => ['samaccountname' => ['alice'], 'memberof' => ['CN=Staff,OU=G,DC=example,DC=net']]]];
	$cache = new \FreeSense\Auth\Servers\ExternalAuthCache($cacheDir);
	$cachedLog = [];
	$cached = new ExternalAuthenticator(new ConfiguredCaRefids(), new LdapClient($cachedDirectory), $radiusClient, 'webConfigurator-fw',
		static function (string $line) use (&$cachedLog): void { $cachedLog[] = $line; }, $cache);
	$groupSearches = static fn(): int => count(array_filter($cachedDirectory->searches, static fn(string $s): bool => str_contains($s, 'samaccountname=alice')));
	asCheck($cached->authenticate($doc, $staffServer, 'alice', 'alice-pass', 30, NOW) === ['Staff'], 'The first answer comes from the directory.');
	$stored = (string)file_get_contents($cacheDir . '/' . \FreeSense\Auth\Servers\ExternalAuthCache::FILE);
	asCheck(!str_contains($stored, 'alice-pass') && !str_contains($stored, 'alice') && !str_contains($stored, BIND_SECRET) && !str_contains($stored, hash('sha256', 'alice-pass'))
		&& (fileperms($cacheDir . '/' . \FreeSense\Auth\Servers\ExternalAuthCache::FILE) & 0777) === 0600, 'The private cache holds neither the user name, the password nor a secret.');
	// The directory changes the groups: within the refresh time the cached groups are used, but the password is still proved.
	$cachedDirectory->users['CN=Alice,OU=Staff,DC=example,DC=net']['attributes']['memberof'] = ['CN=Other,OU=G,DC=example,DC=net'];
	$opens = $cachedDirectory->opens;
	asCheck($cached->authenticate($doc, $staffServer, 'alice', 'alice-pass', 30, NOW + 10) === ['Staff'] && $cachedDirectory->opens === $opens + 1,
		'A fresh answer supplies the groups; the password bind still runs.');
	asCheck($cached->authenticate($doc, $staffServer, 'alice', 'wrong', 30, NOW + 11) === null, 'A cached answer never accepts a wrong password.');
	asCheck($cached->authenticate($doc, $staffServer, 'alice', 'alice-pass', 30, NOW + 31) === ['Other'], 'After the refresh time the groups are read again.');
	asCheck($cached->authenticate($doc, $staffServer, 'alice', 'alice-pass', 0, NOW + 32) === ['Other']
		&& $cache->groups($staffServer, 'alice', 0, NOW + 32) === null, 'A refresh time of 0 turns the cache off.');
	// A changed server record makes its entries stale; saving or deleting the server drops them.
	$changed = new AuthServer(['ldap_timeout' => '9'] + $staffServer->values);
	asCheck($cache->groups($staffServer, 'alice', 30, NOW + 40) === ['Other'] && $cache->groups($changed, 'alice', 30, NOW + 40) === null,
		'A changed server record is not answered from the cache.');
	$secretOnly = new AuthServer(['ldap_bindpw' => NEW_SECRET] + $staffServer->values);
	asCheck(\FreeSense\Auth\Servers\ExternalAuthCache::digest($secretOnly) === \FreeSense\Auth\Servers\ExternalAuthCache::digest($staffServer), 'The digest leaves the secrets out.');
	$cache->forgetServer($staffServer->refid());
	asCheck($cache->groups($staffServer, 'alice', 30, NOW + 41) === null, 'Saving the server drops its entries.');
	// An unreachable directory is remembered: the next sign-in within the refresh time goes straight to the Local Database.
	$cachedDirectory->down = true;
	asCheck($cached->authenticate($doc, $staffServer, 'alice', 'alice-pass', 30, NOW + 50) === null
		&& $cache->unavailable($staffServer, 'alice', 30, NOW + 50), 'An unreachable server is remembered.');
	$cachedDirectory->down = false;
	$opens = $cachedDirectory->opens;
	asCheck($cached->authenticate($doc, $staffServer, 'alice', 'alice-pass', 30, NOW + 60) === null && $cachedDirectory->opens === $opens,
		'Within the refresh time the server is not asked again.');
	asCheck($cached->authenticate($doc, $staffServer, 'alice', 'alice-pass', 30, NOW + 81) === ['Other'], 'After it the server is asked again.');
	asCheck(!str_contains(implode("\n", $cachedLog), 'alice'), 'The log never names the user.');
	// Bounded: only the newest entries stay.
	for ($i = 0; $i < \FreeSense\Auth\Servers\ExternalAuthCache::MAX_ENTRIES + 5; $i++) {
		$cache->remember($staffServer, "user$i", \FreeSense\Auth\Servers\ExternalAuthCache::ACCEPTED, ['g'], 30, NOW + 100 + $i);
	}
	$entries = json_decode((string)file_get_contents($cacheDir . '/' . \FreeSense\Auth\Servers\ExternalAuthCache::FILE), true);
	asCheck(count($entries) === \FreeSense\Auth\Servers\ExternalAuthCache::MAX_ENTRIES && $cache->groups($staffServer, 'user0', 30, NOW + 110) === null
		&& $cache->groups($staffServer, 'user' . (\FreeSense\Auth\Servers\ExternalAuthCache::MAX_ENTRIES + 4), 30, NOW + 360) === ['g'], 'The cache keeps the newest entries only.');
	asThrows(fn() => $cache->remember($staffServer, 'x', 'rejected', [], 30, NOW), InvalidArgumentException::class);
	$cache->clear();
	asCheck($cache->groups($staffServer, 'user300', 30, NOW + 360) === null, 'Clear drops every entry.');
	file_put_contents($cacheDir . '/' . \FreeSense\Auth\Servers\ExternalAuthCache::FILE, '{"broken"');
	asCheck($cache->groups($staffServer, 'alice', 30, NOW) === null, 'A damaged cache reads as empty.');

	// The sign-in path uses the configured refresh time (the AuthServerForm save drops the server's entries; see section 9).
	$signinCacheXml = str_replace('<authmode>Corp LDAP</authmode>', '<authmode>Corp LDAP</authmode><auth_refresh_time>45</auth_refresh_time>', $doc->saveXML());
	asCheck(WebGuiAuthSettings::read(ConfigurationDocument::parse($signinCacheXml))->refreshSeconds === 45, 'The sign-in reads the refresh time from User Manager > Settings.');

	// UTF8 Encode: only valid UTF-8 is sent; without it the bytes pass unchanged as pinned.
	$utf = new AuthServer(['ldap_utf8' => ''] + $staffServer->values);
	$cachedDirectory->users['CN=Jörg,OU=Staff,DC=example,DC=net'] = ['password' => 'pässword', 'attributes' => ['samaccountname' => ['jörg']]];
	$plainClient = new LdapClient($cachedDirectory);
	asCheck($plainClient->authenticate($utf, null, 'jörg', 'pässword') !== null
		&& $plainClient->authenticate($staffServer, null, 'jörg', 'pässword') !== null, 'International names sign in with and without UTF8 Encode.');
	$opens = $cachedDirectory->opens;
	asCheck($plainClient->authenticate($utf, null, 'jörg', "p\xE4ssword") === null && $cachedDirectory->opens === $opens,
		'With UTF8 Encode broken UTF-8 is refused before any request.');
	asThrows(fn() => $plainClient->authenticate(new AuthServer(['ldap_bindpw' => "bad\xFF"] + $utf->values), null, 'jörg', 'pässword'), LdapFailure::class);
	// Allow unauthenticated bind: the search account may bind with its DN and no password; a user never signs in without one.
	$unauthenticated = new AuthServer(['ldap_binddn' => 'CN=Alice,OU=Staff,DC=example,DC=net', 'ldap_bindpw' => ''] + $staffServer->values);
	$emptyBefore = $cachedDirectory->emptyBinds;
	$plainClient->authenticate($unauthenticated, null, 'alice', 'alice-pass');
	asCheck($cachedDirectory->emptyBinds === $emptyBefore, 'Without the option a DN without a password binds anonymously (pinned).');
	$allowed = new AuthServer(['ldap_allow_unauthenticated' => ''] + $unauthenticated->values);
	asCheck($plainClient->authenticate($allowed, null, 'alice', 'alice-pass') !== null && $cachedDirectory->emptyBinds === $emptyBefore + 1,
		'With the option the search account makes an unauthenticated bind.');
	asCheck($plainClient->authenticate($allowed, null, 'alice', '') === null && $cachedDirectory->emptyBinds === $emptyBefore + 1,
		'A user is never signed in with an empty password, whatever the option says.');
} finally {
	asClean($cacheDir);
}
echo "Authentication server checks passed.\n";
