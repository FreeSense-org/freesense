<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationImporter12;
use FreeSense\Notifications\NotificationContext;
use FreeSense\Notifications\NotificationSettings;
use FreeSense\Notifications\Smtp\SmtpSecurity;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkSettings(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

/** Synthetic configuration in the pinned Development 1.2 layout (Pushover and Slack are kept, unused). */
const FIXTURE_12 = '<?xml version="1.0"?><freesense><version>24.5</version><lastchange>1</lastchange>'
	. '<system><hostname>edge</hostname><domain>lab.test</domain><timezone>Europe/Berlin</timezone><consolebell>disabled</consolebell><disablebeep/>'
	. '<user><name>admin</name><scope>system</scope><uid>0</uid><groupname>admins</groupname></user></system>'
	. '<interfaces><lan><if>em1</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
	. '<filter><rule><type>pass</type><descr>keep</descr></rule></filter>'
	. '<notifications>'
	. '<certexpire><enable>disabled</enable><ignore_revoked>enabled</ignore_revoked><expiredays>14</expiredays></certexpire>'
	. '<smtp><ipaddress>mail.lab.test</ipaddress><port>465</port><timeout>15</timeout><ssl>true</ssl><sslvalidate>disabled</sslvalidate>'
	. '<fromaddress>fw@lab.test</fromaddress><notifyemailaddress>ops@lab.test</notifyemailaddress><username>mailer</username>'
	. '<password>S3cret-pass</password><authentication_mechanism>LOGIN</authentication_mechanism></smtp>'
	. '<telegram><enabled>true</enabled><api>123456789:ABCdef_ghiJKL</api><chatid>-100123</chatid></telegram>'
	. '<pushover><enabled>false</enabled><apikey>azGDORePK8gMaC0QOYAMyEEuzJnyUi</apikey><userkey>uQiRzpo4DXghDmr9QzzfQu27cmVRsG</userkey><sound>devicedefault</sound><priority>0</priority><retry>60</retry><expire>300</expire></pushover>'
	. '<slack><enabled>false</enabled><api>xoxb-123-456</api><channel>alerts</channel></slack>'
	. '</notifications></freesense>';

const SECRETS = ['S3cret-pass', '123456789:ABCdef_ghiJKL', 'https://hooks.lab.test/services/T000/B000/s3cr3tTokenValue'];

function imported(): DOMDocument {
	$result = ConfigurationImporter12::import(FIXTURE_12);
	checkSettings($result['report']['unsupported'] === [] && in_array('notifications', $result['report']['imported'], true), 'The importer keeps the notifications section');
	return ConfigurationDocument::parse($result['xml']);
}

/** A complete valid save request: what the page submits, with the secrets omitted unless given. */
function fields(array $override = []): array {
	return $override + ['cert_enable_notify' => false, 'revoked_cert_ignore_notify' => true, 'certexpiredays' => 14, 'disable_smtp' => false,
		'smtpipaddress' => 'mail.lab.test', 'smtpport' => 465, 'smtptimeout' => 15, 'smtpsecurity' => 'ssl', 'sslvalidate' => false,
		'smtpfromaddress' => 'fw@lab.test', 'smtpnotifyemailaddress' => 'ops@lab.test', 'smtpusername' => 'mailer', 'smtpauthmech' => 'LOGIN',
		'consolebell' => false, 'disablebeep' => true, 'enable_telegram' => true, 'chatid' => '-100123', 'enable_webhook' => false, 'webhook_allow_private' => false];
}

function section(DOMDocument $doc, string $path): string {
	$node = (new DOMXPath($doc))->query($path)->item(0);
	return $node === null ? '' : $node->C14N();
}

function refused(callable $call, string $field): void {
	try {
		$call();
	} catch (InvalidField $error) {
		checkSettings($error->field === $field, "The error names $field, not {$error->field}");
		foreach (SECRETS as $secret) checkSettings(!str_contains($error->getMessage(), $secret), 'The error message holds a secret');
		return;
	}
	throw new RuntimeException("Accepted an invalid $field.");
}

// Reading a 1.2 configuration.
$doc = imported();
$settings = NotificationSettings::read($doc);
checkSettings(!$settings->certificates->enabled && $settings->certificates->ignoreRevoked && $settings->certificates->days === 14, 'Certificate expiry');
checkSettings($settings->smtp->host === 'mail.lab.test' && $settings->smtp->port === 465 && $settings->smtp->timeout === 15 && $settings->smtp->security === SmtpSecurity::Ssl
	&& !$settings->smtp->validate && $settings->smtp->mechanism === 'LOGIN' && $settings->smtp->password === 'S3cret-pass' && !$settings->smtp->disabled, 'SMTP settings');
checkSettings($settings->telegram->enabled && $settings->telegram->chatId === '-100123' && $settings->telegram->token === '123456789:ABCdef_ghiJKL', 'Telegram settings');
checkSettings(!$settings->sound->consoleBell && $settings->sound->disableBeep && !$settings->webhook->enabled, 'Sounds and the empty webhook');
$context = NotificationContext::fromDocument($doc);
checkSettings($context->host === 'edge.lab.test' && $context
	->activeChannels() === [\FreeSense\Notifications\Channel::Email, \FreeSense\Notifications\Channel::Telegram], 'Active channels and host');

// Defaults on an empty configuration, as in the pinned page.
$empty = NotificationSettings::read(ConfigurationDocument::parse('<freesense format="2.0"><system><hostname>x</hostname></system></freesense>'));
checkSettings($empty->certificates->enabled && !$empty->certificates->ignoreRevoked && $empty->certificates->days === 27 && $empty->smtp->validate
	&& $empty->smtp->mechanism === 'PLAIN'
	&& $empty->smtp->effectivePort() === 25 && $empty->smtp->effectiveTimeout() === 20 && $empty->sound->consoleBell && !$empty->sound->disableBeep, 'Pinned defaults');
foreach ([['<enabled>false</enabled>', false], ['<enabled>true</enabled>', true], ['<enabled/>', true], ['<enabled>0</enabled>', false], ['', false]] as [$xml, $on]) {
	$read = NotificationSettings::read(ConfigurationDocument::parse('<freesense format="2.0"><notifications><telegram>' . $xml . '</telegram></notifications></freesense>'));
	checkSettings($read->telegram->enabled === $on, "Flag $xml");
}

// The draft never carries a secret, and the revision ignores them.
$draft = NotificationSettings::draft($doc);
foreach (SECRETS as $secret) checkSettings(!str_contains(json_encode($draft), $secret), 'The draft holds a secret');
checkSettings(!array_key_exists('smtppassword', $draft) && !array_key_exists('api', $draft) && !array_key_exists('webhookurl', $draft)
	&& !str_contains(json_encode($draft), 'pushover')
	&& $draft['smtppasswordSet'] === true && $draft['apiSet'] === true && $draft['webhookurlSet'] === false && $draft['smtpport'] === 465
		&& $draft['smtpsecurity'] === 'ssl', 'Draft shape');
$other = imported();
(new DOMXPath($other))->query('//password')->item(0)->textContent = 'Different-pass';
checkSettings(NotificationSettings::draft($other)['revision'] === $draft['revision'], 'The revision does not depend on a secret');
(new DOMXPath($other))->query('//ipaddress')->item(0)->textContent = 'mail2.lab.test';
checkSettings(NotificationSettings::draft($other)['revision'] !== $draft['revision'], 'The revision follows the values');

// A save with unchanged values leaves every other section, Pushover and Slack byte-identical.
$before = imported();
$saved = NotificationSettings::replace($doc, $draft['revision'], fields());
foreach (['/freesense/interfaces', '/freesense/filter', '/freesense/notifications/pushover', '/freesense/notifications/slack',
	'/freesense/system/user', '/freesense/system/hostname',
	'/freesense/system/timezone'] as $path) {
	checkSettings(section($doc, $path) === section($before, $path), "$path is unchanged");
}
checkSettings(section($doc, '/freesense/notifications/smtp/password') === '<password>S3cret-pass</password>', 'An omitted password is kept');
checkSettings($saved['revision'] === $draft['revision'] && NotificationSettings::draft($doc) === $saved, 'Saving the same values keeps the revision');
$names = static fn(DOMDocument $d, string $path): array => array_map(static fn(DOMNode $n): string => $n->nodeName, iterator_to_array((new DOMXPath($d))->query($path . '/*')));
checkSettings($names($doc, '/freesense') === $names($before, '/freesense'), 'No top-level section appears or disappears');
checkSettings($names($doc, '/freesense/notifications') === ['certexpire', 'smtp', 'telegram', 'pushover', 'slack'], 'The notifications children keep their order');

// Security modes and the stored element names.
$mode = static function (string $security) use ($doc): string {
	$d = ConfigurationDocument::parse($doc->saveXML());
	$revision = NotificationSettings::draft($d)['revision'];
	NotificationSettings::replace($d, $revision, fields(['smtpsecurity' => $security, 'smtpport' => 587]
		+ ($security === 'none' ? ['smtppassword' => '', 'smtpusername' => ''] : [])));
	$smtp = (new DOMXPath($d))->query('/freesense/notifications/smtp')->item(0);
	return implode(',', array_map(static fn(DOMNode $n): string => $n->nodeName,
		array_filter(iterator_to_array($smtp->childNodes), static fn(DOMNode $n): bool => in_array($n->nodeName, ['ssl', 'starttls'], true))));
};
checkSettings($mode('ssl') === 'ssl' && $mode('starttls') === 'starttls' && $mode('none') === '', 'ssl and starttls flags');

// Secrets: replace, keep, clear.
$d = imported();
$revision = NotificationSettings::draft($d)['revision'];
NotificationSettings::replace($d, $revision, fields(['smtppassword' => 'N3w-pass', 'api' => '987:NEW_key']));
checkSettings(section($d, '/freesense/notifications/smtp/password') === '<password>N3w-pass</password>'
	&& section($d, '/freesense/notifications/telegram/api') === '<api>987:NEW_key</api>', 'Secrets are replaced');
NotificationSettings::replace($d, NotificationSettings::draft($d)['revision'], fields(['smtppassword' => '', 'api' => '', 'enable_telegram' => false, 'chatid' => '']));
checkSettings(section($d, '/freesense/notifications/smtp/password') === '' && section($d, '/freesense/notifications/telegram/api') === ''
	&& NotificationSettings::draft($d)['smtppasswordSet'] === false, 'Secrets are cleared by an empty value');

// Nothing is written when any part is invalid, even when earlier parts are valid.
$d = imported();
$revision = NotificationSettings::draft($d)['revision'];
$untouched = $d->saveXML();
foreach ([
	['certexpiredays', ['certexpiredays' => 0, 'chatid' => 'ok']],
	['certexpiredays', ['certexpiredays' => 3651]],
	['smtpipaddress', ['smtpipaddress' => 'bad host name']],
	['smtpipaddress', ['smtpipaddress' => 'mail.lab.test:25']],
	['smtpnotifyemailaddress', ['smtpnotifyemailaddress' => '']],
	['smtpnotifyemailaddress', ['smtpnotifyemailaddress' => 'ops@lab.test, evil@x.test']],
	['smtpnotifyemailaddress', ['smtpnotifyemailaddress' => "ops@lab.test\r\nBcc: evil@x.test"]],
	['smtpfromaddress', ['smtpfromaddress' => '"Ops" <fw@lab.test>']],
	['smtpsecurity', ['smtpsecurity' => 'none']],
	['smtppassword', ['smtppassword' => "pass\r\nword"]],
	['api', ['api' => 'bad key!']],
	['chatid', ['chatid' => 'bad chat']],
	['webhookurl', ['webhookurl' => 'http://hooks.lab.test/x', 'enable_webhook' => true]],
	['webhookurl', ['webhookurl' => '', 'enable_webhook' => true]],
	['webhookurl', ['webhookurl' => 'https://10.0.0.8/x']],
] as [$field, $override]) {
	refused(fn() => NotificationSettings::replace($d, $revision, fields($override)), $field);
	checkSettings($d->saveXML() === $untouched, "A rejected $field changes nothing");
}
// A disabled or blank mail section needs no recipient, as in the pinned page.
$blank = NotificationSettings::replace($d, $revision, fields(['disable_smtp' => true, 'smtpnotifyemailaddress' => '', 'smtpusername' => '', 'smtppassword' => '']));
checkSettings($blank['disable_smtp'] === true && $blank['smtpnotifyemailaddress'] === '', 'Disabled SMTP needs no recipient');
$cleared = NotificationSettings::replace($d, NotificationSettings::draft($d)['revision'],
	fields(['smtpipaddress' => '', 'smtpnotifyemailaddress' => '', 'smtpusername' => '', 'smtppassword' => '']));
checkSettings($cleared['smtpipaddress'] === '', 'A blank server is allowed');
// Boundaries accepted.
$d = imported();
foreach ([['certexpiredays' => 1], ['certexpiredays' => 3650], ['smtpport' => 1], ['smtpport' => 65535], ['smtptimeout' => 1], ['smtptimeout' => 300], ['smtpauthmech' => 'PLAIN'],
	['smtpipaddress' => '192.0.2.25'], ['smtpipaddress' => '2001:db8::25'], ['smtpnotifyemailaddress' => 'a.b+c@sub.lab.test'], ['chatid' => '@my_channel-1']] as $override) {
	NotificationSettings::replace($d, NotificationSettings::draft($d)['revision'], fields($override));
}
// A stale revision is a conflict, not a write.
$stale = $d->saveXML();
try {
	NotificationSettings::replace($d, $revision, fields());
	throw new RuntimeException('A stale revision was accepted.');
} catch (DomainException) {
}
checkSettings($d->saveXML() === $stale, 'A conflict changes nothing');

// Webhook elements are additive and removable.
$d = imported();
NotificationSettings::replace($d, NotificationSettings::draft($d)['revision'],
	fields(['enable_webhook' => true, 'webhookurl' => 'https://hooks.lab.test/services/T000/B000/s3cr3tTokenValue',
	'webhook_allow_private' => false]));
$view = NotificationSettings::draft($d);
checkSettings($view['enable_webhook'] === true && $view['webhookurlSet'] === true && $view['webhookhost'] === 'hooks.lab.test'
	&& !str_contains(json_encode($view), 's3cr3t'), 'Webhook saved and hidden');
checkSettings(str_contains(section($d, '/freesense/notifications/webhook'), '<enabled></enabled>')
	&& !str_contains(section($d, '/freesense/notifications/webhook'), 'allowprivate'), 'Webhook elements');
NotificationSettings::replace($d, $view['revision'], fields(['enable_webhook' => false, 'webhookurl' => '']));
checkSettings(!str_contains($d->saveXML(), 's3cr3t'), 'The webhook address can be removed');

echo "Notification settings: 1.2 import, defaults, secret-free draft and revision, byte-stable saves, write-only secrets, validate-before-write and conflicts passed.\n";
