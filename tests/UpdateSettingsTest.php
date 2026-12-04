<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\Update\UpdateSettingsForm;
use FreeSense\Http\Update\UpdateSettingsPage;
use FreeSense\System\Update\DeviceTimezone;
use FreeSense\System\Update\UpdateChannel;
use FreeSense\System\Update\UpdateChannelCatalog;
use FreeSense\System\Update\UpdateSettings;
use FreeSense\System\Update\UpdateBehaviour;
use FreeSense\System\Update\UpdateInterval;
use FreeSense\System\Update\UpdatePolicy;
use FreeSense\System\Update\UpdateRunner;
use FreeSense\System\Update\UpdateStatus;
use FreeSense\Validation\InvalidField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

/** A release updater that records its calls. */
final class FakeRunner implements UpdateRunner {
	public array $calls = [];
	public function __construct(public UpdateStatus $status, private ?Throwable $fails = null) {}
	public function status(): UpdateStatus { return $this->status; }
	public function check(): UpdateStatus { $this->calls[] = 'check'; return $this->fails === null ? $this->status : throw $this->fails; }
	public function apply(): UpdateStatus { $this->calls[] = 'apply'; return $this->fails === null ? $this->status : throw $this->fails; }
}

function updCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}
function updSection(DOMDocument $d, string $tag): string {
	return $d->saveXML((new DOMXPath($d))->query('/freesense/' . $tag)->item(0));
}

// 1. Channels, intervals and behaviours.
updCheck(array_column(UpdateChannel::cases(), 'value') === ['test', 'devel', 'stable'], 'The channel names are those of the signed channel documents.');
updCheck(UpdateChannel::Stable->warning() === null && UpdateChannel::Test->warning() !== null && UpdateChannel::Development->warning() !== null,
	'Test and Development carry a warning, Stable none.');
updCheck(array_column(UpdateInterval::cases(), 'value') === ['off', 'daily', 'weekly', 'monthly']
	&& array_column(UpdateBehaviour::cases(), 'value') === ['notify', 'download', 'install'], 'Interval and behaviour values are the policy values.');
$devOffer = array_column(UpdateChannelCatalog::forBuild('2.0.0-dev.20261203.36', null)->choices(), 'value');
$stableOffer = array_column(UpdateChannelCatalog::forBuild('2.0.0', null)->choices(), 'value');
updCheck($devOffer === ['test', 'devel', 'stable'] && $stableOffer === ['devel', 'stable']
	&& array_column(UpdateChannelCatalog::forBuild(null, null)->choices(), 'value') === ['devel', 'stable'], 'The test channel is offered on Development builds only.');

// 2. Defaults: no policy element, an imported 1.2 configuration and its retired elements.
$fixture = '<freesense format="2.0"><system><hostname>fw</hostname><pkg_repo_conf_path>/usr/local/etc/pkg/repos/FreeSense-repo-testing.conf</pkg_repo_conf_path>'
	. '<firmware><disablecheck/></firmware><gitsync><repositoryurl>https://example.invalid/x.git</repositoryurl><branch>main</branch><dryrun/></gitsync></system>'
	. '<interfaces><wan><if>em0</if></wan></interfaces><filter><rule><tracker>1</tracker></rule></filter></freesense>';
$doc = ConfigurationDocument::parse($fixture);
$defaults = UpdatePolicy::read($doc);
updCheck($defaults == UpdatePolicy::defaults() && $defaults->view() === ['check_interval' => 'weekly', 'check_day' => 0, 'check_time' => '03:00', 'behaviour' => 'notify',
	'security_auto' => false, 'channel' => 'test', 'window_start' => '02:00', 'window_end' => '05:00'], 'A configuration without the policy reads as the defaults.');
updCheck(!UpdateSettings::read($doc)->policy->checkDisabled(), 'The retired 1.2 check flag and branch are not read.');
$bare = UpdatePolicy::read(ConfigurationDocument::parse('<freesense format="2.0"><system/></freesense>'));
updCheck($bare == UpdatePolicy::defaults() && UpdatePolicy::read(ConfigurationDocument::parse('<freesense format="2.0"/>')) == UpdatePolicy::defaults(),
	'An empty or absent system section reads as the defaults.');
$draft = UpdateSettings::draft($doc);
updCheck(strlen($draft['revision']) === 64 && $draft['check_interval'] === 'weekly' && $draft['security_auto'] === false, 'The draft carries a revision and the values.');
// A stored policy, and stored values that are not valid.
$stored = ConfigurationDocument::parse('<freesense format="2.0"><system><update><policy><check_interval>monthly</check_interval><check_day>15</check_day>'
	. '<check_time>04:30</check_time><behaviour>install</behaviour><security_auto>yes</security_auto><channel>stable</channel><window_start>22:00</window_start>'
	. '<window_end>01:30</window_end></policy></update></system></freesense>');
$policy = UpdatePolicy::read($stored);
updCheck($policy->interval === UpdateInterval::Monthly && $policy->checkDay === 15 && $policy->checkTime === '04:30' && $policy->behaviour === UpdateBehaviour::Install
	&& $policy->securityAuto && $policy->channel === UpdateChannel::Stable && $policy->windowStart === '22:00' && $policy->windowEnd === '01:30', 'A stored policy is read.');
$broken = UpdatePolicy::read(ConfigurationDocument::parse('<freesense format="2.0"><system><update><policy><check_interval>hourly</check_interval><check_day>99</check_day>'
	. '<check_time>25:00</check_time><behaviour>reboot</behaviour><channel>nightly</channel><window_start>03:00</window_start><window_end>03:00</window_end></policy></update></system></freesense>'));
updCheck($broken == UpdatePolicy::defaults(), 'Stored values that are not valid read as their defaults, including an empty window.');
$monthlyZero = UpdatePolicy::read(ConfigurationDocument::parse('<freesense format="2.0"><system><update><policy><check_interval>monthly</check_interval><check_day>0</check_day></policy></update></system></freesense>'));
updCheck($monthlyZero->interval === UpdateInterval::Monthly && $monthlyZero->checkDay === 1, 'A monthly interval with no valid day reads as the first.');

// 3. Save: only the policy element changes, everything else is byte identical.
$catalog = UpdateChannelCatalog::forBuild('2.0.0-dev.20261203.36', null);
$fields = static fn(array $over = []): array => $over + ['check_interval' => 'daily', 'check_day' => 0, 'check_time' => '01:15', 'behaviour' => 'install', 'security_auto' => true,
	'channel' => 'stable', 'window_start' => '02:00', 'window_end' => '04:00'];
$before = [];
foreach (['interfaces', 'filter'] as $tag) {
	$before[$tag] = updSection($doc, $tag);
}
$systemBefore = [];
foreach (['hostname', 'pkg_repo_conf_path', 'firmware', 'gitsync'] as $tag) {
	$systemBefore[$tag] = (string)$doc->saveXML((new DOMXPath($doc))->query('/freesense/system/' . $tag)->item(0));
}
$saved = UpdateSettings::replace($doc, $draft['revision'], $fields(), $catalog);
updCheck($saved['check_interval'] === 'daily' && $saved['behaviour'] === 'install' && $saved['security_auto'] === true && $saved['channel'] === 'stable'
	&& $saved['revision'] !== $draft['revision'], 'Save returns the new draft.');
$reloaded = ConfigurationDocument::parse($doc->saveXML());
foreach ($before as $tag => $bytes) {
	updCheck(updSection($reloaded, $tag) === $bytes, "Section $tag stays byte identical.");
}
foreach ($systemBefore as $tag => $bytes) {
	updCheck((string)$reloaded->saveXML((new DOMXPath($reloaded))->query('/freesense/system/' . $tag)->item(0)) === $bytes, "The retired or foreign system element $tag is untouched.");
}
updCheck(preg_match('#<update><policy><check_interval>daily</check_interval><check_day>0</check_day><check_time>01:15</check_time><behaviour>install</behaviour>'
	. '<security_auto>yes</security_auto><channel>stable</channel><window_start>02:00</window_start><window_end>04:00</window_end></policy></update>#', $doc->saveXML()) === 1,
	'The policy is stored under system/update/policy in the documented order and spelling.');
updCheck(UpdatePolicy::read($reloaded) == UpdateSettings::read($doc)->policy, 'What was written reads back.');
updCheck(UpdateSettings::replace($doc, $saved['revision'], $fields(), $catalog)['revision'] === $saved['revision'], 'Saving the same values changes nothing.');
$none = ConfigurationDocument::parse('<freesense format="2.0"><other>keep</other></freesense>');
UpdateSettings::replace($none, UpdateSettings::draft($none)['revision'], $fields(), $catalog);
updCheck(str_contains($none->saveXML(), '<system><update><policy>') && str_contains($none->saveXML(), '<other>keep</other>'), 'The system section is created when needed.');
$extra = ConfigurationDocument::parse('<freesense format="2.0"><system><update><keep>1</keep></update></system></freesense>');
UpdateSettings::replace($extra, UpdateSettings::draft($extra)['revision'], $fields(), $catalog);
updCheck(str_contains($extra->saveXML(), '<keep>1</keep>'), 'Other children of system/update are kept.');

// 4. Refusals: every failing value names its field and nothing is written.
$refuse = static function (array $over, string $field, ?string $message = null) use ($doc, $catalog, $fields): void {
	$xmlBefore = $doc->saveXML();
	try {
		UpdateSettings::replace($doc, UpdateSettings::draft($doc)['revision'], $fields($over), $catalog);
		throw new RuntimeException("The values " . json_encode($over) . ' must be refused.');
	} catch (InvalidField $error) {
		updCheck($error->field === $field && ($message === null || $error->getMessage() === $message), "Wrong refusal for $field: {$error->field}: {$error->getMessage()}");
	}
	updCheck($doc->saveXML() === $xmlBefore, 'A refused save writes nothing.');
};
$refuse(['check_interval' => 'hourly'], 'check_interval');
$refuse(['behaviour' => 'reboot'], 'behaviour');
$refuse(['channel' => 'nightly'], 'channel', UpdatePolicy::ERROR_CHANNEL_UNKNOWN);
$refuse(['channel' => '../stable'], 'channel');
$refuse(['check_interval' => 'weekly', 'check_day' => 7], 'check_day', UpdatePolicy::ERROR_DAY_WEEKLY);
$refuse(['check_interval' => 'monthly', 'check_day' => 0], 'check_day', UpdatePolicy::ERROR_DAY_MONTHLY);
$refuse(['check_interval' => 'monthly', 'check_day' => 29], 'check_day');
$refuse(['check_day' => -1], 'check_day');
$refuse(['check_day' => '3'], 'check_day');
foreach (['24:00', '3:00', '03:60', '03:00 ', '', 'noon', '0300'] as $bad) {
	foreach (['check_time', 'window_start', 'window_end'] as $name) {
		$refuse([$name => $bad], $name, UpdatePolicy::ERROR_TIME);
	}
}
$refuse(['window_start' => '03:00', 'window_end' => '03:00'], 'window_end', UpdatePolicy::ERROR_WINDOW);
$refuse(['security_auto' => 'yes'], 'security_auto');
$refuse(['security_auto' => null], 'security_auto');
// A window that runs over midnight is not empty.
UpdatePolicy::fromFields($fields(['window_start' => '23:00', 'window_end' => '01:00']), $catalog);
// The test channel needs a Development build; a narrowed offer is enforced.
$stableCatalog = UpdateChannelCatalog::forBuild('2.0.0', null);
try {
	UpdatePolicy::fromFields($fields(['channel' => 'test']), $stableCatalog);
	throw new RuntimeException('The test channel must be refused on a Stable build.');
} catch (InvalidField $error) {
	updCheck($error->field === 'channel' && $error->getMessage() === UpdatePolicy::ERROR_CHANNEL_TEST, 'The test channel is refused on a non-Development build.');
}
updCheck(UpdatePolicy::fromFields($fields(['channel' => 'test']), $catalog)->channel === UpdateChannel::Test, 'The test channel is accepted on a Development build.');
$narrow = new UpdateChannelCatalog([UpdateChannel::Test, UpdateChannel::Development], null);
try {
	UpdatePolicy::fromFields($fields(['channel' => 'stable']), $narrow);
	throw new RuntimeException('A channel the update system does not offer must be refused.');
} catch (InvalidField $error) {
	updCheck($error->field === 'channel' && $error->getMessage() === UpdateSettings::ERROR_CHANNEL, 'A narrowed offer (downgrade guard) is enforced.');
}
try {
	UpdateSettings::replace($doc, str_repeat('0', 64), $fields(), $catalog);
	throw new RuntimeException('A stale revision must be refused.');
} catch (DomainException) {
}

// 4b. Maintenance window and schedule slots (pure functions of the policy and a time).
$at = static fn(string $time): DateTimeImmutable => new DateTimeImmutable($time, new DateTimeZone('Europe/Copenhagen'));
$day = new UpdatePolicy(windowStart: '02:00', windowEnd: '05:00');
updCheck($day->inWindow($at('2026-12-06 02:00')) && $day->inWindow($at('2026-12-06 04:59')) && !$day->inWindow($at('2026-12-06 05:00')) && !$day->inWindow($at('2026-12-06 01:59')),
	'The window includes its start and excludes its end.');
$night = new UpdatePolicy(windowStart: '22:00', windowEnd: '02:00');
updCheck($night->inWindow($at('2026-12-06 23:30')) && $night->inWindow($at('2026-12-06 00:30')) && !$night->inWindow($at('2026-12-06 12:00')) && !$night->inWindow($at('2026-12-06 02:00')),
	'A window may run over midnight.');
// 2026-12-06 is a Sunday (w=0), 2026-12-02 a Wednesday.
$weekly = new UpdatePolicy(UpdateInterval::Weekly, 0, '03:00');
updCheck($weekly->lastCheckSlot($at('2026-12-06 03:00'))->format('Y-m-d H:i') === '2026-12-06 03:00'
	&& $weekly->lastCheckSlot($at('2026-12-06 02:59'))->format('Y-m-d H:i') === '2026-11-29 03:00'
	&& $weekly->lastCheckSlot($at('2026-12-02 12:00'))->format('Y-m-d H:i') === '2026-11-29 03:00'
	&& $weekly->nextCheckSlot($at('2026-12-02 12:00'))->format('Y-m-d H:i') === '2026-12-06 03:00', 'The weekly slot is the chosen weekday and time.');
$wednesday = new UpdatePolicy(UpdateInterval::Weekly, 3, '12:00');
updCheck($wednesday->lastCheckSlot($at('2026-12-02 12:00'))->format('Y-m-d H:i') === '2026-12-02 12:00'
	&& $wednesday->lastCheckSlot($at('2026-12-02 11:59'))->format('Y-m-d H:i') === '2026-11-25 12:00', 'Day 3 is Wednesday.');
$daily = new UpdatePolicy(UpdateInterval::Daily, 0, '01:30');
updCheck($daily->lastCheckSlot($at('2026-12-06 01:29'))->format('Y-m-d H:i') === '2026-12-05 01:30'
	&& $daily->lastCheckSlot($at('2026-12-06 01:30'))->format('Y-m-d H:i') === '2026-12-06 01:30'
	&& $daily->nextCheckSlot($at('2026-12-06 08:00'))->format('Y-m-d H:i') === '2026-12-07 01:30', 'The daily slot is the chosen time.');
$monthly = new UpdatePolicy(UpdateInterval::Monthly, 28, '00:10');
updCheck($monthly->lastCheckSlot($at('2026-12-10 12:00'))->format('Y-m-d H:i') === '2026-11-28 00:10'
	&& $monthly->lastCheckSlot($at('2026-12-28 00:10'))->format('Y-m-d H:i') === '2026-12-28 00:10'
	&& $monthly->lastCheckSlot($at('2026-01-05 00:00'))->format('Y-m-d H:i') === '2025-12-28 00:10'
	&& $monthly->nextCheckSlot($at('2026-12-30 00:00'))->format('Y-m-d H:i') === '2027-01-28 00:10', 'The monthly slot is the chosen day, over a year change too.');
$off = new UpdatePolicy(UpdateInterval::Off);
updCheck($off->lastCheckSlot($at('2026-12-06 03:00')) === null && $off->nextCheckSlot($at('2026-12-06 03:00')) === null && $off->checkDisabled(), 'Off has no slot.');
updCheck((new UpdatePolicy(behaviour: UpdateBehaviour::Install))->installsAutomatically(false)
	&& !(new UpdatePolicy(behaviour: UpdateBehaviour::Notify))->installsAutomatically(false)
	&& (new UpdatePolicy(behaviour: UpdateBehaviour::Notify, securityAuto: true))->installsAutomatically(true)
	&& !(new UpdatePolicy(behaviour: UpdateBehaviour::Download, securityAuto: true))->installsAutomatically(false), 'Security updates install automatically only with the switch.');

// 5. Version file: plain line only.
$dir = sys_get_temp_dir() . '/fs20-update-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$file = $dir . '/version';
	file_put_contents($file, "2.0.0-DEVELOPMENT\n");
	updCheck((new UpdateChannelCatalog([], $file))->version() === '2.0.0-DEVELOPMENT', 'The installed version is read.');
	foreach (["a b\n", "x\ny\n", str_repeat('1', 65), '', "bad\0nul"] as $bad) {
		file_put_contents($file, $bad);
		updCheck((new UpdateChannelCatalog([], $file))->version() === null, 'A malformed version file reads as unknown.');
	}
	updCheck((new UpdateChannelCatalog([], $dir . '/missing'))->version() === null, 'A missing version file reads as unknown.');
	$model = (new UpdateChannelCatalog(UpdateChannel::cases(), $file))->model(new UpdateSettings(UpdatePolicy::defaults()->withChannel(UpdateChannel::Test)));
	updCheck(array_column($model['choices'], 'value') === ['test', 'devel', 'stable'] && $model['channelLabel'] === 'Test'
		&& $model['warning'] !== null, 'The model lists the channels.');

	// 6. Store, form and page.
	$config = new ConfigurationStore($dir);
	$config->initialize();
	$config->save($fixture);
	$form = UpdateSettingsForm::Save;
	updCheck($form->permission() === ApiPermission::EditUpdateSettings && $form->path() === '/api/v1/system/update/settings'
		&& $form->schema()['maxRequestBytes'] === FormInput::limits($form->schema())[0], 'The command is registered under its page.');
	$schema = $form->schema();
	updCheck($schema['fields']['channel']['choices'] === ['test', 'devel', 'stable'] && $schema['fields']['check_interval']['choices'] === ['off', 'daily', 'weekly', 'monthly']
		&& $schema['fields']['behaviour']['choices'] === ['notify', 'download', 'install'] && $schema['choiceLabels']['channel']['devel'] === 'Development', 'The schema offers the policy choices.');
	foreach ($schema['fields'] as $name => $field) {
		updCheck(is_bool($field['required']), "Field $name declares required explicitly.");
	}
	$names = array_keys($schema['fields']);
	sort($names);
	$expected = ['revision', ...UpdatePolicy::FIELDS];
	sort($expected);
	updCheck($names === $expected, 'The schema carries exactly the policy fields.');
	updCheck(UpdateSettingsForm::InstallNow->path() === '/api/v1/system/update/settings/install'
		&& UpdateSettingsForm::InstallNow->permission() === ApiPermission::EditSystemUpdate && UpdateSettingsForm::InstallNow->schema()['fields'] === []
		&& is_string(UpdateSettingsForm::InstallNow->schema()['confirmation']), 'Install now is its own confirmed command; Check now is the System Update job.');
	$runner = new FakeRunner(new UpdateStatus(checkedAt: 1790000000, current: '2.0.0-dev.1', offered: '2.0.0-dev.2', security: true, rebootRequired: true));
	$now = new DateTimeImmutable('2026-12-06 12:00:00', new DateTimeZone('UTC'));
	$page = new UpdateSettingsPage(new UpdateChannelCatalog(UpdateChannel::cases(), null), $runner, $now);
	$packet = $page->read($config, $config->document(), UpdateSettingsForm::PATH)->packet();
	updCheck($packet['status'] === 200 && $packet['body']['data']['check_interval'] === 'weekly' && $packet['body']['data']['channel'] === 'test'
		&& isset($packet['body']['data']['revision'], $packet['body']['data']['choices']) && $packet['body']['data']['version'] === null
		&& $packet['body']['data']['status']['offered'] === '2.0.0-dev.2' && $packet['body']['data']['nextCheck'] === (new DateTimeImmutable('2026-12-13 03:00', new DateTimeZone('UTC')))->getTimestamp(),
		'The reader serves the settings, the state of the last check and the next check.');
	updCheck($page->read($config, $config->document(), UpdateSettingsForm::PATH . '/x')->packet()['status'] === 404, 'The reader serves the page path only.');
	// The policy's times are times of day on the firewall: PHP runs in UTC, so the slot is worked out in the zone of General Setup.
	$zoned = static function (string $zone): DOMDocument {
		$document = new DOMDocument();
		$document->loadXML('<freesense><system><timezone>' . $zone . '</timezone></system></freesense>');
		return $document;
	};
	$copenhagen = DeviceTimezone::read($zoned('Europe/Copenhagen'));
	updCheck($copenhagen->getName() === 'Europe/Copenhagen' && DeviceTimezone::read($zoned('Not/AZone'))->getName() === 'Etc/UTC'
		&& DeviceTimezone::read(new DOMDocument())->getName() === 'Etc/UTC', 'The device zone is the configured one; an unknown or missing zone reads as UTC.');
	$policy = new UpdatePolicy(UpdateInterval::Weekly, 0, '03:00');
	$next = $policy->nextCheckSlot(new DateTimeImmutable('2026-12-04 13:04', $copenhagen));
	updCheck($next->format('D H:i T') === 'Sun 03:00 CET' && $next->getTimestamp() === (new DateTimeImmutable('2026-12-06 02:00', new DateTimeZone('UTC')))->getTimestamp(),
		'Sunday 03:00 on a Copenhagen firewall is 02:00 UTC in winter; read as UTC it would show as 04:00 on the device.');
	$summer = $policy->nextCheckSlot(new DateTimeImmutable('2026-07-01 13:04', $copenhagen));
	updCheck($summer->format('D H:i T') === 'Sun 03:00 CEST', 'The slot keeps its time of day across daylight saving time.');
	$submit = static function (array $body, ?Closure $authorize = null) use ($config, $form, $catalog): array {
		$values = FormInput::read(['CONTENT_TYPE' => 'application/json'], $form->schema(), json_encode($body, JSON_THROW_ON_ERROR));
		return $form->run($config, $values, $authorize ?? static fn() => null, $catalog);
	};
	$revision = static fn(): string => UpdateSettings::draft($config->document())['revision'];
	$body = static fn(array $over = []): array => $over + ['revision' => $revision(), 'check_interval' => 'monthly', 'check_day' => 5, 'check_time' => '04:00', 'behaviour' => 'install',
		'security_auto' => false, 'channel' => 'stable', 'window_start' => '01:00', 'window_end' => '03:00'];
	$result = $submit($body());
	updCheck($result['channel'] === 'stable' && UpdateSettings::read($config->document())->policy->interval === UpdateInterval::Monthly
		&& str_contains($config->document()->saveXML(), '<hostname>fw</hostname>'), 'The command saves through the store.');
	$unchanged = $config->document()->saveXML();
	$reject = static function (callable $run, int $status, ?string $field = null): void {
		try {
			$run();
		} catch (FormError $error) {
			updCheck($error->status === $status && ($field === null || isset($error->fields[$field])), "Unexpected refusal {$error->status}: {$error->getMessage()}");
			return;
		}
		throw new RuntimeException('Expected a refusal.');
	};
	$reject(fn() => $submit($body(['channel' => 'nightly'])), 422, 'channel');
	$reject(fn() => $submit($body(['revision' => str_repeat('0', 64)])), 409);
	$reject(fn() => $submit(array_diff_key($body(), ['security_auto' => 1])), 422, 'security_auto');
	$reject(fn() => $submit($body(['window_end' => '25:00'])), 422, 'window_end');
	$reject(fn() => $submit($body(['window_start' => '01:00', 'window_end' => '01:00'])), 422, 'window_end');
	$reject(fn() => $submit($body(['check_interval' => 'weekly', 'check_day' => 8])), 422, 'check_day');
	$reject(fn() => $submit($body(['surprise' => 1])), 422);
	$reject(fn() => $submit($body(), static fn() => throw new FormError(403, 'forbidden', 'No.')), 403);
	$narrowForm = static fn(): array => $form->run($config, $body(['channel' => 'stable']), static fn() => null, $narrow);
	$reject($narrowForm, 422, 'channel');
	updCheck($config->document()->saveXML() === $unchanged, 'Refused saves write nothing.');

	// Install now: the grant is checked first, then the updater runs. Check now is the System Update job (SystemUpdateForm::Check).
	$ran = new FakeRunner(new UpdateStatus(offered: '2.0.0-dev.2'));
	UpdateSettingsForm::InstallNow->execute($config, [], static fn() => null, $ran);
	updCheck($ran->calls === ['apply'], 'Install now applies the offered release.');
	$denied = new FakeRunner(new UpdateStatus());
	$reject(fn() => UpdateSettingsForm::InstallNow->execute($config, [], static fn() => throw new FormError(403, 'forbidden', 'No.'), $denied), 403);
	updCheck($denied->calls === [], 'The updater is not called without the grant.');
	$refused = new FakeRunner(new UpdateStatus(), new DomainException('This system cannot roll the update back.'));
	$reject(fn() => UpdateSettingsForm::InstallNow->execute($config, [], static fn() => null, $refused), 409);
	$failed = new FakeRunner(new UpdateStatus(), new RuntimeException('The update failed.'));
	$reject(fn() => UpdateSettingsForm::InstallNow->execute($config, [], static fn() => null, $failed), 503);

	// 7. Grants and routes.
	$grant = 'page-system-update-settings';
	updCheck(ApiPermission::UpdateSettings->permits([$grant], []) && ApiPermission::EditUpdateSettings->permits([$grant], [])
		&& !ApiPermission::EditUpdateSettings->permits([$grant], [], true) && !ApiPermission::EditUpdateSettings->permits([$grant, 'user-config-readonly'], [])
		&& !ApiPermission::UpdateSettings->permits(['page-system-advanced-network'], [])
		&& ApiPermission::UpdateSettings->permits([$grant], ['system.settings:read']) && !ApiPermission::EditUpdateSettings->permits([$grant], ['system.settings:read'])
		&& !ApiPermission::UpdateSettings->permits([$grant], ['interfaces:read']), 'The pinned grant, scope and read-only rules govern the page.');
	$prefix = dirname(__DIR__) . '/src/usr/local';
	$secret = str_repeat('D', 43);
	$routeDir = sys_get_temp_dir() . '/fs20-update-routes-' . bin2hex(random_bytes(8));
	mkdir($routeDir, 0700);
	try {
		$users = ['reader' => [$grant], 'plain' => ['page-system-advanced-network']];
		$xml = '<freesense format="2.0"><system>';
		$keys = '';
		$n = 0;
		foreach ($users as $name => $grants) {
			$xml .= "<user><name>$name</name><scope>user</scope><uid>" . (2000 + $n) . '</uid><priv>page-system-restapi-keys</priv>'
				. implode('', array_map(static fn(string $g): string => "<priv>$g</priv>", $grants)) . '</user>';
			$keys .= '<apitoken><username>' . $name . '</username><id>' . sprintf('%012x', ++$n) . '</id><scopes></scopes><hash>' . hash('sha256', $secret) . '</hash></apitoken>';
		}
		$routeStore = new ConfigurationStore($routeDir);
		$routeStore->initialize();
		$routeStore->save($xml . '</system><restapi><enable/>' . $keys . '</restapi></freesense>');
		$bearer = static fn(string $name): string => 'Bearer fsk_' . sprintf('%012x', array_search($name, array_keys($users), true) + 1) . '_' . $secret;
		$router = new ManagementRouter($prefix, $routeDir, '', '', 0);
		$call = static function (string $method, string $uri, ?string $user = null, array $extra = []) use ($router, $bearer): array {
			$server = ['HTTP_HOST' => '127.0.0.1', 'REMOTE_ADDR' => '127.0.0.1', 'SERVER_PORT' => 80, 'REQUEST_METHOD' => $method, 'REQUEST_URI' => $uri] + $extra;
			if ($user !== null) {
				$server['HTTP_AUTHORIZATION'] = $bearer($user);
			}
			return $router->dispatch($server)->packet();
		};
		updCheck(ManagementRoute::resolve('/system/update/settings') === ManagementRoute::Shell
			&& ManagementRoute::resolve('/api/v1/system/update/settings') === ManagementRoute::CatalogData
			&& ManagementRoute::resolve('/assets/system/update-settings.js') === ManagementRoute::CatalogAsset, 'The page resolves through the catalogue.');
		updCheck($call('GET', '/system/update/settings')['status'] === 200 && $call('GET', '/assets/system/update-settings.js')['status'] === 200,
			'The shell and the module need no credential.');
		updCheck($call('GET', '/api/v1/system/update/settings')['status'] === 401, 'An unauthenticated read answers 401.');
		$denied = $call('GET', '/api/v1/system/update/settings', 'plain');
		updCheck($denied['status'] === 403 && !isset($denied['body']['data']), 'A key without the grant answers 403 and no data.');
		$list = $call('GET', '/api/v1/system/update/settings', 'reader');
		updCheck($list['status'] === 200 && isset($list['body']['data']['check_interval'], $list['body']['data']['choices'], $list['body']['data']['status']), 'The grant reads the settings.');
		updCheck($call('GET', '/api/v1/system/update/settings?x=1', 'reader')['status'] === 400, 'The read refuses a query.');
		$put = $call('PUT', $form->path(), 'plain', ['HTTP_X_FREESENSE_COMMAND' => $form->value, 'HTTP_ORIGIN' => 'http://127.0.0.1', 'CONTENT_TYPE' => 'application/json']);
		updCheck($put['status'] === 403 && !isset($put['body']['data']), 'The save answers 403 without the grant.');
		foreach (['saveUpdateSettings', 'checkSystemUpdate', 'installUpdateNow'] as $command) {
			updCheck(isset(ManagementRouter::systemCommands()[$command]), "The command $command is registered with the router.");
		}
	} finally {
		foreach (glob($routeDir . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
			is_file($file) && unlink($file);
		}
		rmdir($routeDir);
	}
} finally {
	foreach (glob($dir . '/{,.}*', GLOB_BRACE) ?: [] as $file) {
		is_file($file) && unlink($file);
	}
	rmdir($dir);
}
echo "Update settings checks passed.\n";
