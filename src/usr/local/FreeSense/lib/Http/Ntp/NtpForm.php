<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Ntp;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Ntp\NtpService;
use FreeSense\System\Ntp\NtpSettings;
use FreeSense\System\Ntp\NtpSettingsEditor;
use FreeSense\System\StepFailure;
use FreeSense\Validation\InvalidField;
use RuntimeException;
use Throwable;

/**
 * Services > NTP: the Settings, ACLs, Serial GPS and PPS tabs of the pinned services_ntpd*.php. Each save writes the 1.2
 * elements, commits, then restarts base ntpd with the new configuration (1.2 applied at once too). A failed restart keeps
 * the saved settings and says so; the page then shows the service as stopped.
 */
enum NtpForm: string implements SystemCommand {
	case Settings = 'saveNtpSettings';
	case Acls = 'saveNtpAcls';
	case Gps = 'saveNtpGps';
	case Pps = 'saveNtpPps';

	public const string PAGE = '/services/ntp';
	public const string ACLS_PAGE = '/services/ntp/acls';
	public const string GPS_PAGE = '/services/ntp/gps';
	public const string PPS_PAGE = '/services/ntp/pps';

	public function page(): string {
		return match ($this) {
			self::Settings => self::PAGE, self::Acls => self::ACLS_PAGE, self::Gps => self::GPS_PAGE, self::Pps => self::PPS_PAGE,
		};
	}

	public function path(): string { return '/api/v1' . $this->page(); }

	public function permission(): ApiPermission {
		return match ($this) {
			self::Settings => ApiPermission::EditNtp, self::Acls => ApiPermission::EditNtpAcls,
			self::Gps => ApiPermission::EditNtpGps, self::Pps => ApiPermission::EditNtpPps,
		};
	}

	public function schema(?DOMDocument $document = null, ?NtpService $service = null): array {
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$text = static fn(string $label, int $max, ?string $format = null): array => ['type' => 'string', 'required' => true, 'label' => $label,
			'maxBytes' => $max] + ($format === null ? [] : ['format' => $format]);
		$enum = static fn(string $label, array $choices): array => ['type' => 'enum', 'required' => true, 'label' => $label,
			'choices' => array_map('strval', array_keys($choices))];
		$polls = NtpSettings::pollValues();
		$ports = ['' => 'None'];
		foreach (($service ?? new NtpService())->serialPorts() as $port) $ports[$port] = $port;
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		$labels = [];
		if ($this === self::Settings) {
			$interfaces = $document === null ? ['lo0' => 'Localhost'] : NtpService::interfaceChoices($document);
			$fields += [
				'enable' => $flag('Enable NTP Server'),
				'interface' => ['type' => 'list', 'required' => true, 'label' => 'Interface', 'minItems' => 0, 'maxItems' => 64, 'unique' => true,
					'items' => ['type' => 'enum', 'choices' => array_map('strval', array_keys($interfaces))]],
				'servers' => ['type' => 'list', 'required' => true, 'label' => 'Time Servers', 'minItems' => 0, 'maxItems' => NtpSettings::MAX_SERVERS,
					'items' => ['type' => 'record', 'fields' => [
						'server' => ['type' => 'string', 'required' => true, 'label' => 'Server', 'maxBytes' => 253],
						'prefer' => ['type' => 'boolean', 'required' => true, 'label' => 'Prefer'],
						'noselect' => ['type' => 'boolean', 'required' => true, 'label' => 'No Select'],
						'auth' => ['type' => 'boolean', 'required' => true, 'label' => 'Authenticated'],
						'type' => ['type' => 'enum', 'required' => true, 'label' => 'Type', 'choices' => array_keys(NtpSettings::SERVER_TYPES)],
					]]],
				'ntpmaxpeers' => $text('Max candidate pool peers', 2, 'digitsOrEmpty'),
				'ntporphan' => $text('Orphan Mode', 2, 'digitsOrEmpty'),
				'ntpminpoll' => $enum('Minimum Poll Interval', $polls),
				'ntpmaxpoll' => $enum('Maximum Poll Interval', $polls),
				'statsgraph' => $flag('Enable RRD graphs of NTP statistics'),
				'logpeer' => $flag('Log peer messages'),
				'logsys' => $flag('Log system messages'),
				'clockstats' => $flag('Log reference clock statistics'),
				'loopstats' => $flag('Log clock discipline statistics'),
				'peerstats' => $flag('Log NTP peer statistics'),
				'leaptext' => $text('Leap seconds', NtpSettingsEditor::MAX_LEAP_BYTES),
				'dnsresolv' => $enum('DNS Resolution', NtpSettings::DNS_RESOLUTION),
				'serverauth' => $flag('Enable NTP Server Authentication'),
				'serverauthkeyid' => ['type' => 'integer', 'required' => true, 'label' => 'Key ID', 'min' => 1, 'max' => 65535],
				'serverauthkey' => ['type' => 'string', 'required' => true, 'label' => 'NTP Authentication key', 'maxBytes' => 64, 'sensitive' => true],
				'serverauthalgo' => $enum('Digest algorithm', NtpSettings::AUTH_ALGORITHMS),
			];
			$labels = ['interface' => $interfaces, 'ntpminpoll' => $polls, 'ntpmaxpoll' => $polls, 'dnsresolv' => NtpSettings::DNS_RESOLUTION,
				'serverauthalgo' => NtpSettings::AUTH_ALGORITHMS];
		} elseif ($this === self::Acls) {
			$fields += [
				'kod' => $flag('Enable KOD packets'), 'nomodify' => $flag('Deny run-time Configuration (nomodify) by ntpq and ntpdc'),
				'noquery' => $flag('Disable ntpq and ntpdc queries (noquery)'), 'noserve' => $flag('Disable all except ntpq and ntpdc queries (noserve)'),
				'nopeer' => $flag('Deny packets that attempt a peer association (nopeer)'), 'notrap' => $flag('Deny mode 6 control message trap service (notrap)'),
				'rows' => ['type' => 'list', 'required' => true, 'label' => 'Networks', 'minItems' => 0, 'maxItems' => NtpSettings::MAX_ACLS,
					'items' => ['type' => 'record', 'fields' => [
						'acl_network' => ['type' => 'string', 'required' => true, 'label' => 'Network', 'maxBytes' => 39],
						'mask' => ['type' => 'string', 'required' => true, 'label' => 'Mask', 'maxBytes' => 3, 'format' => 'digitsOrEmpty'],
						'kod' => ['type' => 'boolean', 'required' => true, 'label' => 'KOD'],
						'nomodify' => ['type' => 'boolean', 'required' => true, 'label' => 'Deny Modify'],
						'noquery' => ['type' => 'boolean', 'required' => true, 'label' => 'Deny Query'],
						'noserve' => ['type' => 'boolean', 'required' => true, 'label' => 'Deny Service'],
						'nopeer' => ['type' => 'boolean', 'required' => true, 'label' => 'Deny Peer'],
						'notrap' => ['type' => 'boolean', 'required' => true, 'label' => 'Deny Trap'],
					]]],
			];
		} elseif ($this === self::Gps) {
			$fields += [
				'gpstype' => ['type' => 'enum', 'required' => true, 'label' => 'GPS Type', 'choices' => NtpSettings::GPS_TYPES],
				'gpsport' => $enum('Serial Port', $ports),
				'gpsspeed' => $enum('Serial Speed', NtpSettings::GPS_SPEEDS),
				'autobaudinit' => $flag('Check baud rate before sending init commands'),
				'gpsnmea' => ['type' => 'list', 'required' => true, 'label' => 'NMEA Sentences', 'minItems' => 0, 'maxItems' => 5, 'unique' => true,
					'items' => ['type' => 'enum', 'choices' => array_map('strval', array_keys(NtpSettings::NMEA))]],
				'processpgrmf' => $flag('Process PGRMF'),
				'gpsfudge1' => $text('Fudge Time 1', 17), 'gpsfudge2' => $text('Fudge Time 2', 17),
				'gpsstratum' => $text('Stratum (0-16)', 2, 'digitsOrEmpty'),
				'gpsminpoll' => $enum('Minimum Poll Interval', $polls), 'gpsmaxpoll' => $enum('Maximum Poll Interval', $polls),
				'gpsprefer' => $flag('Prefer this clock'), 'gpsnoselect' => $flag('Do not use this clock, display for reference only'),
				'gpsflag1' => $flag('Enable PPS signal processing'), 'gpsflag2' => $flag('Enable falling edge PPS signal processing'),
				'gpsflag3' => $flag('Enable kernel PPS clock discipline'), 'gpsflag4' => $flag('Obscure location in timestamp'),
				'gpssubsec' => $flag('Log the sub-second fraction of the received time stamp'),
				'extstatus' => $flag('Display extended GPS status'),
				'gpsrefid' => $text('Clock ID', 4),
				'gpsinitcmd' => $text('GPS Initialization', NtpSettingsEditor::MAX_INITCMD_BYTES),
				'autocorrect_initcmd' => $flag('Auto correct malformed initialization commands'),
			];
			$labels = ['gpsport' => $ports, 'gpsspeed' => NtpSettings::GPS_SPEEDS, 'gpsnmea' => NtpSettings::NMEA, 'gpsminpoll' => $polls, 'gpsmaxpoll' => $polls];
		} else {
			$fields += [
				'ppsport' => $enum('Serial Port', $ports),
				'ppsfudge1' => $text('Fudge Time', 17),
				'ppsstratum' => $text('Stratum', 2, 'digitsOrEmpty'),
				'ppsminpoll' => $enum('Minimum Poll Interval', $polls), 'ppsmaxpoll' => $enum('Maximum Poll Interval', $polls),
				'ppsflag2' => $flag('Enable falling edge PPS signal processing'),
				'ppsflag3' => $flag('Enable kernel PPS clock discipline'),
				'ppsflag4' => $flag('Record a timestamp once for each second'),
				'ppsrefid' => $text('Clock ID', 4),
			];
			$labels = ['ppsport' => $ports, 'ppsminpoll' => $polls, 'ppsmaxpoll' => $polls];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		if ($labels !== []) $schema['choiceLabels'] = $labels;
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?NtpService $service = null): array {
		$service ??= new NtpService();
		$case = $this;
		try {
			return $store->editDocument(static function (DOMDocument $document) use ($case, $values, $authorize, $service): array {
				$authorize($document);
				match ($case) {
					self::Settings => NtpSettingsEditor::saveSettings($document, $values['revision'], $values, NtpService::interfaceChoices($document)),
					self::Acls => NtpSettingsEditor::saveAcls($document, $values['revision'], $values),
					self::Gps => NtpSettingsEditor::saveGps($document, $values['revision'], $values, $service->serialPorts()),
					self::Pps => NtpSettingsEditor::savePps($document, $values['revision'], $values, $service->serialPorts()),
				};
				return [];
			}, static function (DOMDocument $document) use ($service): array {
				try {
					$message = $service->apply($document);
					$ok = true;
				} catch (StepFailure $failure) {
					[$message, $ok] = ['Settings saved. ' . $failure->getMessage(), false];
				} catch (Throwable) {
					[$message, $ok] = ['Settings saved. The NTP service could not be reconfigured.', false];
				}
				return self::view($document, $service) + ['applied' => $ok, 'message' => $message];
			});
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema($store->document(), $service)['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (RuntimeException) {
			throw new FormError(503, 'save_failed', 'The NTP settings could not be saved.');
		}
	}

	/** The read model of all four tabs: values in page form, the revision and the service state. The key is never sent. */
	public static function view(DOMDocument $document, ?NtpService $service = null): array {
		$service ??= new NtpService();
		$s = NtpSettings::fromDocument($document);
		$general = $s->general;
		$hasKey = $general['serverauthkey'] !== '';
		unset($general['serverauthkey']);
		$gps = $s->gps;
		unset($gps['legacyport']);
		return ['revision' => NtpSettingsEditor::revision($document), 'enable' => $s->enabled, 'interface' => $s->interfaces,
			'servers' => $s->servers, 'hasKey' => $hasKey, 'running' => $service->running(),
			'installed' => is_executable('/usr/sbin/ntpd'), 'ports' => $service->serialPorts(),
			'rows' => $s->restrictions] + $general + $s->defaults + $gps + $s->pps;
	}
}
