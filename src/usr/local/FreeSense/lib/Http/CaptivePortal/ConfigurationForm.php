<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use DOMXPath;
use FreeSense\Auth\ApiPermission;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\PortalFiles;
use FreeSense\CaptivePortal\XmlText;
use FreeSense\CaptivePortal\ZoneSettings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use FreeSense\Http\UploadedFile;

/** The Configuration tab of one zone: its settings, the custom pages and images, and "Restore default page". */
enum ConfigurationForm: string implements SystemCommand {
	case Save = 'saveCaptivePortal';
	case Upload = 'uploadCaptivePortalPages';
	case Restore = 'restoreCaptivePortalPage';

	public const string PAGE = '/services/captive-portal/configuration';
	public const string PATH = '/api/v1' . self::PAGE;
	public const int TERMS_BYTES = 65536;
	/** Upload field => page kind or image kind. */
	private const array UPLOADS = ['htmlfile' => 'html', 'errfile' => 'err', 'logoutfile' => 'logout', 'logoimg' => 'logo', 'backgroundimg' => 'background'];

	public function path(): string {
		return self::PATH . match ($this) { self::Save => '', self::Upload => '/upload', self::Restore => '/restore' };
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditCaptivePortal;
	}

	/** @return array<string,array<string,mixed>> */
	private static function fields(): array {
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$text = static fn(string $label, int $max, ?string $format = null): array => ['type' => 'string', 'required' => true, 'maxBytes' => $max,
			'label' => $label] + ($format === null ? [] : ['format' => $format]);
		$number = static fn(string $label): array => $text($label, 10, 'digitsOrEmpty');
		$choice = static fn(string $label, array $choices): array => ['type' => 'enum', 'required' => true, 'choices' => $choices, 'label' => $label];
		$list = static fn(string $label, int $max): array => ['type' => 'list', 'required' => true, 'minItems' => 0, 'maxItems' => 64, 'unique' => true,
			'label' => $label, 'items' => ['type' => 'string', 'maxBytes' => $max]];
		return [
			'enable' => $flag('Enable'), 'descr' => $text('Description', 255, 'printableLine'), 'interface' => $list('Interface', 32),
			'maxprocperip' => $number('Maximum concurrent connections'),
			'idletimeout' => $number('Idle timeout (Minutes)'), 'timeout' => $number('Hard timeout (Minutes)'), 'trafficquota' => $number('Traffic quota (Megabytes)'),
			'noconcurrentlogins' => $choice('Concurrent user logins', ZoneSettings::CONCURRENT), 'logoutwin_enable' => $flag('Logout popup window'),
			'preservedb' => $flag('Preserve users database'),
			'preauthurl' => $text('Pre-authentication redirect URL', 2048), 'redirurl' => $text('After authentication Redirection URL', 2048),
			'blockedmacsurl' => $text('Blocked MAC address redirect URL', 2048), 'nomacfilter' => $flag('Disable MAC filtering'),
			'passthrumacadd' => $flag('Pass-through MAC Auto Entry'), 'freelogins_count' => $number('Pass-through credits per MAC address'),
			'freelogins_resettimeout' => $number('Waiting period to restore pass-through credits (hours)'),
			'freelogins_updatetimeouts' => $flag('Reset waiting period on attempted access'),
			'peruserbw' => $flag('Per-user bandwidth restriction'), 'bwdefaultdn' => $number('Default download (Kbit/s)'), 'bwdefaultup' => $number('Default upload (Kbit/s)'),
			'auth_method' => $choice('Authentication Method', ZoneSettings::AUTH_METHODS), 'auth_server' => $list('Authentication Server', 300),
			'auth_server2' => $list('Secondary authentication Server', 300), 'radiusnasid' => $text('NAS Identifier', 253),
			'reauthenticate' => $flag('Reauthenticate Users'), 'localauth_priv' => $flag('Local Authentication Privileges'),
			'radmac_secret' => ['type' => 'string', 'required' => false, 'maxBytes' => 128, 'sensitive' => true, 'label' => 'RADIUS MAC Secret'],
			'radmac_fallback' => $flag('Login page Fallback'),
			'radiussession_timeout' => $flag('Session timeout'), 'radiustraffic_quota' => $flag('Traffic quota attribute'),
			'radiusperuserbw' => $flag('Per-user bandwidth attributes'), 'radmac_format' => $choice('MAC address format', ZoneSettings::MAC_FORMATS),
			'radacct_enable' => $flag('Send RADIUS accounting packets'), 'radacct_server' => $text('Accounting Server', 255),
			'reauthenticateacct' => $choice('Accounting updates', ZoneSettings::ACCOUNTING_UPDATES), 'reverseacct' => $flag('Invert Acct-Input-Octets and Acct-Output-Octets'),
			'includeidletime' => $flag('Include idle time'),
			'httpslogin' => $flag('Enable HTTPS login'), 'httpsname' => $text('HTTPS server name', 253), 'certref' => $text('SSL/TLS Certificate', 64),
			'nohttpsforwards' => $flag('Disable HTTPS Forwards'),
			'customhtml' => $flag('Use custom captive portal page'), 'customlogo' => $flag('Display custom logo image'),
			'custombg' => $flag('Display custom background image'), 'termsconditions' => $text('Terms and Conditions', self::TERMS_BYTES),
		];
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = PortalChange::identity();
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json'];
		if ($this === self::Save) {
			$fields += self::fields();
		} elseif ($this === self::Restore) {
			$fields['kind'] = ['type' => 'enum', 'required' => true, 'choices' => array_keys(PortalFiles::PAGES), 'label' => 'Page'];
		} else {
			$schema['encoding'] = 'multipart';
			$labels = ['htmlfile' => 'Portal page contents', 'errfile' => 'Auth error page contents', 'logoutfile' => 'Logout page contents',
				'logoimg' => 'Logo Image', 'backgroundimg' => 'Background Image'];
			foreach ($labels as $name => $label) {
				$fields[$name] = ['type' => 'file', 'required' => false, 'label' => $label, 'maxFiles' => 1, 'maxBytes' => PortalFiles::PAGE_BYTES,
					'maxTotalBytes' => PortalFiles::PAGE_BYTES, 'allowEmpty' => false];
			}
		}
		$schema['fields'] = $fields;
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		if ($this === self::Save) {
			return PortalChange::save($store, $values, $authorize, static function (DOMDocument $doc, string $zone) use ($values): array {
				unset($values['zone'], $values['revision']);
				return ['warnings' => ZoneSettings::save($doc, $zone, $values)];
			}, firewall: true);
		}
		if ($this === self::Restore) {
			return PortalChange::save($store, $values, $authorize, static function (DOMDocument $doc, string $zone) use ($values): array {
				PortalFiles::savePage($doc, $zone, (string)$values['kind'], null);
				return [];
			}, 'Default page restored.');
		}
		$uploads = [];
		foreach (self::UPLOADS as $field => $kind) {
			if (!($values[$field] ?? null) instanceof UploadedFile) continue;
			$stream = $values[$field]->open();
			try {
				$uploads[$field] = [$kind, (string)stream_get_contents($stream, PortalFiles::PAGE_BYTES + 1)];
			} finally {
				fclose($stream);
			}
		}
		return PortalChange::save($store, $values, $authorize, static function (DOMDocument $doc, string $zone) use ($uploads): array {
			if ($uploads === []) throw new \FreeSense\Validation\InvalidField('htmlfile', 'Choose a file to upload.');
			foreach ($uploads as $field => [$kind, $bytes]) {
				isset(PortalFiles::IMAGES[$kind]) ? PortalFiles::saveImage($doc, $zone, $kind, $bytes, $field) : PortalFiles::savePage($doc, $zone, $kind, $bytes);
			}
			return [];
		}, 'Files uploaded.');
	}

	public static function listing(DOMDocument $doc, string $zone): ManagementResponse {
		$values = ZoneSettings::read($doc, $zone);
		$certificates = [];
		foreach ((new DOMXPath($doc))->query('/freesense/cert') as $cert) {
			if (XmlText::of($cert, 'prv') === '' || XmlText::of($cert, 'type') === 'ca') continue;
			$certificates[] = ['refid' => XmlText::of($cert, 'refid'), 'descr' => XmlText::of($cert, 'descr'), 'kind' => 'cert'];
		}
		$element = PortalConfig::zone($doc, $zone);
		$images = [];
		foreach (PortalFiles::listing($doc, $zone) as $file) {
			foreach (PortalFiles::IMAGES as $kind => $prefix) {
				if (str_starts_with($file['name'], "$prefix.")) $images[$kind] = $file['name'];
			}
		}
		return new ManagementResponse(200, ['data' => ['zone' => $zone, 'descr' => PortalConfig::text($element, 'descr'),
			'revision' => PortalConfig::revision($doc, $zone), 'values' => $values, 'interfaces' => ZoneSettings::interfaces($doc),
			'servers' => ZoneSettings::servers($doc), 'certificates' => $certificates, 'images' => (object)$images,
			'pages' => (object)array_filter(['html' => PortalFiles::page($doc, $zone, 'html') !== null, 'err' => PortalFiles::page($doc, $zone, 'err') !== null,
				'logout' => PortalFiles::page($doc, $zone, 'logout') !== null]),
			'containsPhp' => PortalFiles::containsPhp($doc, $zone)]]);
	}

	/** "View Page Contents" and "Download" of a stored page. */
	public static function page(DOMDocument $doc, string $zone, string $kind): ManagementResponse {
		$bytes = isset(PortalFiles::PAGES[$kind]) ? PortalFiles::page($doc, $zone, $kind) : null;
		return $bytes === null ? ManagementResponse::error(404, 'not_found', 'The zone has no such page.')
			: new ManagementResponse(200, ['data' => ['filename' => "$kind.html", 'content' => base64_encode($bytes)]]);
	}
}
