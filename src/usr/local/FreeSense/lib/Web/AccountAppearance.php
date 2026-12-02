<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Web;

use DOMDocument;
use DOMXPath;
use FreeSense\Auth\{ApiIdentity,ApiPermission};
use FreeSense\Config\{JsonInput,PrivateFile,XmlFields};
use FreeSense\Http\ScalarInput;
use FreeSense\Language\Catalogues;
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/** Appearance is personal to the authenticated account across its credentials. */
final readonly class AccountAppearance {
	public const array DEFAULTS = [
		'mode'=>'dark', 'accent'=>'', 'density'=>'comfortable', 'nav'=>'top',
		'topnav'=>'scroll', 'menu_icons'=>'', 'page_width'=>'', 'hostname_menu'=>'', 'language'=>'', 'start_page'=>'/', 'live'=>'on',
			'browser_title'=>'system', 'interface_order'=>'assigned', 'log_filters'=>'collapsed',
	];
	public const array CHOICES = [
		'mode'=>['light'=>'Light','dark'=>'Dark','auto'=>'Automatic (follow the browser)'],
		'accent'=>[''=>'Coral','blue'=>'Blue','teal'=>'Teal','green'=>'Green','violet'=>'Violet','amber'=>'Amber'],
		'density'=>['comfortable'=>'Comfortable','compact'=>'Compact'],
		'nav'=>['top'=>'Top menu bar','side'=>'Side menu'],
		'topnav'=>['scroll'=>'Scrolls with the page','fixed'=>'Fixed (stays visible at the top of the page)'],
		'menu_icons'=>[''=>'Icons and text','auto'=>'Automatic','icons'=>'Icons only'],
		'page_width'=>[''=>'Default (1680 px)','classic'=>'Classic (1200 px)','wide'=>'Wide (1920 px)','full'=>'Full window width'],
		'hostname_menu'=>[''=>'Default (No hostname)','hostonly'=>'Hostname only','fqdn'=>'Fully Qualified Domain Name'],
		'start_page'=>['/'=>'Dashboard','/interfaces'=>'Status > Interfaces','/firewall'=>'Firewall > Rules',
			'/status/logs/firewall'=>'Status > System Logs > Firewall','/status/gateways'=>'Status > Gateways'],
		'live'=>['on'=>'Live: widgets keep updating','off'=>'Paused: widgets load once; press Live to resume'],
		'log_filters'=>['collapsed'=>'Collapsed','expanded'=>'Expanded'],
		'interface_order'=>['assigned'=>'Assignment order','name'=>'Alphabetical by interface name'],
		'browser_title'=>['system'=>'System default','host'=>'Hostname first','page'=>'Page name first'],
	];
	private const array START_PERMISSIONS = ['/interfaces'=>ApiPermission::Interfaces, '/firewall'=>ApiPermission::FirewallRules,
		'/status/logs/firewall'=>ApiPermission::FirewallLogs,'/status/gateways'=>ApiPermission::GatewayStatus];
	private const array LABELS = ['mode'=>'Mode','accent'=>'Accent colour','density'=>'Density','nav'=>'Menu',
		'topnav'=>'Top menu bar','menu_icons'=>'Top bar menu','page_width'=>'Page width','hostname_menu'=>'Hostname in menu',
		'language'=>'Language','start_page'=>'Start page','live'=>'Dashboard updates','browser_title'=>'Browser tab text',
			'interface_order'=>'Interface sorting','log_filters'=>'Advanced log filters'];
	private const int FILE_LIMIT = 2048;
	private string $file;

	/** `language` is not listed in CHOICES: the picker offers the languages that are installed (Catalogues::choices()). */
	public function __construct(string $configDir, private ApiIdentity $identity, private Catalogues $catalogues = new Catalogues()) {
		$this->file = UserProfiles::path($configDir, $identity->preferenceOwner);
	}

	public static function systemLanguage(DOMDocument $document, ?Catalogues $catalogues = null): string {
		$systems = (new DOMXPath($document))->query('/freesense/system');
		if ($systems->length === 1) {
			try {
				$code = XmlFields::optionalText($systems->item(0),'language');
				if ($code !== null && $code !== '' && array_key_exists($code,($catalogues ?? new Catalogues())->choices())) return $code;
			} catch (InvalidArgumentException) {
				// A malformed display preference must still leave the account interface readable.
			}
		}
		return 'en_US';
	}

	/** Each enum can be updated independently, including both remembered top-bar options. */
	public static function choices(?ApiIdentity $identity = null, ?Catalogues $catalogues = null): array {
		$choices = [];
		foreach (self::CHOICES as $name=>$labels) {
			if ($name === 'start_page') $choices['language'] = [''=>'System default'] + ($catalogues ?? new Catalogues())->choices();
			$choices[$name] = $labels;
		}
		if ($identity !== null) {
			foreach (self::START_PERMISSIONS as $page=>$permission) {
				if (!$identity->allows($permission)) unset($choices['start_page'][$page]);
			}
			if (!$identity->allows(ApiPermission::Dashboard)) $choices['start_page']['/'] = 'Overview';
		}
		return $choices;
	}

	public static function fields(?ApiIdentity $identity = null, ?Catalogues $catalogues = null): array {
		$fields = [];
		foreach (self::choices($identity,$catalogues) as $name=>$choices) {
			$fields[$name] = ['type'=>'enum','label'=>self::LABELS[$name],'choices'=>array_keys($choices),'required'=>false];
		}
		return $fields;
	}

	private function preferences(array $values, ?ApiIdentity $identity = null): array {
		$fields = self::fields($identity,$this->catalogues);
		foreach ($values as $name=>$value) {
			if (!isset($fields[$name])) throw new InvalidArgumentException('Unrecognized appearance preference.');
			try {
				$values[$name] = ScalarInput::normalize($value,$fields[$name],false);
			} catch (InvalidArgumentException $error) {
				throw new InvalidField($name,$error->getMessage());
			}
		}
		return $values;
	}

	private function stored(): array {
		PrivateServiceState::requireDirectory(dirname($this->file));
		$values = self::DEFAULTS;
		$bytes = PrivateFile::read($this->file,self::FILE_LIMIT);
		if ($bytes !== null) {
			try {
				$object = JsonInput::decode($bytes,self::FILE_LIMIT);
				if (!$object instanceof \stdClass) throw new InvalidArgumentException('Expected a preferences object.');
				$saved = get_object_vars($object);
				// A language that is no longer installed leaves the page readable: the system default applies.
				if (isset($saved['language']) && is_string($saved['language']) && !array_key_exists($saved['language'],$this->catalogues->choices())) $saved['language'] = '';
				$values = array_replace($values,$this->preferences($saved));
			} catch (InvalidArgumentException $error) {
				throw new RuntimeException('The saved account appearance is unreadable.',previous:$error);
			}
		}
		return $values;
	}

	private function snapshot(array $values): array {
		$revision = hash('sha256',json_encode(['appearance',$this->identity->preferenceOwner,$values],JSON_THROW_ON_ERROR));
		// A more narrowly scoped credential sees its usual home page and leaves the owner's choice intact.
		if (!isset(self::choices($this->identity,$this->catalogues)['start_page'][$values['start_page']])) $values['start_page'] = '/';
		return ['revision'=>$revision] + $values;
	}

	public function read(): array {
		return $this->snapshot($this->stored());
	}

	/** Called after reauthorizing the owning account under the configuration lock. */
	public function change(string $revision, array $changes): array {
		$current = $this->stored();
		if (!hash_equals($this->snapshot($current)['revision'],$revision)) throw new \DomainException('Your account settings changed. Refresh before saving.');
		$next = array_replace($current,$this->preferences($changes,$this->identity));
		if ($next !== $current) {
			$overrides = array_diff_assoc($next,self::DEFAULTS);
			PrivateFile::replace($this->file,json_encode((object)$overrides,JSON_THROW_ON_ERROR)."\n");
		}
		return $this->snapshot($next);
	}
}

