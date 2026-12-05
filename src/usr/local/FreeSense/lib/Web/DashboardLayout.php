<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Web;

use FreeSense\Auth\{ApiIdentity,ApiPermission};
use FreeSense\Config\{JsonInput,PrivateFile};
use FreeSense\Validation\{InvalidField,TextFormat};
use RuntimeException;

/** Personal display preferences. Widget data is read separately under its own grant and token scope. */
final readonly class DashboardLayout {
	public const int LIMIT = 64;
	/** Refresh intervals a widget offers, in seconds. 0 turns the scheduled refresh off. */
	public const array REFRESH = [0,2,5,10,30,60];
	/**
	 * Per-widget settings are data. `kind` is bool, enum (`choices` as [value,label] pairs), name (one interface name) or
	 * names (a comma-separated list, at most `max`); `source` tells the browser where the choices come from. A row stores a
	 * setting under its key, and keys are unique across widgets because the wire record is flat.
	 */
	public const array CATALOGUE = [
		'system' => ['title'=>'System','category'=>'System','description'=>'Appliance identity, CPU, memory and uptime.','sizes'=>['md','lg'],'size'=>'md','copies'=>false,'every'=>5,
			'settings'=>['detail'=>['kind'=>'enum','label'=>'Rows','default'=>'basic','choices'=>[['basic','The essentials'],['full','Everything']]]]],
		'quick-actions' => ['title'=>'Quick actions','description'=>'Shortcuts to your management pages.','sizes'=>['sm','md','lg'],'size'=>'sm','copies'=>false],
		'interfaces' => ['title'=>'Interfaces','description'=>'Link state and assigned interface addresses.','sizes'=>['md','lg','xl','full'],'size'=>'lg','copies'=>true,'every'=>5,
			'settings'=>[
				'showDown'=>['kind'=>'bool','label'=>'Show interfaces without link','default'=>true],
				'only'=>['kind'=>'names','label'=>'Interfaces to show','default'=>'','max'=>16,'source'=>'interfaces'],
			]],
		'traffic' => ['title'=>'Traffic','category'=>'Network','description'=>'Live in and out rate per interface.','sizes'=>['md','lg','xl','full'],
			'size'=>'lg','copies'=>false,'every'=>5,
			'settings'=>[
				'iface'=>['kind'=>'name','label'=>'Interface','default'=>'','source'=>'interfaces'],
				'window'=>['kind'=>'enum','label'=>'Time window','default'=>'5m','choices'=>[['1m','Last minute'],['2m','Last 2 minutes'],['5m','Last 5 minutes']]],
			]],
		'gateways' => ['title'=>'Gateways','description'=>'Gateway latency, jitter and loss over the last hour.','sizes'=>['sm','md','lg'],'size'=>'md','copies'=>false,'every'=>5,
			'settings'=>['showHistory'=>['kind'=>'bool','label'=>'Show history','default'=>true]]],
		'zfs' => ['title'=>'ZFS','category'=>'System','description'=>'Pool health, capacity, device errors, scrub and the boot environment.',
			'sizes'=>['sm','md','lg'],'size'=>'md','copies'=>false,'every'=>30],
		'storage' => ['title'=>'Storage','category'=>'System','description'=>'File system and swap usage.','sizes'=>['sm','md','lg'],'size'=>'sm','copies'=>false,'every'=>60,
			'settings'=>['all'=>['kind'=>'bool','label'=>'Every file system','default'=>false]]],
		'openvpn' => ['title'=>'OpenVPN','category'=>'VPN','description'=>'Connected OpenVPN clients and the state of each tunnel.',
			'sizes'=>['sm','md','lg'],'size'=>'md','copies'=>false,'every'=>10],
		'ntp' => ['title'=>'NTP Status','category'=>'Network','description'=>'Clock synchronisation: synced peer, stratum and offset.',
			'sizes'=>['sm','md'],'size'=>'sm','copies'=>false,'every'=>30],
		'services' => ['title'=>'Services Status','category'=>'System','description'=>'State of every service with start, stop and restart.',
			'sizes'=>['sm','md','lg'],'size'=>'md','copies'=>false,'every'=>15],
		'ipsec' => ['title'=>'IPsec','category'=>'VPN','description'=>'Active and inactive IPsec tunnels and their child SAs.',
			'sizes'=>['sm','md','lg'],'size'=>'md','copies'=>false,'every'=>10],
		'dyndns' => ['title'=>'Dynamic DNS Status','category'=>'Network','description'=>'Cached address and update state of each Dynamic DNS client.',
			'sizes'=>['sm','md','lg'],'size'=>'md','copies'=>false,'every'=>60],
		'wol' => ['title'=>'Wake-on-LAN','category'=>'Network','description'=>'The saved devices with a button to wake each one.',
			'sizes'=>['sm','md','lg'],'size'=>'sm','copies'=>false,'every'=>60],
		'captive-portal' => ['title'=>'Captive portal','category'=>'Security','description'=>'Signed-in captive portal users of every zone with Disconnect.',
			'sizes'=>['md','lg','xl'],'size'=>'md','copies'=>false,'every'=>30],
		'dhcp-leases' => ['title'=>'DHCP leases','description'=>'Current IPv4 lease page and reservations.','sizes'=>['md','lg','xl'],'size'=>'md','copies'=>false,'every'=>30,
			'settings'=>['limit'=>['kind'=>'enum','label'=>'Leases to show','default'=>'12','choices'=>[['6','6 leases'],['12','12 leases'],['24','24 leases']]]]],
		'log' => ['title'=>'Firewall log','category'=>'Security','description'=>'The newest firewall log entries with an action and interface filter.',
			'sizes'=>['md','lg','xl'],'size'=>'lg','copies'=>false,'every'=>15,
			'settings'=>[
				'logEntries'=>['kind'=>'enum','label'=>'Entries to show','default'=>'10','choices'=>[['5','5 entries'],['10','10 entries'],['20','20 entries'],['50','50 entries']]],
				'logAction'=>['kind'=>'enum','label'=>'Action','default'=>'all','choices'=>[['all','Pass and block'],['pass','Pass'],['block','Block']]],
				'logInterface'=>['kind'=>'name','label'=>'Interface','default'=>'','source'=>'interfaces'],
			]],
		'carp' => ['title'=>'CARP status','category'=>'Network','description'=>'The state of every CARP virtual IP of this node.',
			'sizes'=>['sm','md'],'size'=>'sm','copies'=>false,'every'=>15],
		'thermal' => ['title'=>'Thermal sensors','category'=>'System','description'=>'CPU core, thermal zone and PCH temperatures with warning thresholds.',
			'sizes'=>['sm','md'],'size'=>'sm','copies'=>false,'every'=>15,
			'settings'=>[
				'thermalUnit'=>['kind'=>'enum','label'=>'Unit','default'=>'celsius','choices'=>[['celsius','Celsius'],['fahrenheit','Fahrenheit']]],
				'thermalWarn'=>['kind'=>'enum','label'=>'Warning from','default'=>'70','choices'=>[['60','60 °C'],['65','65 °C'],['70','70 °C'],['75','75 °C'],['80','80 °C']]],
				'thermalCritical'=>['kind'=>'enum','label'=>'Critical from','default'=>'90','choices'=>[['80','80 °C'],['85','85 °C'],['90','90 °C'],['95','95 °C'],['100','100 °C']]],
			]],
		'interface-stats' => ['title'=>'Interface statistics','category'=>'Network','description'=>'Packets, bytes, errors and collisions of every interface.',
			'sizes'=>['md','lg','xl','full'],'size'=>'lg','copies'=>false,'every'=>10,
			'settings'=>['statsOrientation'=>['kind'=>'enum','label'=>'Interfaces as','default'=>'columns','choices'=>[['columns','Columns'],['rows','Rows']]]]],
		'smart' => ['title'=>'S.M.A.R.T. status','category'=>'System','description'=>'The health and temperature of every drive.',
			'sizes'=>['sm','md'],'size'=>'sm','copies'=>false,'every'=>60],
		'installed-packages' => ['title'=>'Installed packages','category'=>'System','description'=>'Optional packages and whether an update is available.',
			'sizes'=>['sm','md','lg'],'size'=>'sm','copies'=>false,'every'=>60],
	];
	private const array DEFAULT_ROWS = [
		['id'=>'00000000000000000000000000000003','type'=>'system','size'=>'lg','collapsed'=>false],
		['id'=>'00000000000000000000000000000001','type'=>'interfaces','size'=>'lg','collapsed'=>false],
		['id'=>'00000000000000000000000000000002','type'=>'gateways','size'=>'lg','collapsed'=>false],
	];

	/** Every setting key a row may carry, mapped to the one widget type that owns it. */
	public static function settingOwners(): array {
		$owners=[];
		foreach (self::CATALOGUE as $type=>$meta) foreach ($meta['settings']??[] as $key=>$setting) {
			if (isset($owners[$key])) throw new \LogicException('Dashboard setting keys must be unique.');
			$owners[$key]=$type;
		}
		return $owners;
	}

	/** The default layout with every setting spelled out. */
	public static function defaultRows(): array {
		return self::validate(self::DEFAULT_ROWS,self::CATALOGUE);
	}

	public function __construct(private string $configDir, private ApiIdentity $identity, private array $packageWidgets = []) {}

	private function catalogue(): array {
		return array_filter(self::CATALOGUE, fn(string $type): bool => match ($type) {
			'interfaces', 'traffic' => $this->identity->allows(ApiPermission::Interfaces),
			'dhcp-leases' => $this->identity->allows(ApiPermission::DhcpLeases),
			'openvpn' => $this->identity->allows(ApiPermission::OpenVpnStatus),
			'ipsec' => $this->identity->allows(ApiPermission::IpsecStatus),
			'ntp' => $this->identity->allows(ApiPermission::NtpStatus),
			'services' => $this->identity->allows(ApiPermission::ServiceInventory),
			'dyndns' => $this->identity->allows(ApiPermission::DynamicDns),
			'wol' => $this->identity->allows(ApiPermission::WakeOnLan),
			'captive-portal' => $this->identity->allows(ApiPermission::CaptivePortalStatus),
			'gateways' => $this->identity->allows(ApiPermission::GatewayStatus),
			'system', 'zfs', 'storage' => $this->identity->allows(ApiPermission::SystemStatus),
			'quick-actions' => $this->identity->allows(ApiPermission::Dashboard),
			'log' => $this->identity->allows(ApiPermission::FirewallLogs),
			'carp' => $this->identity->allows(ApiPermission::CarpStatus),
			'thermal' => $this->identity->allows(ApiPermission::SystemStatus),
			'interface-stats' => $this->identity->allows(ApiPermission::Interfaces),
			'smart' => $this->identity->allows(ApiPermission::Smart),
			'installed-packages' => $this->identity->allows(ApiPermission::PackagesInstalled),
		}, ARRAY_FILTER_USE_KEY) + $this->packageWidgets;
	}

	private function file(): string {
		return $this->configDir . '/dashboard-' . $this->identity->preferenceOwner . '.json';
	}

	private function rows(): array {
		$file = PrivateFile::read($this->file(), 65536);
		if ($file === null || $file === "null\n") return self::defaultRows();
		try {
			$rows = JsonInput::decode($file, 65536);
			if (!is_array($rows)) throw new \InvalidArgumentException();
			$rows=array_map(static fn(\stdClass $row):array=>get_object_vars($row),$rows);
			return self::validate($rows,self::storedTypes($rows));
		} catch (\InvalidArgumentException|\TypeError $error) {
			throw new RuntimeException('The saved dashboard layout is unreadable.', previous:$error);
		}
	}

	/** Retain approved personal preferences even if a package is removed or its grant withdrawn. */
	private static function storedTypes(array $rows): array {
		$types=self::CATALOGUE;
		foreach ($rows as $row) {
			$type=$row['type']??null;
			if (PackageWidget::storedType($type)) $types[$type]=['sizes'=>PackageWidget::SIZES,'copies'=>false];
		}
		return $types;
	}

	public static function validate(array $rows, array $catalogue): array {
		if (!array_is_list($rows) || count($rows) > self::LIMIT) throw new InvalidField('widgets','Choose at most 64 widgets.');
		$types = $ids = $normalized = [];
		$owners = self::settingOwners();
		foreach ($rows as $item) {
			if (!is_array($item) || array_diff_key($item,array_flip(['id','type','size','collapsed','refresh',
				...array_keys($owners)]))) throw new InvalidField('widgets','Unrecognized widget setting.');
			$id = $item['id'] ?? null;
			$type = $item['type'] ?? null;
			$meta = is_string($type) ? ($catalogue[$type] ?? null) : null;
			if (!is_string($id) || !TextFormat::Identifier128->accepts($id) || isset($ids[$id]) || $meta === null
				|| !in_array($item['size'] ?? null,$meta['sizes'],true) || !is_bool($item['collapsed'] ?? null)
				|| (!$meta['copies'] && isset($types[$type]))) throw new InvalidField('widgets','Choose an available widget, a supported size and a unique instance.');
			$row = ['id'=>$id,'type'=>$type,'size'=>$item['size'],'collapsed'=>$item['collapsed']];
			if (array_key_exists('refresh',$item)) {
				if (!is_int($item['refresh']) || !in_array($item['refresh'],self::REFRESH,true)) throw new InvalidField('widgets','Choose a refresh interval from the list.');
				$row['refresh'] = $item['refresh'];
			}
			foreach ($owners as $key=>$owner) {
				if ($owner === $type) $row[$key] = self::setting($meta['settings'][$key],$key,$item);
				elseif (array_key_exists($key,$item)) throw new InvalidField('widgets','The setting "'.$key.'" does not apply to this widget.');
			}
			$ids[$id] = $types[$type] = true;
			$normalized[] = $row;
		}
		return $normalized;
	}

	/** One setting value: the submitted one when valid, otherwise the declared default. */
	private static function setting(array $setting,string $key,array $item): mixed {
		if (!array_key_exists($key,$item)) return $setting['default'];
		$value = $item[$key];
		$valid = match ($setting['kind']) {
			'bool' => is_bool($value),
			'enum' => is_string($value) && in_array($value,array_column($setting['choices'],0),true),
			'name' => is_string($value) && self::names($value,1),
			'names' => is_string($value) && self::names($value,$setting['max']),
		};
		if (!$valid) throw new InvalidField('widgets','Check the "'.$setting['label'].'" setting.');
		return $value;
	}

	private static function names(string $value,int $max): bool {
		if ($value === '') return true;
		$names = explode(',',$value);
		return count($names) <= $max && count(array_unique($names)) === count($names)
			&& array_all($names,static fn(string $name): bool => preg_match('/\A[A-Za-z0-9_.-]{1,32}\z/',$name) === 1);
	}

	private function project(array $rows, array $catalogue): array {
		$visible = array_values(array_filter($rows, static fn(array $row): bool => isset($catalogue[$row['type']])));
		foreach ($visible as &$row) {
			$meta=$catalogue[$row['type']];
			if (!in_array($row['size'],$meta['sizes'],true)) $row['size']=$meta['size'];
		}
		unset($row);
		$review=[array_keys($catalogue),$visible];
		if ($this->packageWidgets) $review[]=$this->packageWidgets;
		return ['widgets'=>$visible, 'catalogue'=>$catalogue, 'refresh'=>self::REFRESH,
			'revision'=>hash('sha256',json_encode($review, JSON_THROW_ON_ERROR))];
	}

	public function read(): array {
		return $this->project($this->rows(),$this->catalogue());
	}

	/** The caller holds the configuration lock and has just reauthenticated the owner. */
	public function change(string $revision, ?array $selected): array {
		$catalogue = $this->catalogue();
		$rows = $this->rows();
		$before = $this->project($rows,$catalogue);
		if (!hash_equals($before['revision'], $revision)) throw new \DomainException('The dashboard layout changed. Refresh before saving.');
		$desired = $selected === null ? $this->project(self::defaultRows(),$catalogue)['widgets'] : self::validate($selected,$catalogue);
		// Preserve every widget outside this credential's scope, including its relative position.
		$next = [];
		foreach ($rows as $row) {
			if (!isset($catalogue[$row['type']])) $next[] = $row;
			elseif ($desired !== []) $next[] = array_shift($desired);
		}
		array_push($next,...$desired);
		$next = self::validate($next,self::storedTypes($next));
		if ($next !== $rows) PrivateFile::replace($this->file(), json_encode($next === self::defaultRows() ? null : $next,JSON_THROW_ON_ERROR)."\n");
		return $this->project($next,$catalogue);
	}
}

