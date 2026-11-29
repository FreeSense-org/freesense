<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper\Wizard;

use DOMDocument;
use DOMXPath;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Firewall\Aliases\AliasGraph;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Firewall\Shaper\AltqCapability;
use FreeSense\Firewall\Shaper\AltqQueue;
use FreeSense\Firewall\Shaper\AltqShaper;
use FreeSense\Firewall\Shaper\ShaperDocument;
use FreeSense\Firewall\Shaper\ShaperUnits;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;

/**
 * The two shaper wizards of 1.2, "Multiple LAN/WAN" and "Dedicated links". Finishing one replaces every ALTQ queue and
 * every rule an earlier wizard created with the queues and floating match rules of the answers. Queue names, priorities
 * and bandwidth shares are those of 1.2.
 */
final class ShaperWizard {
	public const array TYPES = ['multi', 'dedicated'];
	/** Schedulers the wizards offer. */
	public const array SCHEDULERS = ['PRIQ', 'HFSC', 'CBQ'];
	public const int MAX_CONNECTIONS = 16;

	/** @var list<array{role:string,scheduler:string,upload:float,uploadunit:string,download:float,downloadunit:string}> */
	private array $wans = [];
	/** @var list<array{role:string,scheduler:string,download:?array{float,string}}> `download` of a dedicated link */
	private array $lans = [];
	private bool $ipv6 = false;

	private function __construct(private readonly DOMDocument $document, private readonly string $type, private readonly array $answers) {}

	/**
	 * Write the queues and rules of these answers into the document.
	 * @return array{interfaces:int,rules:int}
	 */
	public static function apply(ConfigurationStore $store, DOMDocument $document, array $answers): array {
		$type = $answers['type'] ?? '';
		if (!in_array($type, self::TYPES, true)) {
			throw new InvalidField('type', 'Choose a wizard.');
		}
		$wizard = new self($document, $type, $answers);
		$wizard->connections();
		$wizard->checkOptions();
		$shapers = $wizard->shapers();
		foreach ($shapers as $shaper) {
			$shaper->validate();
		}
		$rules = $wizard->rules();
		ShaperDocument::writeShapers($document, $shapers);
		StoredPolicy::editDocument($store, $document, static fn(array $current): array => [
			...array_values(array_filter($current, static fn(array $rule): bool => !($rule['wizard'] ?? false))), ...$rules,
		]);
		return ['interfaces' => count($shapers), 'rules' => count($rules)];
	}

	private function connections(): void {
		$links = $this->records('links');
		if ($links === [] || count($links) > self::MAX_CONNECTIONS) {
			throw new InvalidField('links', 'The number of connections must be between 1 and ' . self::MAX_CONNECTIONS . '.');
		}
		$locals = $this->type === 'multi' ? $this->records('locals') : [];
		if ($this->type === 'multi' && ($locals === [] || count($locals) > self::MAX_CONNECTIONS)) {
			throw new InvalidField('locals', 'The number of LAN type interfaces must be between 1 and ' . self::MAX_CONNECTIONS . '.');
		}
		$used = [];
		foreach ($links as $number => $link) {
			$label = 'connection ' . ($number + 1);
			$role = $this->interface($link['interface'] ?? '', 'links', $used);
			$scheduler = $this->scheduler($link['scheduler'] ?? '', 'links');
			$rates = [];
			foreach (['upload' => 'Upload', 'download' => 'Download'] as $side => $title) {
				$value = (string)($link[$side] ?? '');
				$unit = (string)($link[$side . 'unit'] ?? 'Mb');
				if (!is_numeric($value) || (float)$value < 1 || !in_array($unit, ['Kb', 'Mb', 'Gb'], true)) {
					throw new InvalidField('links', "$title bandwidth of $label is not valid. It cannot be less than 1.");
				}
				$rates[$side] = (float)$value;
				$rates[$side . 'unit'] = $unit;
			}
			if ($scheduler === 'CBQ' && $rates['uploadunit'] === 'Kb' && $rates['upload'] < 128) {
				throw new InvalidField('links', "Uploads smaller than 128Kbit/s are not supported for $label on the CBQ scheduler.");
			}
			$this->wans[] = ['role' => $role, 'scheduler' => $scheduler] + $rates;
			if ($this->type === 'dedicated') {
				$this->lans[] = ['role' => $this->interface($link['local'] ?? '', 'links', $used),
					'scheduler' => $this->scheduler($link['localscheduler'] ?? '', 'links'), 'download' => [$rates['download'], $rates['downloadunit']]];
			}
		}
		foreach ($locals as $local) {
			$this->lans[] = ['role' => $this->interface($local['interface'] ?? '', 'locals', $used),
				'scheduler' => $this->scheduler($local['scheduler'] ?? '', 'locals'), 'download' => null];
		}
		foreach ($this->wans as $wan) {
			$address = trim((new DOMXPath($this->document))->evaluate("string(/*/interfaces/{$wan['role']}/ipaddrv6)"));
			$this->ipv6 = $this->ipv6 || ($address !== '' && $address !== 'none');
		}
	}

	/** @param array<string,true> $used */
	private function interface(mixed $role, string $field, array &$used): string {
		if (!is_string($role) || !InterfaceBinding::validRole($role)) {
			throw new InvalidField($field, 'Select an interface for every connection.');
		}
		$device = AltqCapability::device($this->document, $role);
		if ($device === null || !AltqCapability::capable($device, AltqCapability::hypervisorAltq($this->document))) {
			throw new InvalidField($field, "The interface $role cannot use ALTQ traffic shaping.");
		}
		if (isset($used[$role])) {
			throw new InvalidField($field, 'The same interface cannot be selected twice.');
		}
		$used[$role] = true;
		return $role;
	}

	private function scheduler(mixed $scheduler, string $field): string {
		if (!in_array($scheduler, self::SCHEDULERS, true)) {
			throw new InvalidField($field, 'Select a scheduler for every interface.');
		}
		return $scheduler;
	}

	/** The checks of the 1.2 steps 3 to 5. */
	private function checkOptions(): void {
		if ($this->on('voip')) {
			$provider = $this->answers['voip_provider'] ?? 'Generic';
			if ($provider !== 'Generic' && !isset(Applications::VOIP[$provider])) {
				throw new InvalidField('voip_provider', 'Select a provider.');
			}
			$this->address('voip_address', false);
			$uploads = $this->records('voip_uploads');
			foreach ($this->wans as $i => $wan) {
				if ($wan['scheduler'] === 'PRIQ') continue;
				$rate = $this->voipRate($uploads[$i] ?? [], 'voip_uploads', 'Upload bandwidth of connection ' . ($i + 1) . ' is not valid.');
				if ($rate > 0.8 * self::bits($wan['upload'], $wan['uploadunit'])) {
					throw new InvalidField('voip_uploads', 'The VoIP upload bandwidth on connection ' . ($i + 1) . ' cannot be set higher than 80% of the connection.');
				}
			}
			$downloads = $this->records('voip_downloads');
			foreach ($this->lans as $i => $lan) {
				if ($lan['scheduler'] === 'PRIQ') continue;
				$rate = $this->voipRate($downloads[$i] ?? [], 'voip_downloads', 'Download bandwidth of local interface ' . ($i + 1) . ' is not valid.');
				$connections = $this->type === 'dedicated' ? [$this->wans[$i]] : $this->wans;
				foreach ($connections as $wan) {
					if ($rate > 0.8 * self::bits($wan['download'], $wan['downloadunit'])) {
						throw new InvalidField('voip_downloads', 'The VoIP download bandwidth cannot be set higher than 80% of a connection.');
					}
				}
			}
		}
		if ($this->on('penalty')) {
			$this->share('penalty_bandwidth');
			$this->address('penalty_address', false);
		}
		if ($this->on('p2p') && ($this->answers['p2p_catchall'] ?? false)) {
			$this->share('p2p_bandwidth');
		}
		foreach (['p2p' => Applications::P2P, 'games' => Applications::GAMES, 'others_high' => Applications::OTHERS, 'others_low' => Applications::OTHERS]
			as $field => $sections) {
			if (array_diff($this->chosen($field), array_keys(array_merge(...array_values($sections)))) !== []) {
				throw new InvalidField($field, 'Select known applications.');
			}
		}
		if (array_intersect($this->chosen('others_high'), $this->chosen('others_low')) !== []) {
			throw new InvalidField('others_low', 'An application can have one priority only.');
		}
	}

	private function voipRate(array $row, string $field, string $message): float {
		$value = (string)($row['bandwidth'] ?? '');
		$unit = (string)($row['unit'] ?? 'Kb');
		if (!is_numeric($value) || (float)$value <= 0 || !in_array($unit, ['Kb', 'Mb', 'Gb'], true)) {
			throw new InvalidField($field, $message);
		}
		return self::bits((float)$value, $unit);
	}

	private function share(string $field): float {
		$value = (string)($this->answers[$field] ?? '');
		if (!is_numeric($value) || (float)$value < 2 || (float)$value > 15) {
			throw new InvalidField($field, 'A value for bandwidth must be specified. Values should be between 2% and 15%.');
		}
		return (float)$value;
	}

	private function address(string $field, bool $required): ?string {
		$value = trim((string)($this->answers[$field] ?? ''));
		if ($value === '') return null;
		if (IpLiteral::parse($value) !== null) return $value;
		if (AliasGraph::validName(ltrim($value, '@'))) return '@' . ltrim($value, '@');
		throw new InvalidField($field, 'Address must be a valid IP address or Firewall Alias. Please correct this value to continue.');
	}

	/** @return array<string,AltqShaper> */
	private function shapers(): array {
		$shapers = [];
		foreach ($this->wans as $i => $wan) {
			$shapers[$wan['role']] = $this->wanShaper($i, $wan);
		}
		$total = array_sum(array_map(static fn(array $wan): float => self::bits($wan['download'], $wan['downloadunit']), $this->wans));
		foreach ($this->lans as $i => $lan) {
			$shapers[$lan['role']] = $this->lanShaper($i, $lan, $total);
		}
		return $shapers;
	}

	private function wanShaper(int $i, array $wan): AltqShaper {
		$scheduler = $wan['scheduler'];
		$upload = self::bits($wan['upload'], $wan['uploadunit']);
		$voip = null;
		$reserved = 0.0;
		if ($scheduler !== 'PRIQ') {
			if ($this->on('voip')) {
				$row = $this->records('voip_uploads')[$i];
				$voip = [(float)$row['bandwidth'], (string)($row['unit'] ?? 'Kb')];
				$reserved += self::bits($voip[0], $voip[1]);
			}
			if ($this->on('penalty')) $reserved += $this->share('penalty_bandwidth') * $upload / 100;
			if ($this->catchAll()) $reserved += $this->share('p2p_bandwidth') * $upload / 100;
		}
		$remaining = $this->remaining($reserved, $upload, 30, 'links');
		$queues = [];
		$queues[] = $this->leaf($scheduler, 'qACK', 6, ['ecn'], borrow: true, bandwidth: [floor($remaining * 0.2), '%'], linkshare: true);
		$queues[] = $this->leaf($scheduler, $this->catchAll() ? 'qOthersDefault' : 'qDefault', 3, $this->catchAll() ? ['ecn'] : ['ecn', 'default'],
			borrow: true, bandwidth: [$remaining * 0.1, '%']);
		array_push($queues, ...$this->applicationQueues($scheduler, $remaining, $voip, 2, null));
		if ($scheduler !== 'PRIQ') {
			$rate = [$wan['upload'], $wan['uploadunit']];
			$queues = [$this->internet($scheduler, $rate, $queues)];
		}
		return $this->tree($wan['role'], $scheduler, [$wan['upload'], $wan['uploadunit']], $queues);
	}

	private function lanShaper(int $i, array $lan, float $total): AltqShaper {
		$scheduler = $lan['scheduler'];
		$link = $lan['download'] === null ? $total : self::bits($lan['download'][0], $lan['download'][1]);
		$rate = $lan['download'] ?? [$total / 1000, 'Kb'];
		$voip = null;
		$reserved = 0.0;
		if ($scheduler !== 'PRIQ') {
			if ($this->on('voip')) {
				$row = $this->records('voip_downloads')[$i];
				$voip = [(float)$row['bandwidth'], (string)($row['unit'] ?? 'Kb')];
				// HFSC reserves 32 Kbit/s for link sharing and gives VoIP its rate as real time curve.
				$reserved += $scheduler === 'HFSC' ? 32000 : self::bits($voip[0], $voip[1]);
			}
			if ($this->on('penalty')) $reserved += $this->share('penalty_bandwidth') * $link / 100;
			if ($this->catchAll()) $reserved += $this->share('p2p_bandwidth') * $link / 100;
		}
		$remaining = $this->remaining($reserved, $link, 40, 'locals');
		$outer = [];
		$internet = $link;
		if (!$this->catchAll()) {
			$outer[] = $this->leaf($scheduler, 'qLink', 2, ['ecn', 'default'], borrow: true, bandwidth: [20, '%'], qlimit: 500);
			if ($scheduler !== 'PRIQ') $internet *= 0.8;
		}
		$queues = [$this->leaf($scheduler, 'qACK', 6, ['ecn'], borrow: true, bandwidth: [$remaining * 0.2, '%'], linkshare: true)];
		array_push($queues, ...$this->applicationQueues($scheduler, $remaining, $voip, 3, 500));
		if ($scheduler !== 'PRIQ') {
			$queues = [$this->internet($scheduler, [$internet / 1000, 'Kb'], $queues)];
		}
		return $this->tree($lan['role'], $scheduler, $rate, [...$outer, ...$queues]);
	}

	/**
	 * The queues of the chosen application classes.
	 * @param ?array{float,string} $voip the VoIP rate of this interface
	 * @return list<AltqQueue>
	 */
	private function applicationQueues(string $scheduler, float $remaining, ?array $voip, int $lowPriority, ?int $defaultLimit): array {
		$queues = [];
		if ($this->on('p2p')) {
			$share = $this->catchAll() ? $this->share('p2p_bandwidth') : $remaining * 0.05;
			$queues[] = $this->leaf($scheduler, 'qP2P', 1, $this->catchAll() ? ['ecn', 'default'] : ['ecn'], borrow: true, bandwidth: [$share, '%'],
				linkshare: true, upperlimit: true, qlimit: $this->catchAll() ? $defaultLimit : null);
		}
		if ($this->on('voip')) {
			$rate = $voip ?? [$remaining * 0.2, '%'];
			$values = ['enabled' => 'on', 'ecn' => 'on'];
			$curves = [];
			if ($scheduler === 'CBQ') {
				$values += ['borrow' => 'on', 'priority' => '7', 'bandwidth' => self::format($rate[0]), 'bandwidthtype' => $rate[1]];
			} elseif ($scheduler === 'HFSC') {
				$curves['realtime'] = ['m1' => '', 'd' => '', 'm2' => self::format($rate[0]) . $rate[1]];
				$values += ['bandwidth' => '32', 'bandwidthtype' => 'Kb'];
			} else {
				$values += ['priority' => '7'];
			}
			$queues[] = new AltqQueue('qVoIP', $values, $curves);
		}
		if ($this->on('games')) {
			$queues[] = $this->leaf($scheduler, 'qGames', 5, ['ecn'], borrow: true, bandwidth: [$remaining * 0.2, '%'], linkshare: true);
		}
		if ($this->on('others')) {
			$queues[] = $this->leaf($scheduler, 'qOthersHigh', 4, ['ecn'], borrow: true, bandwidth: [$remaining * 0.1, '%'], linkshare: true);
			$low = $this->on('penalty') ? $this->share('penalty_bandwidth') : $remaining * 0.05;
			$queues[] = $this->leaf($scheduler, 'qOthersLow', $lowPriority, ['ecn'], borrow: true, bandwidth: [$low, '%'], linkshare: true);
		}
		return $queues;
	}

	/** One queue in the form its scheduler takes: priorities for PRIQ and CBQ, bandwidth for CBQ and HFSC, curves for HFSC. */
	private function leaf(string $scheduler, string $name, int $priority, array $flags, bool $borrow = false, ?array $bandwidth = null,
		bool $linkshare = false, bool $upperlimit = false, ?int $qlimit = null): AltqQueue {
		$values = ['enabled' => 'on'] + array_fill_keys($flags, 'on');
		$curves = [];
		if ($scheduler !== 'HFSC') $values['priority'] = (string)$priority;
		if ($qlimit !== null) $values['qlimit'] = (string)$qlimit;
		if ($scheduler === 'CBQ' && $borrow) $values['borrow'] = 'on';
		if ($scheduler !== 'PRIQ' && $bandwidth !== null) {
			$values += ['bandwidth' => self::format($bandwidth[0]), 'bandwidthtype' => $bandwidth[1]];
			if ($scheduler === 'HFSC') {
				$m2 = ['m1' => '', 'd' => '', 'm2' => self::format($bandwidth[0]) . $bandwidth[1]];
				if ($upperlimit) $curves['upperlimit'] = $m2;
				if ($linkshare) $curves['linkshare'] = $m2;
			}
		}
		return new AltqQueue($name, $values, $curves);
	}

	/** @param array{float,string} $rate @param list<AltqQueue> $queues the qInternet class of HFSC and CBQ */
	private function internet(string $scheduler, array $rate, array $queues): AltqQueue {
		$values = ['enabled' => 'on', 'ecn' => 'on', 'bandwidth' => self::format($rate[0]), 'bandwidthtype' => $rate[1]];
		$curve = ['m1' => '', 'd' => '', 'm2' => self::format($rate[0]) . $rate[1]];
		return new AltqQueue('qInternet', $values, $scheduler === 'HFSC' ? ['upperlimit' => $curve, 'linkshare' => $curve] : [], $queues);
	}

	/** @param array{float,string} $rate @param list<AltqQueue> $queues */
	private function tree(string $role, string $scheduler, array $rate, array $queues): AltqShaper {
		return new AltqShaper($role, new AltqQueue($role, ['enabled' => 'on', 'scheduler' => $scheduler,
			'bandwidth' => self::format($rate[0]), 'bandwidthtype' => $rate[1]], [], $queues));
	}

	/** The share left for the default classes after the reserved rates (1.2 limits: 30% WAN, 40% LAN). */
	private function remaining(float $reserved, float $link, int $limit, string $field): float {
		$percent = $link > 0 ? round($reserved / $link * 100, 2) : 0.0;
		if ((int)$percent > $limit) {
			throw new InvalidField($field, "Custom bandwidths are greater than $limit%. Please lower them for the wizard to continue.");
		}
		return 100 - $percent;
	}

	/** @return list<array<string,mixed>> */
	private function rules(): array {
		$interfaces = array_column($this->wans, 'role');
		$rules = [];
		$add = function (string $description, string $queue, array $match, ?string $ackQueue = null, ?array $on = null) use (&$rules, $interfaces): void {
			$address = array_find([$match['source'] ?? 'any', $match['destination'] ?? 'any'], static fn(string $value): bool => $value !== 'any');
			$ip = $address === null ? null : IpLiteral::parse($address);
			$families = $ip !== null ? [$ip->version() === 4 ? 'inet' : 'inet6'] : ($this->ipv6 ? ['inet', 'inet6'] : ['inet']);
			foreach ($families as $family) {
				$rules[] = ['enabled' => true, 'action' => 'match', 'traffic' => 'floating', 'direction' => 'any', 'quick' => false,
					'interfaces' => $on ?? $interfaces, 'source' => 'any', 'destination' => 'any', 'description' => $description,
					'defaultqueue' => $queue, 'wizard' => true]
					+ ($ackQueue === null ? [] : ['ackqueue' => $ackQueue]) + ($family === 'inet' ? [] : ['family' => $family]);
				$last = array_key_last($rules);
				$rules[$last] = array_merge($rules[$last], $match);
			}
		};
		if ($this->on('penalty') && ($address = $this->address('penalty_address', false)) !== null) {
			$queue = $this->on('others') ? 'qOthersLow' : ($this->catchAll() ? 'qOthersDefault' : 'qDefault');
			$add('Penalty Box', $queue, ['source' => $address]);
		}
		if ($this->on('voip')) {
			$address = $this->address('voip_address', false);
			$provider = $this->answers['voip_provider'] ?? 'Generic';
			if ($address !== null) {
				// An upstream server overrides the provider, on every interface (1.2).
				$add('Connections From Upstream SIP Server', 'qVoIP', ['protocol' => 'udp', 'source' => $address], on: []);
				$add('Connections To Upstream SIP Server', 'qVoIP', ['protocol' => 'udp', 'destination' => $address], on: []);
			} elseif ($provider === 'Generic') {
				$add('DiffServ/Lowdelay/Upload', 'qVoIP', ['protocol' => 'udp', 'dscp' => 'lowdelay']);
			} else {
				foreach (Applications::VOIP[$provider] as [$label, $protocol, $ports]) {
					$add("m_voip $label outbound", 'qVoIP', ['protocol' => $protocol] + self::ports($ports));
				}
			}
		}
		$lists = [['p2p', Applications::P2P, 'p2p', 'qP2P', 'm_P2P', false], ['games', Applications::GAMES, 'games', 'qGames', 'm_Game', true],
			['others', Applications::OTHERS, 'others_high', 'qOthersHigh', 'm_Other', true],
			['others', Applications::OTHERS, 'others_low', 'qOthersLow', 'm_Other', true]];
		if ($this->on('others') && $this->catchAll()) {
			// With the peer to peer catch all, every application left at "Default priority" needs a rule to stay out of qP2P.
			$taken = [...$this->chosen('others_high'), ...$this->chosen('others_low')];
			$rest = array_values(array_diff(array_map(strval(...), array_keys(array_merge(...array_values(Applications::OTHERS)))), $taken));
			$lists[] = ['others', Applications::OTHERS, $rest, 'qOthersDefault', 'm_Other', true];
		}
		foreach ($lists as [$step, $sections, $field, $queue, $prefix, $acknowledge]) {
			if (!$this->on($step)) continue;
			$apps = array_merge(...array_values($sections));
			foreach (is_array($field) ? $field : $this->chosen($field) as $key) {
				foreach ($apps[$key][1] as [$label, $protocol, $ports]) {
					// An acknowledge queue belongs to the TCP part only.
					foreach ($acknowledge && $protocol === 'tcp/udp' ? ['tcp', 'udp'] : [$protocol] as $part) {
						$add("$prefix $label outbound", $queue, ['protocol' => $part] + self::ports($ports), $acknowledge && $part === 'tcp' ? 'qACK' : null);
					}
				}
			}
		}
		return $rules;
	}

	/** @return array<string,int> */
	private static function ports(string $ports): array {
		if ($ports === '') return [];
		[$first, $last] = array_pad(explode('-', $ports, 2), 2, null);
		$first = max(PortRange::MIN, (int)$first);
		return $last === null ? ['destination_port' => $first] : ['destination_port' => $first, 'destination_port_end' => (int)$last];
	}

	private function on(string $step): bool {
		return ($this->answers[$step . '_enable'] ?? false) === true;
	}

	private function catchAll(): bool {
		return $this->on('p2p') && ($this->answers['p2p_catchall'] ?? false) === true;
	}

	/** @return list<string> */
	private function chosen(string $field): array {
		return array_values(array_filter((array)($this->answers[$field] ?? []), is_string(...)));
	}

	/** @return list<array<string,mixed>> */
	private function records(string $field): array {
		return array_values(array_filter((array)($this->answers[$field] ?? []), is_array(...)));
	}

	private static function bits(float $value, string $unit): float {
		return ShaperUnits::from($unit)->bits($value, 0);
	}

	private static function format(float|int $value): string {
		$text = number_format((float)$value, 2, '.', '');
		return rtrim(rtrim($text, '0'), '.');
	}
}
