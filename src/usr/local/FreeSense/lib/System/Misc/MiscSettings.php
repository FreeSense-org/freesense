<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Misc;

use DOMDocument;
use DomainException;
use FreeSense\Network\Gateways\GatewayLoadBalancing;
use FreeSense\Notifications\ConfigSection;
use FreeSense\Validation\InvalidField;

/**
 * Everything System > Advanced > Miscellaneous owns in the `system` section: the outbound proxy, sticky connections (through
 * Network\Gateways\GatewayLoadBalancing), schedule and gateway state killing, and the RAM disks. A save validates every value first and
 * touches only the elements it owns, and only those whose value changed. The proxy password is write-only: it is never read
 * into a view. The held elements (hard disk standby, captive portal backup, PHP memory limit, package signature switch) and
 * every other section stay as they were.
 */
final class MiscSettings {
	public const array KILL_ON_FAILURE = ['none', 'down', 'all'];
	/** `default` is the stored absence of the element. */
	public const array KILL_ON_RECOVERY = ['default', 'all', 'policy', 'addrfamily'];
	public const array FLAGS = ['schedule_states', 'keep_failover_states', 'skip_rules_gw_down', 'dpinger_dont_add_static_routes', 'use_mfs_tmpvar'];
	public const array HOURS = ['rrdbackup', 'dhcpbackup', 'logsbackup'];
	public const array HELD = ['harddiskstandby', 'captiveportalbackup', 'php_memory_limit', 'pkg_nochecksig'];
	public const int MIN_TMP_MIB = 40;
	public const int MIN_VAR_MIB = 60;
	public const int MAX_SIZE_MIB = 1048576;
	public const int MAX_PASSWORD_BYTES = 256;
	public const array DEFERRED = [
		'proxyurl' => 'Saved. Updates, packages and alias URL tables use the proxy once those services read this setting.',
		'schedule_states' => 'Saved. The firewall engine does not read this setting yet.',
		'remove_failover_states_default' => 'Saved. Gateway monitoring reads it when the gateway monitor service is added.',
		'keep_failover_states' => 'Saved. Gateway monitoring reads it when the gateway monitor service is added.',
		'use_mfs_tmpvar' => 'Saved. The boot scripts do not create the RAM disks from this setting yet.',
	];

	private static function system(DOMDocument $document): ConfigSection {
		return ConfigSection::find($document, 'system');
	}

	/** The saved values without any secret; absent optional values are left out so the page shows them unchecked. */
	public static function read(DOMDocument $document): array {
		$system = self::system($document);
		$data = ['proxyurl' => trim($system->text('proxyurl') ?? ''), 'proxyuser' => trim($system->text('proxyuser') ?? ''),
			'proxypassSet' => ($system->text('proxypass') ?? '') !== ''];
		foreach (['proxyport' => [1, 65535], 'use_mfs_tmp_size' => [1, self::MAX_SIZE_MIB], 'use_mfs_var_size' => [1, self::MAX_SIZE_MIB],
			'rrdbackup' => [1, 24], 'dhcpbackup' => [1, 24], 'logsbackup' => [1, 24]] as $name => [$min, $max]) {
			$number = self::number($system->text($name), $min, $max);
			if ($number !== null) $data[$name] = $number;
		}
		$sticky = GatewayLoadBalancing::draft($document);
		$data['lb_use_sticky'] = $sticky['sticky'];
		$data['srctrack'] = $sticky['source_tracking_timeout'];
		foreach (self::FLAGS as $name) $data[$name] = $system->flag($name);
		$recovery = trim($system->text('remove_failover_states_default') ?? '');
		$data['remove_failover_states_default'] = in_array($recovery, self::KILL_ON_RECOVERY, true) && $recovery !== '' ? $recovery : 'default';
		$kill = trim($system->text('gw_down_kill_states') ?? '');
		$data['gw_down_kill_states'] = in_array($kill, self::KILL_ON_FAILURE, true) ? $kill : 'none';
		return $data;
	}

	/** 1.2 "Skip rules when gateway is down": policy routed rules are left out instead of using the default route. */
	public static function skipRulesWhenDown(DOMDocument $document): bool {
		return self::system($document)->flag('skip_rules_gw_down');
	}

	/** The two global gateway monitoring values the gateway monitor reads: state killing on failure and the monitor route switch. */
	public static function gatewayMonitoring(DOMDocument $document): array {
		$system = self::system($document);
		$kill = trim($system->text('gw_down_kill_states') ?? '');
		return ['gw_down_kill_states' => in_array($kill, self::KILL_ON_FAILURE, true) ? $kill : 'none',
			'dpinger_dont_add_static_routes' => $system->flag('dpinger_dont_add_static_routes')];
	}

	/** The revision covers the values and the "password is set" marker, never the password. */
	public static function revision(array $data): string {
		ksort($data);
		return hash('sha256', "freesense-advanced-misc-v1\n" . json_encode($data, JSON_THROW_ON_ERROR));
	}

	/** @return array<string,mixed> values plus `revision` */
	public static function view(DOMDocument $document): array {
		$data = self::read($document);
		return ['revision' => self::revision($data)] + $data;
	}

	/** The held elements that exist, for the notice that they are kept and not editable here. */
	public static function held(DOMDocument $document): array {
		$system = self::system($document);
		$held = [];
		foreach (self::HELD as $name) $held[$name] = $system->text($name) !== null;
		return $held;
	}

	/**
	 * @param array<string,mixed> $fields the typed values of the save command, without `revision`
	 * @param int|null $availableBytes memory plus swap a RAM disk may use, null when unknown (the check is skipped)
	 * @return array{view:array<string,mixed>,reboot:bool}
	 */
	public static function replace(DOMDocument $document, string $revision, array $fields, ?int $availableBytes): array {
		$before = self::read($document);
		if (!hash_equals(self::revision($before), $revision)) {
			throw new DomainException('The miscellaneous settings changed. Refresh before saving.');
		}
		self::validate($fields, $before, $availableBytes);
		$system = ConfigSection::create($document, 'system');
		self::text($system, 'proxyurl', trim($fields['proxyurl']));
		self::text($system, 'proxyuser', trim($fields['proxyuser']));
		self::text($system, 'proxyport', isset($fields['proxyport']) ? (string)$fields['proxyport'] : '');
		if (array_key_exists('proxypass', $fields)) self::text($system, 'proxypass', $fields['proxypass']);
		GatewayLoadBalancing::save($document, GatewayLoadBalancing::draft($document)['revision'], $fields['lb_use_sticky'],
			$fields['lb_use_sticky'] ? ($fields['srctrack'] ?? null) : null);
		foreach (['schedule_states', 'keep_failover_states', 'skip_rules_gw_down', 'dpinger_dont_add_static_routes', 'use_mfs_tmpvar'] as $name) {
			if ($system->flag($name) !== $fields[$name]) $system->setFlag($name, $fields[$name]);
		}
		self::choice($system, 'remove_failover_states_default', $fields['remove_failover_states_default'], 'default', $before);
		self::choice($system, 'gw_down_kill_states', $fields['gw_down_kill_states'], 'none', $before);
		foreach (['use_mfs_tmp_size', 'use_mfs_var_size', 'rrdbackup', 'dhcpbackup', 'logsbackup'] as $name) {
			$value = $fields[$name] ?? 0;
			$current = $before[$name] ?? 0;
			if ($value !== $current) self::text($system, $name, $value > 0 ? (string)$value : '');
		}
		$after = self::read($document);
		$reboot = $after['use_mfs_tmpvar'] !== $before['use_mfs_tmpvar']
			|| ($after['use_mfs_tmpvar'] && (($after['use_mfs_tmp_size'] ?? 0) !== ($before['use_mfs_tmp_size'] ?? 0)
				|| ($after['use_mfs_var_size'] ?? 0) !== ($before['use_mfs_var_size'] ?? 0)));
		return ['view' => ['revision' => self::revision($after)] + $after, 'reboot' => $reboot];
	}

	private static function validate(array $fields, array $before, ?int $availableBytes): void {
		$url = trim($fields['proxyurl']);
		if ($url !== '' && !\FreeSense\Validation\TextFormat::NetworkHost->accepts($url)) {
			throw new InvalidField('proxyurl', 'Enter the proxy as a host name or an IP address.');
		}
		$user = trim($fields['proxyuser']);
		if (str_contains($user, ':')) throw new InvalidField('proxyuser', 'The proxy user name must not contain a colon.');
		$password = array_key_exists('proxypass', $fields) ? $fields['proxypass'] : null;
		if ($password !== null && preg_match('/[\x00-\x1F\x7F]/', $password) === 1) {
			throw new InvalidField('proxypass', 'The proxy password must not contain control characters such as line breaks.');
		}
		$hasPassword = $password === null ? $before['proxypassSet'] : $password !== '';
		if ($user !== '' && !$hasPassword) {
			throw new InvalidField('proxypass', 'Enter a proxy password when you set a proxy user name.');
		}
		foreach (['use_mfs_tmp_size' => self::MIN_TMP_MIB, 'use_mfs_var_size' => self::MIN_VAR_MIB] as $name => $min) {
			if (isset($fields[$name]) && $fields[$name] < $min) {
				throw new InvalidField($name, 'Enter at least ' . $min . ' MiB.');
			}
		}
		$tmp = $fields['use_mfs_tmp_size'] ?? null;
		$var = $fields['use_mfs_var_size'] ?? null;
		$changed = !$before['use_mfs_tmpvar'] || $tmp !== ($before['use_mfs_tmp_size'] ?? null) || $var !== ($before['use_mfs_var_size'] ?? null);
		if ($fields['use_mfs_tmpvar'] && $tmp !== null && $var !== null && $availableBytes !== null && $changed
			&& ($tmp + $var) * 1048576 > $availableBytes) {
			throw new InvalidField('use_mfs_tmp_size', 'The /tmp and /var RAM disks together would exceed the available memory and swap space.');
		}
	}

	private static function number(?string $text, int $min, int $max): ?int {
		$text = trim($text ?? '');
		if (preg_match('/\A[0-9]{1,9}\z/', $text) !== 1) return null;
		$number = (int)$text;
		return $number >= $min && $number <= $max ? $number : null;
	}

	private static function text(ConfigSection $system, string $name, string $value): void {
		if (($system->text($name) ?? '') === $value) return;
		$system->setOrRemove($name, $value);
	}

	private static function choice(ConfigSection $system, string $name, string $value, string $default, array $before): void {
		if ($before[$name] === $value) return;
		$value === $default ? $system->remove($name) : $system->set($name, $value);
	}
}
