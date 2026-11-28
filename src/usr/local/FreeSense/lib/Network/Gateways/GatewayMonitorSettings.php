<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use FreeSense\Network\IpLiteral;
use FreeSense\Network\Routing\RouteGateway;
use FreeSense\Validation\InvalidField;

/**
 * The per-gateway monitoring options of the pinned gateway editor, under their pinned element names.
 * A stored row keeps a value only when it differs from the default, so an untouched gateway stays small.
 */
final class GatewayMonitorSettings {
	/** Pinned defaults; milliseconds except the loss percentages and the payload size in bytes. */
	public const array DEFAULTS = ['latencylow'=>200,'latencyhigh'=>500,'losslow'=>10,'losshigh'=>20,
		'interval'=>500,'loss_interval'=>2000,'time_period'=>60000,'alert_interval'=>1000,'data_payload'=>1];
	/** Inclusive bounds for each number. */
	public const array LIMITS = ['latencylow'=>[1,120000],'latencyhigh'=>[1,120000],'losslow'=>[1,100],'losshigh'=>[1,100],
		'interval'=>[1,3600000],'loss_interval'=>[1,3600000],'time_period'=>[1,86400000],'alert_interval'=>[1,3600000],'data_payload'=>[0,65000]];
	public const array FLAGS = ['monitor_disabled','action_disable','force_down','dpinger_dont_add_static_route'];
	/** Choices of the per-gateway state killing option; the empty value follows the global setting. */
	public const array KILL_MODES = ['','none','down'];
	/** Every optional stored key of a gateway row, in storage order. */
	public const array KEYS = ['monitor','monitor_disabled','action_disable','force_down','dpinger_dont_add_static_route',
		'gw_down_kill_states','latencylow','latencyhigh','losslow','losshigh','interval','loss_interval','time_period','alert_interval','data_payload'];

	/** The values the monitor uses: stored settings over the defaults. */
	public static function effective(array $row): array {
		$values = self::DEFAULTS;
		foreach (self::DEFAULTS as $key=>$default) $values[$key] = $row[$key] ?? $default;
		return $values;
	}

	/** The address the probe sends to: the custom monitor IP, or the gateway itself. */
	public static function target(array $row): string {
		return $row['monitor'] ?? $row['address'];
	}

	/** Arguments of the native probe for the timing options. */
	public static function probeArguments(array $settings): array {
		return ['-s',(string)$settings['interval'],'-l',(string)$settings['loss_interval'],'-t',(string)$settings['time_period'],
			'-A',(string)$settings['alert_interval'],'-d',(string)$settings['data_payload']];
	}

	/** Validate the monitoring part of a gateway input and return the stored keys. */
	public static function row(array $input, string $address): array {
		$family = IpLiteral::parse($address)?->version() ?? 4;
		$stored = [];
		foreach (self::FLAGS as $flag) {
			if (!array_key_exists($flag,$input)) continue;
			if (!is_bool($input[$flag])) throw new InvalidField($flag,'Choose yes or no.');
			if ($input[$flag]) $stored[$flag] = true;
		}
		if (array_key_exists('monitor',$input)) {
			$monitor = $input['monitor'];
			if (!is_string($monitor)) throw new InvalidField('monitor','Enter an IP address.');
			if ($monitor !== '') {
				if (!RouteGateway::validAddress($monitor) || IpLiteral::parse($monitor)->version() !== $family) {
					throw new InvalidField('monitor','Enter a unicast monitor address of the same family as the gateway.');
				}
				$monitor = inet_ntop(inet_pton($monitor));
				if ($monitor !== $address) $stored['monitor'] = $monitor;
			}
		}
		if (array_key_exists('gw_down_kill_states',$input)) {
			if (!is_string($input['gw_down_kill_states']) || !in_array($input['gw_down_kill_states'],self::KILL_MODES,true)) {
				throw new InvalidField('gw_down_kill_states','Choose one of the listed options.');
			}
			if ($input['gw_down_kill_states'] !== '') $stored['gw_down_kill_states'] = $input['gw_down_kill_states'];
		}
		$values = self::DEFAULTS;
		foreach (self::DEFAULTS as $key=>$default) {
			if (!array_key_exists($key,$input)) continue;
			[$min,$max] = self::LIMITS[$key];
			if (!is_int($input[$key]) || $input[$key] < $min || $input[$key] > $max) {
				throw new InvalidField($key,"Enter a whole number from $min to $max.");
			}
			$values[$key] = $input[$key];
			if ($input[$key] !== $default) $stored[$key] = $input[$key];
		}
		self::requireOrder($values);
		return array_intersect_key(array_replace(array_flip(self::KEYS),$stored),$stored);
	}

	/** Cross-field rules of the pinned editor, on the effective values. */
	public static function requireOrder(array $v): void {
		if ($v['latencylow'] >= $v['latencyhigh']) throw new InvalidField('latencyhigh','The high latency threshold must be above the low one.');
		if ($v['losslow'] >= $v['losshigh']) throw new InvalidField('losshigh','The high loss threshold must be above the low one.');
		if ($v['interval'] >= $v['loss_interval']) throw new InvalidField('loss_interval','The loss interval must be longer than the probe interval.');
		if ($v['alert_interval'] < $v['interval']) throw new InvalidField('alert_interval','The alert interval cannot be shorter than the probe interval.');
		if ($v['time_period'] <= 2 * $v['interval'] + $v['loss_interval']) {
			throw new InvalidField('time_period','The time period must exceed twice the probe interval plus the loss interval.');
		}
	}

	/** Cross-field checks for the shared client and server validator. */
	public static function checks(): array {
		return [
			['kind'=>'ordered','field'=>'latencyhigh','other'=>'latencylow','strict'=>true],
			['kind'=>'ordered','field'=>'losshigh','other'=>'losslow','strict'=>true],
			['kind'=>'ordered','field'=>'loss_interval','other'=>'interval','strict'=>true],
			['kind'=>'ordered','field'=>'alert_interval','other'=>'interval'],
		];
	}

	/** Field declarations of the editor command. */
	public static function schema(): array {
		$fields = [
			'monitor'=>['type'=>'string','required'=>false,'format'=>'routingMonitorHost','maxBytes'=>45,'label'=>'Monitor IP'],
			'monitor_disabled'=>['type'=>'boolean','required'=>false,'label'=>'Disable gateway monitoring'],
			'action_disable'=>['type'=>'boolean','required'=>false,'label'=>'Disable gateway monitoring action'],
			'force_down'=>['type'=>'boolean','required'=>false,'label'=>'Mark gateway as down'],
			'dpinger_dont_add_static_route'=>['type'=>'boolean','required'=>false,'label'=>'Do not add a route for the monitor IP'],
			'gw_down_kill_states'=>['type'=>'enum','required'=>false,'choices'=>self::KILL_MODES,'label'=>'State killing on failure'],
		];
		$labels = ['latencylow'=>'Latency from','latencyhigh'=>'Latency to','losslow'=>'Loss from','losshigh'=>'Loss to','interval'=>'Probe interval',
			'loss_interval'=>'Loss interval','time_period'=>'Time period','alert_interval'=>'Alert interval','data_payload'=>'Data payload'];
		foreach (self::LIMITS as $key=>[$min,$max]) {
			$fields[$key] = ['type'=>'integer','required'=>false,'min'=>$min,'max'=>$max,'label'=>$labels[$key]];
		}
		return $fields;
	}
}
