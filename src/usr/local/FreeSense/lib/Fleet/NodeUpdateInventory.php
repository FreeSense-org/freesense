<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;
use FreeSense\System\PrivateServiceState;
use FreeSense\System\Update\{SystemUpdate,UpdateChannel,UpdateSettings};

/** Collect local catalogue facts outside the callback's configuration lock and request timeout. */
final class NodeUpdateInventory {
	private const string RUN = '/var/run/freesense-fleet-versions';

	public static function collect(ConfigurationStore $store): void {
		$doc = $store->document();
		$member = MonitorAccess::membership($doc);
		if ($member === null) return;
		$settings = UpdateSettings::read($doc);
		$update = SystemUpdate::standard();
		$versions = $settings->policy->checkDisabled() ? ['installed'=>null,'offered'=>null] : $update->catalogVersions();
		$sample = ['at'=>time(),'node'=>$member['public']['node'],'channel'=>$settings->policy->channel->value,'disabled'=>$settings->policy->checkDisabled()] + $versions;
		if ($versions['offered'] !== null) {
			try { $sample['plan'] = $update->planSummary($settings, BootEnvironmentSettings::read($doc)); }
			catch (\RuntimeException|\DomainException) { $sample['plan'] = null; }
		}
		new PrivateServiceState(self::RUN);
		PrivateFile::replace(self::RUN.'/catalog.json', json_encode($sample,JSON_THROW_ON_ERROR));
	}

	public static function read(string $id): ?array {
		if (PrivateServiceState::absent(self::RUN)) return null;
		PrivateServiceState::requireDirectory(self::RUN);
		$raw = PrivateFile::read(self::RUN.'/catalog.json',1024);
		if ($raw === null) return null;
		$sample = json_decode($raw,true,4,JSON_THROW_ON_ERROR);
		return is_array($sample) && ($sample['node'] ?? null) === $id ? self::sample($sample,time()) : null;
	}

	public static function sample(array $row,int $now): ?array {
		if (!is_int($row['at'] ?? null) || $row['at'] > $now+300 || $row['at'] < $now-3600
			|| !is_string($row['channel'] ?? null) || UpdateChannel::tryFrom($row['channel']) === null || !is_bool($row['disabled'] ?? null)) return null;
		foreach (['installed','offered'] as $name) {
			if (!array_key_exists($name,$row) || ($row[$name] !== null && (!is_string($row[$name]) || !SystemUpdate::versionValid($row[$name])))) return null;
		}
		$sample = array_intersect_key($row,array_flip(['at','channel','disabled','installed','offered']));
		if (!$row['disabled'] && $row['offered'] !== null && isset($row['plan'])) {
			$plan = is_object($row['plan']) ? get_object_vars($row['plan']) : $row['plan'];
			if (is_array($plan)) $sample['plan'] = self::plan($plan);
		}
		return $sample;
	}

	private static function plan(array $row): ?array {
		$result = [];
		foreach (['install','change','remove'] as $name) {
			if (!is_int($row[$name] ?? null) || $row[$name] < 0 || $row[$name] > 65535) return null;
			$result[$name] = $row[$name];
		}
		foreach (['downgrade','removesSystem','channelOffered','bootEnvironment','automaticRollback','reboot'] as $name) {
			if (!is_bool($row[$name] ?? null)) return null;
			$result[$name] = $row[$name];
		}
		return $result;
	}
}
