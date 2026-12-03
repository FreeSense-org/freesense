<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

use FreeSense\Config\ConfigurationStore;
use FreeSense\System\BootEnvironments\BootEnvironmentSettings;

/** The release updater as `UpdateRunner` for the Settings page, the commands and the scheduler: channel and boot environment settings are read from the configuration at each call. */
final class UpdateRunnerFactory {
	public static function standard(ConfigurationStore $store): UpdateRunner {
		return new ReleaseUpdateRunner(ReleaseUpdate::standard(), static fn(): string => UpdatePolicy::read($store->document())->channel->value,
			static fn(): BootEnvironmentSettings => BootEnvironmentSettings::read($store->document()));
	}
}
