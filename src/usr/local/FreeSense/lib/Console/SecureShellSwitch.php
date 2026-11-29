<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Console;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Notifications\ConfigSection;
use FreeSense\System\Admin\AdminAccessApplier;
use FreeSense\System\Admin\AdminAccessConfig;
use FreeSense\System\Admin\ConsoleFacts;
use FreeSense\System\Ssh\SshTwoFactorService;
use FreeSense\System\StepFailure;
use Throwable;

/**
 * Console option 14, the pinned Enable / Disable Secure Shell: the saved Admin Access setting changes and the daemon
 * follows, with the saved port and authentication choices. A daemon that does not start leaves the setting unchanged.
 */
final readonly class SecureShellSwitch {
	public function __construct(private ConfigurationStore $store, private ?AdminAccessApplier $applier = null,
		private ?ConsoleFacts $console = null) {}

	public function enabled(): bool {
		return AdminAccessConfig::stored($this->store->document())['enablesshd'];
	}

	public function set(bool $enable): string {
		try {
			$applier = $this->applier ?? AdminAccessApplier::standard();
			$primary = ($this->console ?? ConsoleFacts::standard())->primary();
			$this->store->editDocument(static function (DOMDocument $document) use ($enable, $applier, $primary): void {
				$before = AdminAccessConfig::stored($document);
				$ssh = ConfigSection::create($document, 'system', 'ssh');
				$enable ? $ssh->set('enable', 'enabled') : $ssh->remove('enable');
				$applier->apply($before, AdminAccessConfig::stored($document), $primary);
			});
		} catch (StepFailure $failure) {
			return $failure->getMessage();
		} catch (Throwable) {
			return 'Secure Shell could not be changed. Check System > Advanced > Admin Access.';
		}
		// The two-factor blocks of sshd follow its configuration.
		$warning = SshTwoFactorService::standard()?->tryApply($this->store);
		return ($enable ? 'Secure Shell is enabled and running. The firewall rules must permit the connection.'
			: 'Secure Shell is stopped and disabled at startup.') . ($warning === null ? '' : ' WARNING: ' . $warning);
	}
}
