<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Servers;

use FreeSense\System\AtomicTextFile;
use Throwable;

/**
 * Write the shell authentication files of a plan. A file that already differs is replaced atomically; `/etc/radius.conf` is
 * removed when the plan has none. When shell authentication is off, a PAM file is only replaced if an earlier plan wrote it (it
 * carries the marker line), so the stock stacks of a system that never used the option stay as they are. The RADIUS and LDAP
 * files are removed when the plan has none and they carry the marker.
 */
final readonly class ShellAuthService {
	public function __construct(private string $root = '', private AtomicTextFile $files = new AtomicTextFile()) {}

	/** @return list<string> the paths that were written or removed */
	public function apply(ShellAuthPlan $plan): array {
		$changed = [];
		$wanted = $plan->files();
		$removable = [ShellAuthPlan::RADIUS_CONF, ShellAuthPlan::LDAP_CONF, ShellAuthPlan::NSS_LDAP_CONF, ShellAuthPlan::LDAP_CA];
		foreach ([ShellAuthPlan::PAM_SSHD, ShellAuthPlan::PAM_SYSTEM, ShellAuthPlan::NSSWITCH, ...$removable] as $path) {
			$target = $this->root . $path;
			$current = is_file($target) ? @file_get_contents($target) : null;
			$ours = is_string($current) && str_starts_with($current, ShellAuthPlan::MARKER);
			if (!isset($wanted[$path])) {
				if (in_array($path, $removable, true) && $ours && @unlink($target)) $changed[] = $path;
				continue;
			}
			if (!is_dir(dirname($target))) @mkdir(dirname($target), 0755, true);
			if (!$plan->enabled && !$ours) continue;
			if ($current === $wanted[$path]['content']) continue;
			$this->files->write($target, $wanted[$path]['content'], $wanted[$path]['mode']);
			$changed[] = $path;
		}
		return $changed;
	}

	/** Like apply, but a failure is reported instead of thrown, because the settings are already saved. */
	public function tryApply(ShellAuthPlan $plan): bool {
		try {
			$this->apply($plan);
			return true;
		} catch (Throwable) {
			return false;
		}
	}
}
