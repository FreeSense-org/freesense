<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Automatic\PackageHook;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * The 1.2 "Apply Changes" of the firewall pages: activate the saved configuration through the engine (native parse, load,
 * readback; a refused load keeps the running generation). The operator cannot lock the WebUI out: the compiled policy
 * carries the WebUI permit as a quick rule before every user rule, and a candidate that would drop the confirmed permit
 * while the WebUI listens is refused here.
 */
final readonly class ApplyChanges {
	/**
	 * @param ?Closure(DOMDocument): SavedCandidate $compile
	 * @param ?Closure(): void $afterApply forwarding and other followers of a new generation
	 */
	public function __construct(private ConfigurationStore $store, private PolicyActivation $firewall,
		private ?Closure $compile = null, private ?Closure $afterApply = null) {}

	/** @return array{changed: bool, sha: ?string, error: ?string} */
	public function status(): array {
		$status = $this->firewall->status();
		$error = null;
		if ($status['configured_sha256'] === null) {
			try {
				$this->candidate($this->store->document());
			} catch (InvalidArgumentException | DomainException | RuntimeException $failure) {
				$error = $failure->getMessage();
			}
		}
		return ['changed' => $status['configured_sha256'] === null || $status['configured_sha256'] !== $status['active_sha256'],
			'sha' => $status['configured_sha256'], 'error' => $error];
	}

	/** @param Closure(DOMDocument): void $authorize */
	public function apply(string $sha, Closure $authorize): array {
		$this->firewall->apply($sha, static function (DOMDocument $doc, SavedCandidate $next, ?SavedCandidate $prior) use ($authorize): void {
			$authorize($doc);
			self::requireManagement($next, $prior);
		});
		$warning = null;
		try {
			($this->afterApply ?? static function (): void {})();
		} catch (Throwable $failure) {
			$warning = $failure->getMessage();
		}
		// A package whose registration is missing keeps its saved block rules; say so, so that nobody assumes they were lifted.
		try {
			$missing = PackageHook::unregistered($this->store->document());
		} catch (InvalidArgumentException | DomainException | RuntimeException) {
			$missing = [];
		}
		if ($missing !== []) {
			$warning = ($warning === null ? '' : $warning . ' ') . sprintf('The firewall hook of the package %s is enabled but the package is not registered; its saved block rules stay in force. Reinstall the package or turn its firewall hook off.', implode(', ', $missing));
		}
		return ['message' => 'The changes have been applied successfully.' . ($warning === null ? '' : ' ' . $warning)] + $this->status();
	}

	/** Never replace a policy that passes the WebUI with one that does not, while the WebUI is still configured. */
	public static function requireManagement(SavedCandidate $next, ?SavedCandidate $prior): void {
		if (($prior?->management !== null) && $next->management === null) {
			throw new DomainException('These changes would remove the WebUI access rule. Apply them from the console.');
		}
	}

	private function candidate(DOMDocument $doc): SavedCandidate {
		return ($this->compile ?? static fn(DOMDocument $d): SavedCandidate => SavedCandidate::fromDocument($d))($doc);
	}
}
