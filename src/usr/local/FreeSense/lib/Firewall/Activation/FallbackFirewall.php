<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Activation;

use Closure;
use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use FreeSense\Management\ManagementSources;
use FreeSense\Management\WebUiSettings;
use FreeSense\Network\Interfaces\ApplianceTopology;
use FreeSense\System\Admin\AdminAccessConfig;
use FreeSense\System\CommandOutput;
use RuntimeException;
use Throwable;

/**
 * The last resort when neither the confirmed generation nor the saved configuration loads at boot: block everything except
 * loopback and management (WebUI and Secure Shell) from the LAN, so PF is never off or empty. The loaded state is recorded;
 * the activation engine may replace exactly that state (and a cold filter) with a checked candidate.
 */
final readonly class FallbackFirewall {
	private const string MARKER = 'firewall-fallback.json';

	/**
	 * @param ?Closure(string): void $load loads the rule text and enables PF
	 * @param ?Closure(): array $inspect the native fingerprint
	 */
	public function __construct(private string $directory, private ?Closure $load = null, private ?Closure $inspect = null) {}

	/**
	 * Pure: the fallback rules for the saved management interface (the LAN, or the only interface). A single-interface appliance
	 * passes its allowed networks only (ManagementSources). Without a usable interface only loopback passes.
	 */
	public static function rules(?DOMDocument $doc, bool $ownTraffic = false): string {
		$text = "block drop log all\npass quick on lo0 all\n"
			// Nothing can be forwarded while everything inbound is blocked.
			. ($ownTraffic ? "pass out quick from (self) to any keep state label \"fs:fallback-self\"\n" : '');
		if ($doc === null) {
			return $text;
		}
		try {
			$topology = ApplianceTopology::of($doc);
			$interface = $topology->management($doc);
			if (trim($interface->field('ipaddr') ?? '') === 'dhcp') {
				$to = "({$interface->device})";
				$network = "({$interface->device}:network)";
			} else {
				[$to] = $interface->configuredStaticIpv4();
				$network = $interface->configuredIpv4Network();
			}
			$from = $topology->single ? ManagementSources::of($doc) : [$network];
			$ports = [WebUiSettings::resolve($doc, static fn(): ?string => null)->port, (int)AdminAccessConfig::stored($doc)['sshport']];
		} catch (Throwable) {
			return $text;
		}
		foreach (array_unique($ports) as $port) {
			foreach ($from as $source) {
				$text .= "pass in quick on {$interface->device} inet proto tcp from $source to $to port = $port keep state label \"fs:fallback\"\n";
			}
		}
		return $text;
	}

	/** @param bool $closed loopback only: no interface name can be trusted to pass management */
	public function activate(ConfigurationStore $store, bool $ownTraffic = false, bool $closed = false): void {
		try {
			$doc = $store->document();
		} catch (Throwable) {
			$doc = null;
		}
		$this->forget();
		($this->load ?? self::native(...))(self::rules($closed ? null : $doc, $ownTraffic));
		$native = ($this->inspect ?? static fn(): array => (new FsFilterRuntime())->inspect())();
		PrivateFile::replace($this->directory . '/' . self::MARKER, json_encode(['native' => $native], JSON_THROW_ON_ERROR));
	}

	/** Whether the given native state is exactly the recorded fallback. */
	public function matches(array $native): bool {
		$marker = $this->marker();
		return $marker !== null && count($marker) === count($native) && FsFilterFingerprint::same($native, $marker);
	}

	public function recorded(): bool {
		return $this->marker() !== null;
	}

	public function forget(): void {
		$file = $this->directory . '/' . self::MARKER;
		if (is_file($file) && !unlink($file)) {
			throw new RuntimeException('The fallback firewall record could not be removed.');
		}
	}

	private function marker(): ?array {
		$file = $this->directory . '/' . self::MARKER;
		clearstatcache(true, $file);
		if (!is_file($file) || is_link($file)) {
			return null;
		}
		$data = json_decode((string)file_get_contents($file, length: 65536), true, 8);
		return is_array($data) && is_array($data['native'] ?? null) ? $data['native'] : null;
	}

	private static function native(string $rules): void {
		$file = tempnam(sys_get_temp_dir(), 'fs-fallback-');
		if ($file === false || file_put_contents($file, $rules) !== strlen($rules)) {
			throw new RuntimeException('The fallback rules could not be written.');
		}
		try {
			// Replaces every filter and translation rule of whatever was loaded before.
			if (CommandOutput::read(['/sbin/pfctl', '-q', '-f', $file], 4096)->exitCode !== 0) {
				throw new RuntimeException('The fallback rules were refused.');
			}
			CommandOutput::read(['/sbin/pfctl', '-q', '-e'], 4096);
		} finally {
			unlink($file);
		}
	}
}
