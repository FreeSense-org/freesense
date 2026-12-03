<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Update;

/**
 * The channels the update system offers on this machine and the version it runs. The `test` channel is offered on Development
 * builds only. The update capability can narrow the offer further (a channel that would downgrade the running system).
 */
final readonly class UpdateChannelCatalog {
	public const string VERSION_FILE = '/etc/version';
	private const int MAX_VERSION_BYTES = 64;

	/** @param list<UpdateChannel> $offered */
	public function __construct(private array $offered, private ?string $versionFile = self::VERSION_FILE) {}

	public static function standard(): self {
		return self::forBuild((new self([]))->version());
	}

	/** Every channel on a Development build; `test` is left out of any other build. */
	public static function forBuild(?string $version, ?string $versionFile = self::VERSION_FILE): self {
		return new self(array_values(array_filter(UpdateChannel::cases(),
			static fn(UpdateChannel $channel): bool => $channel !== UpdateChannel::Test || UpdateChannel::developmentBuild($version))), $versionFile);
	}

	public function offers(UpdateChannel $channel): bool {
		return in_array($channel, $this->offered, true);
	}

	/** @return list<array{value:string,label:string}> */
	public function choices(): array {
		return array_map(static fn(UpdateChannel $channel): array => ['value' => $channel->value, 'label' => $channel->label()], $this->offered);
	}

	/** The installed version, or null when the version file is missing, unreadable or not a plain version line. */
	public function version(): ?string {
		if ($this->versionFile === null || !is_file($this->versionFile) || is_link($this->versionFile)) {
			return null;
		}
		$text = @file_get_contents($this->versionFile, false, null, 0, self::MAX_VERSION_BYTES + 1);
		if ($text === false || strlen($text) > self::MAX_VERSION_BYTES) {
			return null;
		}
		$line = trim($text);
		return preg_match('/\A[0-9A-Za-z][0-9A-Za-z._+-]{0,63}\z/D', $line) === 1 ? $line : null;
	}

	/** @return array<string,mixed> the read model: what this system runs and what it can follow */
	public function model(UpdateSettings $settings): array {
		return ['choices' => $this->choices(), 'version' => $this->version(), 'channelLabel' => $settings->policy->channel->label(),
			'warning' => $settings->policy->channel->warning(),
			'warnings' => array_filter(array_column(array_map(static fn(UpdateChannel $c): array => [$c->value, $c->warning()], $this->offered), 1, 0))];
	}
}
