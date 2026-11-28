<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Ppp;

/**
 * One mpd5 configuration or secrets file under construction. Every operator value goes through quote(): mpd reads one
 * command per line, so a control character would start a new command and `$` starts a variable (pinned get_mpd_str()).
 */
final class MpdScript {
	private string $text = '';

	public static function quote(?string $text): string {
		if ($text === null || $text === '') {
			return '""';
		}
		$text = (string)preg_replace('/[\x00-\x1f\x7f]/', '', $text);
		return '"' . str_replace(['\\', '"', '$'], ['\\\\', '\"', '\$'], $text) . '"';
	}

	/** A label line such as `startup:` (column 0). */
	public function label(string $name): self {
		$this->text .= $name . ":\n";
		return $this;
	}

	/** An indented command; the caller quotes operator text with quote(). */
	public function command(string $line): self {
		$this->text .= "\t" . $line . "\n";
		return $this;
	}

	public function blank(): self {
		$this->text .= "\n";
		return $this;
	}

	public function raw(string $line): self {
		$this->text .= $line . "\n";
		return $this;
	}

	public function text(): string {
		return $this->text;
	}
}
