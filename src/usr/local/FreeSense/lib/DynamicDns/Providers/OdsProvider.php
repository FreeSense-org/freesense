<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns\Providers;

use Closure;
use FreeSense\DynamicDns\Provider;
use FreeSense\DynamicDns\ProviderSession;
use FreeSense\DynamicDns\UpdateRequest;
use FreeSense\DynamicDns\UpdateResult;

/** ODS.org speaks its own line protocol on port 7070 (unencrypted, as in 1.2). */
final readonly class OdsProvider implements Provider {
	/** @param ?Closure(?string):mixed $connect returns a read/write stream or false */
	public function __construct(private ?Closure $connect = null) {}

	public function update(UpdateRequest $r, ProviderSession $session): UpdateResult {
		foreach ([$r->username, $r->password, $r->host] as $value) {
			if (preg_match('/\s/', $value) === 1) throw new ProviderError('ODS.org credentials and host name cannot contain spaces.');
		}
		$source = $session->route->source;
		$stream = $this->connect !== null ? ($this->connect)($source) : @stream_socket_client('tcp://ods.org:7070', $code, $text, 30,
			STREAM_CLIENT_CONNECT, stream_context_create($source === null ? [] : ['socket' => ['bindto' => (str_contains($source, ':')
				? "[$source]" : $source) . ':0']]));
		if ($stream === false) throw new ProviderError('Could not connect to ODS.org.');
		try {
			if ($this->connect === null) stream_set_timeout($stream, 30);
			$done = false;
			for ($lines = 0; $lines < 50 && ($line = fgets($stream, 4096)) !== false; $lines++) {
				$code = substr(trim($line), 0, 3);
				$session->note('ODS ' . $code);
				$reply = match ($code) {
					'100' => "LOGIN {$r->username} {$r->password}\n",
					'225' => "DELRR {$r->host} A\n",
					'901' => "ADDRR {$r->host} A {$r->address}\n",
					'795' => "QUIT\n",
					default => null,
				};
				if ($code === '795') $done = true;
				if ($reply !== null) fwrite($stream, $reply);
				if ($done) break;
			}
			return $done ? UpdateResult::success() : UpdateResult::failure('ODS.org did not confirm the update.');
		} finally {
			fclose($stream);
		}
	}
}
