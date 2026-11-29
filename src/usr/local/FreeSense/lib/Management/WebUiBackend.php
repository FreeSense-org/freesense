<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

use FreeSense\Http\FormInput;
use RuntimeException;

/**
 * The full WebUI behind the LAN listener: the one front controller on a loopback port, reached only through nginx.
 * nginx checks the client network, the Host authority and the Origin, then presents the loopback authority to the
 * router. The router still authenticates every protected route from its bearer credential.
 */
final class WebUiBackend {
	public const int PORT = 8089;
	/** The only unauthenticated API route. The sign-in service answers it; nginx gives it a small body limit. */
	public const string LOGIN_PATH = '/api/v1/auth/login';
	private const string ROOT_BLOCK = "        location / {\n";

	/** Arguments of the PHP built-in server, the same limits as freesense-web. */
	public static function arguments(string $prefix = '/usr/local'): array {
		return ['-d', 'post_max_size=' . FormInput::LISTENER_LIMIT, '-d', 'enable_post_data_reading=0',
			'-S', '127.0.0.1:' . self::PORT, '-t', $prefix . '/www', $prefix . '/FreeSense/web/index.php'];
	}

	/** Parallel requests, so one slow upload cannot block the sign-in page. */
	public static function environment(): array {
		return ['PATH' => '/bin:/usr/bin:/usr/local/bin', 'LC_ALL' => 'C', 'PHP_CLI_SERVER_WORKERS' => '4'];
	}

	/**
	 * Whether the listening TCP sockets show only the given processes (the server and its workers) on the loopback
	 * port, and at least one of them.
	 * @param list<array<string,mixed>> $sockets inet and inet6 rows from NetworkFacts::sockets()
	 * @param list<int> $pids
	 */
	public static function ownsLoopback(array $sockets, array $pids): bool {
		$mine = false;
		foreach ($sockets as $socket) {
			if ($socket['listening'] !== true || !str_starts_with($socket['proto'], 'tcp') || $socket['local']['port'] !== self::PORT) {
				continue;
			}
			if (!in_array($socket['pid'], $pids, true) || $socket['proto'] !== 'tcp4' || $socket['local']['address'] !== '127.0.0.1') {
				return false;
			}
			$mine = true;
		}
		return $mine;
	}

	/** Replace the status-only root location of the paired listener with proxying to the front controller. */
	public static function rewrite(string $config, ListenerEndpoint $endpoint): string {
		$start = strpos($config, self::ROOT_BLOCK);
		$end = $start === false ? false : strpos($config, "\n        }\n", $start);
		$anchor = '    upstream freesense_live {';
		if ($start === false || $end === false || substr_count($config, self::ROOT_BLOCK) !== 1 || substr_count($config, $anchor) !== 1) {
			throw new RuntimeException('The native HTTPS template changed.');
		}
		$config = substr($config, 0, $start) . self::locations() . substr($config, $end + strlen("\n        }\n"));
		$hosts = [$endpoint->address . ':' . $endpoint->port];
		if ($endpoint->port === 443) {
			$hosts[] = $endpoint->address;
		}
		$origins = implode(' ', array_map(static fn (string $host): string => "\"https://$host\" \"http://127.0.0.1:" . self::PORT . "\";", $hosts));
		return str_replace($anchor, "    map \$http_origin \$webui_origin { default \"\"; $origins }\n" . $anchor, $config);
	}

	private static function locations(): string {
		$port = self::PORT;
		$limit = FormInput::LISTENER_LIMIT;
		// Never spool a response to disk: the worker cannot reach the private control directory, so a body larger than the
		// in-memory buffers (32 KiB) used to be cut off. Responses stream straight through instead.
		$proxy = <<<NGINX
		            if (\$live_host = 0) { return 403; }
		            proxy_http_version 1.1;
		            proxy_pass http://127.0.0.1:$port;
		            proxy_pass_request_headers off;
		            proxy_set_header Host 127.0.0.1:$port;
		            proxy_set_header Connection close;
		            proxy_set_header Authorization \$http_authorization;
		            proxy_set_header Origin \$webui_origin;
		            proxy_set_header Content-Type \$http_content_type;
		            proxy_set_header X-FreeSense-Command \$http_x_freesense_command;
		            proxy_set_header X-FreeSense-Peer \$remote_addr;
		            proxy_set_header User-Agent \$http_user_agent;
		            proxy_hide_header X-Powered-By;
		            proxy_redirect off;
		            proxy_read_timeout 120s;
		            proxy_buffering off;
		            proxy_max_temp_file_size 0;
		NGINX;
		return "        location = " . self::LOGIN_PATH . " {\n            limit_except POST { deny all; }\n            client_max_body_size 4k;\n"
			. $proxy . "\n        }\n"
			. "        location / {\n            limit_except GET POST PUT { deny all; }\n            client_max_body_size $limit;\n"
			. $proxy . "\n        }\n";
	}
}
