<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Management;

use FreeSense\Auth\LanManagement;
use FreeSense\Live\StatusWebSocket;
use RuntimeException;

/** Route trusted TLS metadata to the fixed CGI and the separate WebSocket worker. */
final class HttpsConfiguration {
	public const string CGI = '/usr/local/libexec/freesense-management-cgi';
	private const string TICKET = '/api/v1/status/live-ticket';

	public static function render(LanManagement|ListenerEndpoint $endpoint, ServerCertificate $tls, string $run): string {
		if (!hash_equals($tls->fingerprint, $endpoint->fingerprint)) {
			throw new RuntimeException('The saved management certificate fingerprint differs from the local identity.');
		}
		// The workers run as www: the folders they spool larger request bodies into cannot sit inside the root-only control folder.
		$private = $run . '/control';
		// The pinned header, for the webConfigurator listener. Server level: no location of it adds headers of its own.
		$hsts = $endpoint instanceof ListenerEndpoint && $endpoint->webui && $endpoint->hsts
			? "\n        add_header Strict-Transport-Security \"max-age=31536000\";" : '';
		$path = StatusWebSocket::PATH;
		$ticket = self::TICKET;
		$cgi = self::CGI;
		$withPort = $endpoint->address . ':' . $endpoint->port;
		$hosts = [$withPort];
		if ($endpoint->port === 443) {
			$hosts[] = $endpoint->address;
		}
		$authority = implode(' ', array_map(static fn (string $host): string => "\"$host\" 1;", $hosts));
		$origin = implode(' ', array_map(static fn (string $host): string => "\"https://$host\" 1;", $hosts));
		$fastcgi = <<<CGI
		fastcgi_pass unix:$run/fastcgi.sock;
		            fastcgi_pass_request_headers off;
		            fastcgi_param SCRIPT_FILENAME $cgi;
		            fastcgi_param HTTPS on;
		            fastcgi_param SERVER_ADDR {$endpoint->address};
		            fastcgi_param SERVER_PORT {$endpoint->port};
		            fastcgi_param REMOTE_ADDR \$remote_addr;
		            fastcgi_param REQUEST_METHOD \$request_method;
		            fastcgi_param REQUEST_URI \$request_uri;
		            fastcgi_param HTTP_HOST \$http_host;
		            fastcgi_param HTTP_ORIGIN \$http_origin;
		            fastcgi_param HTTP_AUTHORIZATION \$http_authorization;
		CGI;
		$config = <<<NGINX
		user www www;
		worker_processes 1;
		daemon off;
		pid $private/native.pid;
		error_log /dev/null crit;
		events { worker_connections 128; }
		http {
		    access_log off;
		    server_tokens off;
		    client_body_temp_path $run/http-body;
		    fastcgi_temp_path $run/http-response;
		    proxy_temp_path $run/http-proxy;
		    client_max_body_size 1;
		    fastcgi_buffering off;
		    map \$http_host \$live_host { default 0; $authority }
		    map \$http_origin \$live_origin { default 0; $origin }
		    upstream freesense_live { server unix:$run/live.sock; }
		    server {
		        listen $withPort ssl;
		        server_name {$endpoint->address};{$hsts}
		        ssl_protocols TLSv1.2 TLSv1.3;
		        ssl_certificate {$tls->certificate};
		        ssl_certificate_key {$tls->key};
		        allow {$endpoint->client};
		        deny all;
		        location / {
		            if (\$request_method !~ ^(GET|HEAD)$) { return 405; }
		            fastcgi_pass_request_body off;
		            $fastcgi
		        }
		        location = $ticket {
		            if (\$request_uri != "$ticket") { return 400; }
		            if (\$request_method != POST) { return 405; }
		            client_max_body_size 64;
		            fastcgi_pass_request_body on;
		            fastcgi_param CONTENT_TYPE \$http_content_type;
		            fastcgi_param CONTENT_LENGTH \$content_length;
		            fastcgi_param HTTP_X_FREESENSE_COMMAND \$http_x_freesense_command;
		            $fastcgi
		        }
		        location = $path {
		            if (\$request_uri != "$path") { return 400; }
		            if (\$request_method != GET) { return 405; }
		            if (\$http_content_length != '') { return 400; }
		            if (\$http_transfer_encoding != '') { return 400; }
		            if (\$live_host = 0) { return 403; }
		            if (\$live_origin = 0) { return 403; }
		            if (!-f $run/live.instance) { return 503; }
		            proxy_http_version 1.1;
		            proxy_pass_request_headers off;
		            proxy_pass_request_body off;
		            proxy_set_header Host \$http_host;
		            proxy_set_header Origin \$http_origin;
		            proxy_set_header Upgrade \$http_upgrade;
		            proxy_set_header Connection \$http_connection;
		            proxy_set_header Sec-WebSocket-Key \$http_sec_websocket_key;
		            proxy_set_header Sec-WebSocket-Version \$http_sec_websocket_version;
		            proxy_set_header Sec-WebSocket-Protocol \$http_sec_websocket_protocol;
		            proxy_set_header X-FreeSense-Live-Peer \$remote_addr;
		            proxy_buffering off;
		            proxy_read_timeout 15s;
		            proxy_pass http://freesense_live;
		        }
		    }
		}

		NGINX;
		return $endpoint instanceof ListenerEndpoint && $endpoint->webui ? WebUiBackend::rewrite($config, $endpoint) : $config;
	}
}
