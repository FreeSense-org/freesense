<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
/* Single front controller. Only allowlisted assets live in the public document root. */
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\FormError;
use FreeSense\Http\ManagementRouter;
use FreeSense\Http\FormInput;

require dirname(__DIR__) . '/autoload.php';
if (PHP_SAPI === 'cli' && ($argv ?? []) === [__FILE__, '--request-limit']) {
	// The set of installed package commands can change while the listener is running.
	echo FormInput::LISTENER_LIMIT, "\n";
	return;
}
set_error_handler(static function (int $level, string $message): bool {
	if (!(error_reporting() & $level)) {
		return false;
	}
	throw new RuntimeException('Management I/O failed.');
}, E_WARNING | E_NOTICE);
try {
	$port = getenv('FREESENSE_LIVE_PORT');
	$router = new ManagementRouter(dirname(__DIR__, 2), getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense',
		getenv('FREESENSE_WEB_ORIGIN') ?: '', getenv('FREESENSE_LIVE_DIR') ?: '',
		$port === false ? 8765 : (filter_var($port, FILTER_VALIDATE_INT) ?: 0));
	$response = $router->dispatch($_SERVER);
} catch (FormError $error) {
	$response = $error->response();
} catch (Throwable $error) {
	// The caller learns nothing; the system log gets the type and place, never the message, which could echo input.
	syslog(LOG_ERR, 'WebUI request failed: ' . get_class($error) . ' at ' . $error->getFile() . ':' . $error->getLine());
	$response = ManagementResponse::error(503, 'unavailable', 'The management service is unavailable.');
}
$response->send(isset($router) ? $router->socketOrigin() : null);
