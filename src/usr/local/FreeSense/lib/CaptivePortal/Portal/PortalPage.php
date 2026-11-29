<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Portal;

/**
 * The pages a client sees. A stored custom page is text with the 1.2 placeholders (`$NAME$` and `#NAME#`); every value put
 * into it is HTML escaped and nothing in it is ever executed. The default pages work without scripts.
 */
final class PortalPage {
	private const string STYLE = 'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,sans-serif;'
		. 'background:#14181f center/cover no-repeat;color:#1d232c}main{box-sizing:border-box;width:min(22rem,92vw);margin:1.5rem;padding:2rem 1.5rem;'
		. 'background:#f7f7f7;border-radius:.5rem;text-align:center}img{max-width:70%;max-height:8rem}h1{font-size:1.3rem}label{display:block;text-align:left;'
		. 'margin:.75rem 0 .25rem;font-size:.9rem}input[type=text],input[type=password]{box-sizing:border-box;width:100%;min-height:2.75rem;padding:0 .5rem;'
		. 'font-size:1rem;border:1px solid #8a939f;border-radius:.25rem}button{width:100%;min-height:2.75rem;margin-top:1rem;font-size:1rem;font-weight:600;'
		. 'color:#fff;background:#b8381d;border:0;border-radius:.25rem}label.terms{display:flex;gap:.5rem;align-items:flex-start}textarea{box-sizing:border-box;'
		. 'width:100%;height:8rem;font-size:.85rem}p.error{color:#a11212}a{color:#1d4ed8;overflow-wrap:anywhere}fieldset{border:1px solid #cbd0d7;margin:1rem 0 0}';

	public static function escape(string $value): string {
		return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8');
	}

	/** @param array<string,string> $values placeholder name => plain value */
	public static function substitute(string $template, array $values): string {
		$replace = [];
		foreach ($values as $name => $value) {
			$replace["\$$name\$"] = self::escape($value);
			$replace["#$name#"] = self::escape($value);
		}
		return strtr($template, $replace);
	}

	private static function shell(string $body, ?string $logo, ?string $background): string {
		$style = self::STYLE . ($background === null ? '' : "body{background-image:url('/$background')}");
		return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
			. "<title>Captive Portal</title><style>$style</style></head><body><main>"
			. ($logo === null ? '' : '<img src="/' . self::escape($logo) . '" alt="">') . $body . '</main></body></html>';
	}

	/**
	 * @param array{action:string,redirect:string,message:string,voucher:string,credentials:bool,vouchers:bool,second:bool,terms:string} $form
	 */
	public static function login(array $form, ?string $logo = null, ?string $background = null): string {
		$e = self::escape(...);
		$body = '<h1>Sign in to the network</h1>';
		if ($form['message'] !== '') $body .= '<p class="error" role="alert">' . $e($form['message']) . '</p>';
		$body .= '<form method="post" action="' . $e($form['action']) . '"><input type="hidden" name="redirurl" value="' . $e($form['redirect']) . '">';
		$field = static fn(string $name, string $label, string $type, string $value = ''): string => "<label for=\"$name\">$label</label>"
			. "<input type=\"$type\" id=\"$name\" name=\"$name\" value=\"" . $e($value) . '" autocomplete="off" autocapitalize="none" spellcheck="false">';
		if ($form['credentials']) {
			$body .= $field('auth_user', 'User name', 'text') . $field('auth_pass', 'Password', 'password');
		}
		if ($form['second']) {
			$body .= '<fieldset><legend>Second sign-in</legend>' . $field('auth_user2', 'User name', 'text') . $field('auth_pass2', 'Password', 'password') . '</fieldset>';
		}
		if ($form['vouchers']) $body .= $field('auth_voucher', 'Voucher code', 'text', $form['voucher']);
		if ($form['terms'] !== '') {
			$body .= '<label for="terms">Terms and Conditions</label><textarea id="terms" readonly>' . $e($form['terms']) . '</textarea>'
				. '<label class="terms"><input type="checkbox" name="terms" value="1" required> I accept the terms and conditions</label>';
		}
		$body .= '<button type="submit" name="accept" value="Login">Login</button></form>';
		return self::shell($body, $logo, $background);
	}

	public static function error(string $message, string $action, ?string $logo = null, ?string $background = null): string {
		return self::shell('<h1>Access refused</h1><p class="error" role="alert">' . self::escape($message) . '</p><p><a href="'
			. self::escape($action) . '">Back to the sign-in page</a></p>', $logo, $background);
	}

	/** Connected: the page after sign-in (logout window) and for a signed-in client that opens the portal again. */
	public static function connected(string $action, string $sessionId, string $redirect, string $message = '', ?string $logo = null, ?string $background = null): string {
		$e = self::escape(...);
		$body = '<h1>The portal session is connected.</h1>';
		if ($message !== '') $body .= '<p>' . $e($message) . '</p>';
		if ($redirect !== '') $body .= '<p>Proceed to: <a href="' . $e($redirect) . '" target="_blank" rel="noopener noreferrer">' . $e($redirect) . '</a></p>';
		$body .= '<p>Keep this page to disconnect later.</p><form method="post" action="' . $e($action) . '"><input type="hidden" name="logout_id" value="'
			. $e($sessionId) . '"><button type="submit" name="logout" value="Disconnect">Disconnect</button></form>';
		return self::shell($body, $logo, $background);
	}
}
