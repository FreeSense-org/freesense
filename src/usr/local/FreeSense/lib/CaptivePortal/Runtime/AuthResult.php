<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Runtime;

/** The most significant answer of a zone's authentication servers (1.2 captiveportal_authenticate_user()). */
final readonly class AuthResult {
	/**
	 * @param ?bool $accepted null: no server could answer
	 * @param string $method `radius`, `ldap`, `Local Auth`, `none` or `voucher`
	 * @param array{session_timeout?:int,idle_timeout?:int,interim_interval?:int,reply_message?:string,class?:list<string>,
	 *        session_terminate_time?:int,bw_up?:int,bw_down?:int,maxbytes?:int,url_redirection?:string} $attributes
	 */
	public function __construct(public ?bool $accepted, public string $method, public string $status, public string $message = '',
		public array $attributes = [], public string $username = '') {}
}
