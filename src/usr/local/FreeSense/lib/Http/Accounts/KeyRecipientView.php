<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Accounts;

use FreeSense\Http\ManagementResponse;
use DOMDocument;
use DomainException;
use FreeSense\Auth\{ApiIdentity,KeyRecipients,PersonalKeyIssuer};

final class KeyRecipientView {
	public static function read(DOMDocument $doc,ApiIdentity $actor,array $query): ManagementResponse {
		try {
			if (isset($query['uid'])) {
				$data = (new PersonalKeyIssuer($doc,$actor,(int)$query['uid']))->draft();
				$data['form'] = $data['limited'] && !$data['choices'] ? null : (new CreatePersonalKeyForm(true))->schema($doc,$actor,$data);
			} else {
				$data = (new KeyRecipients($doc,$actor))->search($query['search'] ?? '',time());
			}
			return new ManagementResponse(200,['data'=>$data]);
		} catch (DomainException) {
			return ManagementResponse::error(404,'not_found','The selected key owner is unavailable.');
		}
	}
}
