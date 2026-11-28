/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// System > REST API > Guide. Static help: how to connect, what a key may do, the answers to expect, and where to look when a call fails.
import {message} from '../shared/language.js';
import {accordion, el, panel} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';

function section(title, ...nodes) {
	const box = panel(message(title), true);
	box.append(...nodes);
	return box;
}

const paragraph = text => el('p', message(text));

export async function render(ctx) {
	const origin = location.origin;
	const example = el('pre', 'curl -H "Authorization: Bearer fsk_<id>_<secret>" ' + origin + '/api/v1/session');
	const codes = table([message('Status'), message('Meaning')], [
		['401', message('No valid key, or the session ended. Send the key as a bearer token.')],
		['403', message('The key is valid, but its owner or its scopes do not allow this, or the address is not in the allowed networks.')],
		['404', message('No such endpoint, or the management API is off.')],
		['409', message('The data changed since you read it. Read it again and resubmit with the new revision.')],
		['422', message('A value was refused. The answer names the field.')],
	]);
	const panels = [
		section('Connect', paragraph('Every request goes to the WebUI address, under /api/v1/, over HTTPS. Send the key in the Authorization header as a bearer token.'), example),
		section(
			'Keys and scopes',
			paragraph(
			'A key acts as its local user and gets exactly that user\'s privileges; a limited key gets fewer. The user needs the REST API access privilege.'),
			paragraph('Create keys under My API Keys. A key is shown once, when it is created. Read-only keys cannot change anything.')),
		section('Answers', codes),
		section('Changes and logs', paragraph('Writes send the revision they were read with, so two editors cannot overwrite each other. Changes appear in Configuration History.'),
			paragraph('Settings decides which networks may call the API and what the request log keeps.')),
	];
	ctx.target.append(accordion('rest-api-guide', panels));
}
