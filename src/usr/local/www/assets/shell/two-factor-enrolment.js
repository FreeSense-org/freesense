/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The pieces of two-factor enrolment shared by the sign-in step and Account > Security: the QR code with the manual
// secret, and the recovery codes that are shown once. Nothing here is stored or sent anywhere.
import {button, el} from '../shared/ui.js';
import {qrSvg} from '../shared/qr-code.js';
import {message} from '../shared/language.js';

export const CLOCK_WARNING = 'The firewall clock is not synchronized. Codes are only accepted when its time matches your phone; check Status > NTP.';

export function clockWarning() {
	const line = el('p', message(CLOCK_WARNING));
	line.dataset.clockWarning = '';
	line.setAttribute('role', 'alert');
	return line;
}

function copyButton(label, text) {
	const control = button(message(label), async () => {
		try {
			await navigator.clipboard.writeText(text);
			control.textContent = message('Copied');
		} catch {
			control.textContent = message('Select the text and copy it');
		}
	});
	return control;
}

export function enrolmentBlock({secret, uri, clockSynchronised}) {
	const block = el('div');
	block.dataset.twoFactorEnrolment = '';
	if (clockSynchronised === false) block.append(clockWarning());
	block.append(el('p', message('Scan the QR code with your authenticator app, or type the key. Then enter the code the app shows.')));
	const figure = el('div');
	figure.dataset.twoFactorQr = '';
	figure.append(qrSvg(uri, message('QR code for the authenticator app')));
	const manual = el('div');
	manual.dataset.twoFactorKey = '';
	const key = el('code', secret.replace(/(.{4})(?=.)/g, '$1 '));
	manual.append(el('span', message('Key')), key, copyButton('Copy key', secret));
	block.append(figure, manual);
	return block;
}

export function recoveryBlock(codes) {
	const block = el('div');
	block.dataset.twoFactorRecovery = '';
	block.append(el('p', message('Save these recovery codes now. Each one signs you in once without your phone. They are not shown again.')));
	const list = el('ul');
	for (const code of codes) {
		const item = el('li');
		item.append(el('code', code));
		list.append(item);
	}
	block.append(list, copyButton('Copy codes', codes.join('\n')));
	return block;
}
