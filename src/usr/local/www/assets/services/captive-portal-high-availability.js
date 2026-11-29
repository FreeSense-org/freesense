/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Services > Captive Portal > High Availability (1.2 services_captiveportal_hasync.php): backward synchronization from a
// secondary to the primary node. The settings are saved; live session synchronization is not available yet.
import {message as t} from '../shared/language.js';
import {settingsForm} from '../shared/settings-form.js';
import {banner, showWhen} from '../shared/ui.js';
import {loadZone} from './captive-portal-common.js';

const PAGE = '/services/captive-portal/high-availability';

export async function render(ctx) {
	const loaded = await loadZone(ctx, PAGE);
	if (!loaded) return;
	const {data, operations, done} = loaded;
	const {target: content, api, signal} = ctx;
	content.append(banner(t('Connected users and vouchers are not synchronized between nodes yet; these settings are kept for it.'), undefined, 'warn'));
	const descriptor = operations.saveCaptivePortalHa;
	if (!descriptor) return;
	const fields = {...descriptor.fields,
		enablebackwardsync: {...descriptor.fields.enablebackwardsync, help: 'Send connected users and voucher use of this secondary node back to the primary.'},
		backwardsyncpassword: {...descriptor.fields.backwardsyncpassword, help: data.passwordSet ? 'Leave empty to keep the stored password.' : 'Required when enabled.'}};
	settingsForm(content, {operation: 'saveCaptivePortalHa', descriptor: {...descriptor, fields}, values: {...data.values, revision: data.revision},
		title: t('Secondary to Primary node synchronization'), submit: t('Save'), api, signal, saved: done, hidden: {zone: () => data.zone},
		alwaysSubmit: ['backwardsyncpassword', 'backwardsyncpassword_confirm'],
		sections: [{title: t('Backward sync'), icon: 'sync',
			fields: ['enablebackwardsync', 'backwardsyncip', 'backwardsyncuser', 'backwardsyncpassword', 'backwardsyncpassword_confirm']}]});
	showWhen(content.querySelector('form'), ['backwardsyncip', 'backwardsyncuser', 'backwardsyncpassword', 'backwardsyncpassword_confirm'],
		values => values.enablebackwardsync === true);
}
