/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {settingsForm} from '../shared/settings-form.js';

export async function advancedResolver(content, api, signal, permissions, facts, saved) {
	const [values, registry] = await Promise.all([api.request('/api/v1/services/dns/advanced', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const descriptor = registry.operations.saveResolverOptions;
	const cache = {
		cache_min_ttl: 'Minimum cache TTL (seconds)', cache_max_ttl: 'Maximum cache TTL (seconds)',
		msgcachesize: 'Message cache size (MiB)', infra_host_ttl: 'Infrastructure host cache lifetime (seconds)',
		infra_cache_numhosts: 'Infrastructure hosts to cache',
	};
	const handling = {
		incoming_num_tcp: 'Incoming TCP buffers per thread', outgoing_num_tcp: 'Outgoing TCP buffers per thread',
		num_queries_per_thread: 'Queries per thread', jostle_timeout: 'Jostle timeout (ms)',
		unwanted_reply_threshold: 'Unwanted reply threshold', log_verbosity: 'Log Level',
	};
	const tuning = {...cache, ...handling};
	if (descriptor) {
		settingsForm(content, {operation: 'saveResolverOptions', descriptor, values, title: 'Advanced settings', submit: 'Save advanced settings',
			sections: [{title:'Access Lists', fields:['disable_auto_added_access_control']}, {
				title: 'Privacy', fields: ['hideidentity','hideversion']}, {
				title: 'Cache', fields: ['prefetch','dnsrecordcache', ...Object.keys(cache)]},
				{title: 'DNSSEC', fields: ['prefetchkey','dnssecstripped','aggressivensec'],
					help: 'These settings apply when DNSSEC Support is enabled in General Settings.'}, {
					title: 'Query handling', fields: Object.keys(handling)}], alwaysSubmit: [
					'prefetchkey','dnssecstripped','aggressivensec','disable_auto_added_access_control', ...Object.keys(tuning)], api, signal,
					saved});
	} else {
		content.append(facts([['Hide identity', values.hideidentity], ['Hide version', values.hideversion],
			['Prefetch DNS Key Support', values.prefetchkey], ['Harden DNSSEC Data', values.dnssecstripped],
			['Aggressive NSEC', values.aggressivensec], ['Disable auto-added access control',values.disable_auto_added_access_control],
			['Prefetch frequently queried records', values.prefetch], ['Serve expired cache records', values.dnsrecordcache]]
			.map(([label, enabled]) => [label, enabled ? 'Enabled' : 'Disabled'])));
		content.append(facts(Object.entries(tuning).map(([key, label]) => [label, String(values[key])])));
	}
}
