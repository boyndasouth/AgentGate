// GET /api/sandbox/wake  →  { ready }. The free Render broker sleeps when idle and can take over a
// minute to start, longer than one request here may run. The panel calls this until it says ready.
// A request that times out still starts the broker.
import { error, json } from '@sveltejs/kit';
import { broker } from '$lib/server/broker';
import { sandboxEnabled } from '$lib/server/sandbox';
import type { RequestHandler } from './$types';

export const GET: RequestHandler = async () => {
	if (!sandboxEnabled()) error(404, 'the sandbox is not enabled on this deployment');
	const r = await broker('/health', { auth: 'none', timeoutMs: 10_000 });
	return json({ ready: r.ok }, { headers: { 'cache-control': 'no-store' } });
};
