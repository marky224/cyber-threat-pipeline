// Evidence 40 pins Vite 5, whose open advisories are fixed only in Vite 6, so package.json
// overrides it. Evidence's build then needs both lists below. The client side keeps only the
// "svelte" condition its Svelte plugin sets and loses Vite's defaults, which breaks
// @evidence-dev/universal-sql; the server side keeps the defaults and loses "svelte", which
// breaks bits-ui. This extends the config Evidence generates on every run; the npm scripts
// pass it with --config, relative to .evidence/template/.
import { defaultClientConditions, defaultServerConditions, mergeConfig } from 'vite';
import evidence from './.evidence/template/vite.config.js';

export default mergeConfig(evidence, {
	resolve: { conditions: ['svelte', ...defaultClientConditions] },
	ssr: { resolve: { conditions: ['svelte', ...defaultServerConditions] } }
});
