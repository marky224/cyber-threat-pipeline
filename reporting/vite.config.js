// Evidence 40 pins Vite 5, whose open advisories are fixed only in Vite 6, so package.json
// overrides it. Vite 6 stopped adding its default resolve conditions when a plugin sets its
// own, and Evidence's vite-plugin-svelte 3 sets only "svelte": without this file the build
// fails to resolve Svelte packages such as bits-ui. It extends the config Evidence generates
// on every run; the npm scripts pass it with --config, relative to .evidence/template/.
import { mergeConfig } from 'vite';
import evidence from './.evidence/template/vite.config.js';

export default mergeConfig(evidence, {
	resolve: { conditions: ['svelte', 'module', 'browser', 'development|production'] },
	ssr: { resolve: { conditions: ['svelte', 'module', 'node', 'development|production'] } }
});
