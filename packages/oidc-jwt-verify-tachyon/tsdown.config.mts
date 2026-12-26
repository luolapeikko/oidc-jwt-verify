import {defineConfig} from 'tsdown';

export default defineConfig({
	deps: {
		dts: {
			neverBundle: ['jsonwebtoken', 'ms'],
		},
	},
});
