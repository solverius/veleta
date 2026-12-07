<script lang="ts">
	import { onDestroy } from 'svelte'
	import type { App } from '../types'

	interface Props {
		/** The deployed app's value (`app.value`). */
		value: Partial<App> | undefined
		workspace: string | undefined
	}

	let { value, workspace }: Props = $props()

	const ATTR = 'data-wm-app-style'
	let themeEl: HTMLStyleElement | undefined
	let cssEl: HTMLStyleElement | undefined

	function setStyle(el: HTMLStyleElement | undefined, kind: string, css: string) {
		if (!css) {
			el?.remove()
			return undefined
		}
		if (!el) {
			el = document.createElement('style')
			el.setAttribute(ATTR, kind)
			document.head.appendChild(el)
		}
		el.textContent = css
		return el
	}

	// Saved global CSS: value.css = { [item]: { [className]: { style?, class? } } },
	// each className rule is emitted as `.className { style }`.
	function buildGlobalCss(css: App['css']): string {
		let out = ''
		for (const rules of Object.values(css ?? {})) {
			for (const [name, prop] of Object.entries(rules ?? {})) {
				if (prop?.style && /^[A-Za-z_][\w-]*$/.test(name)) {
					out += `.${name} { ${prop.style} }\n`
				}
			}
		}
		return out
	}

	$effect(() => {
		cssEl = setStyle(cssEl, 'css', buildGlobalCss(value?.css))
	})

	$effect(() => {
		const theme = value?.theme
		const ws = workspace
		let cancelled = false
		if (!theme) {
			themeEl = setStyle(themeEl, 'theme', '')
			return
		}
		// Lazy: the public app routes must not statically load the generated client
		// (`assertLeanPublicAppRoutes` in vite.config.js fails the build), and themeUtils does.
		import('./componentsPanel/themeUtils')
			.then(({ resolveTheme }) => resolveTheme(theme, ws))
			.then((css) => {
				if (!cancelled) themeEl = setStyle(themeEl, 'theme', css ?? '')
			})
			.catch((e) => console.error('Could not load the app theme', e))
		return () => {
			cancelled = true
		}
	})

	onDestroy(() => {
		themeEl?.remove()
		cssEl?.remove()
	})
</script>
