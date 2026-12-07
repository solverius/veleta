<script lang="ts">
	import { onDestroy } from 'svelte'
	import type { App } from '../types'

	interface Props {
		/** The deployed app's value (`app.value`). */
		value: Partial<App> | undefined
		workspace: string | undefined
	}

	let { value, workspace }: Props = $props()

	// Only the theme is injected: the per-component-type global CSS (`value.css`) is already
	// merged by each component through `initCss`, keyed by component type, not by class name.
	const ATTR = 'data-wm-app-style'
	let themeEl: HTMLStyleElement | undefined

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
	})
</script>
