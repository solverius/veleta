<script lang="ts">
	import { customIcon } from './store'

	interface Props {
		height?: string
		width?: string
		white?: boolean
		spin?: 'slow' | 'medium' | 'fast' | 'veryfast' | undefined
		class?: string
		size?: number
	}

	let {
		height: heightProp = '24px',
		width: widthProp = '24px',
		white = false,
		spin = undefined,
		class: classNames = '',
		size = undefined
	}: Props = $props()

	let width = $derived(size ? `${size}px` : widthProp)
	let height = $derived(size ? `${size}px` : heightProp)
</script>

{#if customIcon.white || customIcon.normal}
	{#if white}
		<img src={customIcon.white} alt="Veleta icon" {width} {height} class={classNames} />
	{:else}
		<img src={customIcon.normal} alt="Veleta icon" {width} {height} class={classNames} />
	{/if}
{:else}
	<svg
		class={classNames}
		class:animate-[spin_2s_linear_infinite]={spin === 'veryfast'}
		class:animate-[spin_5s_linear_infinite]={spin === 'fast'}
		class:animate-[spin_15s_linear_infinite]={spin === 'medium'}
		class:animate-[spin_50s_linear_infinite]={spin === 'slow'}
		version="1.1"
		id="Calque_1"
		xmlns="http://www.w3.org/2000/svg"
		xmlns:xlink="http://www.w3.org/1999/xlink"
		x="0px"
		y="0px"
		{width}
		{height}
		viewBox="-11.636 -11.636 279.273 279.273"
		style="enable-background:new 0 0 256 256;"
		xml:space="preserve"
	>
		<g>
			<path d="M128 120 L128 20 Q196 36 212 104 Z" fill={white ? '#e2e8f0' : '#0ea5e9'} />
			<path d="M136 128 L236 128 Q220 196 152 212 Z" fill={white ? '#ffffff' : '#6366f1'} />
			<path d="M128 136 L128 236 Q60 220 44 152 Z" fill={white ? '#e2e8f0' : '#0ea5e9'} />
			<path d="M120 128 L20 128 Q36 60 104 44 Z" fill={white ? '#ffffff' : '#6366f1'} />
			<circle cx="128" cy="128" r="16" fill={white ? '#ffffff' : '#0f172a'} />
			<circle cx="128" cy="128" r="7" fill={white ? '#0f172a' : '#e2e8f0'} />
		</g>
	</svg>
{/if}
