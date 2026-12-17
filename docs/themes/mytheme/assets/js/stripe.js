function initializeStripe(element) {
    const viewport = element.querySelector(':scope > .stripe-viewport')
    const track = viewport?.querySelector(':scope > .stripe-track')
    const items = track?.querySelector(':scope > .stripe-items')
    const pause = element.querySelector(':scope > .stripe-pause')
    if (!items || !pause || !window.ResizeObserver || !window.matchMedia) return

    const motion = window.matchMedia('(prefers-reduced-motion: reduce)')
    let copy

    function makeCopy() {
        const duplicate = items.cloneNode(true)
        duplicate.classList.add('stripe-copy')
        duplicate.setAttribute('aria-hidden', 'true')
        duplicate.removeAttribute('id')
        duplicate.querySelectorAll('[id]').forEach(node => node.removeAttribute('id'))
        // The originals remain the only keyboard and assistive-technology targets.
        duplicate.querySelectorAll('a[href]').forEach(link => link.setAttribute('tabindex', '-1'))
        // A link in the visible copy still works with a pointer.
        duplicate.addEventListener('pointerdown', event => {
            if (event.target.closest('a[href]')) event.preventDefault()
        })
        duplicate.addEventListener('focusin', () => viewport.focus({ preventScroll: true }))
        return duplicate
    }

    function refresh() {
        const distance = items.getBoundingClientRect().width
        const moving = !motion.matches && distance > viewport.clientWidth + 1
        if (moving) {
            element.style.setProperty('--stripe-distance', distance + 'px')
            const configuredSpeed = Number(getComputedStyle(element).getPropertyValue('--stripe-speed'))
            const speed = Number.isFinite(configuredSpeed) && configuredSpeed > 0 ? configuredSpeed : 30
            element.style.setProperty('--stripe-duration', (distance / speed) + 's')
            if (!copy) {
                copy = makeCopy()
                track.append(copy)
                if (!viewport.classList.contains('is-keyboard-focused')) viewport.scrollLeft = 0
            }
        } else if (copy) {
            copy.remove()
            copy = undefined
        }
        element.classList.toggle('is-moving', moving)
        pause.hidden = !moving
    }

    pause.addEventListener('click', () => {
        const paused = element.classList.toggle('is-paused')
        pause.setAttribute('aria-pressed', String(paused))
    })

    // Keep the track still for keyboard navigation until focus leaves it.
    // Pointer focus only pauses the animation, without moving the links.
    viewport.addEventListener('focusin', event => {
        if (event.target.matches(':focus-visible')) viewport.classList.add('is-keyboard-focused')
    })
    viewport.addEventListener('keydown', event => {
        if (['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) {
            viewport.classList.add('is-keyboard-focused')
        }
    })
    viewport.addEventListener('focusout', event => {
        if (viewport.contains(event.relatedTarget)) return
        if (copy) viewport.scrollLeft = 0
        viewport.classList.remove('is-keyboard-focused')
    })

    // Focus may already be inside the native scroll area on a slow load.
    if (viewport.matches(':focus-within')) viewport.classList.add('is-keyboard-focused')

    const observer = new ResizeObserver(refresh)
    observer.observe(viewport)
    observer.observe(items)
    motion.addEventListener?.('change', refresh)
    refresh()
}

for (const stripe of document.querySelectorAll('.content-stripe')) initializeStripe(stripe)
