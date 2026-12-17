// Keep the most recently reached section active, even between visible headings.
// The TOC remains ordinary anchor links without JavaScript.
(() => {
    const toc = document.getElementById('page-content-toc')
    const content = document.querySelector('.docs-content')
    if (!toc || !content) return

    const entries = [...toc.querySelectorAll('a[href^="#"]')]
        .map(link => ({ link, heading: document.getElementById(decodeURIComponent(link.hash.slice(1))) }))
        .filter(({ heading }) => heading && content.contains(heading))
    if (!entries.length) return

    let active = null
    let frame = null
    function update() {
        frame = null
        const visible = entries.filter(({ heading }) => heading.getClientRects().length)
        if (!visible.length) return

        // Use the same reading position as native fragment navigation.
        const offset = parseFloat(getComputedStyle(visible[0].heading).scrollMarginTop) + 1
        const root = document.scrollingElement
        const atEnd = root.scrollTop > 0 && root.scrollHeight - root.clientHeight - root.scrollTop <= 2
        let current = visible[0]
        for (const entry of visible) {
            if (!atEnd && entry.heading.getBoundingClientRect().top > offset) break
            current = entry
        }

        if (active === current) return
        active?.link.classList.remove('active')
        active?.link.removeAttribute('aria-current')
        current.link.classList.add('active')
        current.link.setAttribute('aria-current', 'location')
        active = current
    }

    function schedule() {
        if (frame === null) frame = requestAnimationFrame(update)
    }

    window.addEventListener('scroll', schedule, { passive: true })
    window.addEventListener('resize', schedule)
    window.addEventListener('pageshow', schedule)
    // Expanding code or loading images can move the section boundaries.
    if (window.ResizeObserver) new ResizeObserver(schedule).observe(content)
    schedule()
})()
