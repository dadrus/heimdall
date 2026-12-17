import Carousel from "bootstrap/js/src/carousel.js"

for (const element of document.querySelectorAll('.content-carousel')) {
    const inner = element.querySelector(':scope > .carousel-inner')
    // Keep an already focused or scrolled native fallback usable if the
    // bundle arrives late, rather than resetting the reader to a random slide.
    if (!inner || element.matches(':focus-within') || inner.scrollLeft) continue
    const slides = [...inner.querySelectorAll(':scope > .carousel-item')]
    if (!slides.length) continue

    const indicators = [...element.querySelectorAll(':scope > .carousel-navigation [data-bs-slide-to]')]
    const start = element.classList.contains('random-start')
        ? Math.floor(Math.random() * slides.length) : 0

    slides.forEach((slide, index) => slide.classList.toggle('active', index === start))
    indicators.forEach((indicator, index) => {
        indicator.classList.toggle('active', index === start)
        if (index === start) indicator.setAttribute('aria-current', 'true')
        else indicator.removeAttribute('aria-current')
    })

    Carousel.getOrCreateInstance(element, { interval: false })
    element.classList.add('is-enhanced')
    inner.removeAttribute('tabindex')
}
