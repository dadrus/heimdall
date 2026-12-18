class LinkableContentArea extends HTMLElement {
    connectedCallback() {
        const headlines = Array.from(this.querySelectorAll('h1,h2,h3,h4'))
        const pageTitle = this.closest('.docs-main')?.querySelector('.docs-intro h1[id]')
        if (pageTitle) headlines.unshift(pageTitle)

        for (const headline of headlines) {
            if (headline.hasAttribute('id')) {
                const l = link(`#${encodeURIComponent(headline.id)}`)
                headline.insertAdjacentElement('beforeend', l)
            }
        }
    }
}

customElements.define('linkable-headline-area', LinkableContentArea)


function link(href) {
    const a = document.createElement('a')
    a.setAttribute('href', href)
    a.classList.add('reference-link')
    a.textContent = '#'
    a.setAttribute('aria-label', 'Link to this section')
    return a
}