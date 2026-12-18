// Shared entry point: Bootstrap behavior is independent of document search.
import Modal from "bootstrap/js/src/modal.js"
import Offcanvas from "bootstrap/js/src/offcanvas.js"
import "./doc-version-select.js"
import "./linkable-headline-area.js"
import "./code-blocks.js"
import "./docs-menu-scroll.js"
import "./page-toc-scroll.js"
import "./doc-search.js"
import "./carousel.js"
import "./stripe.js"
import "./tabs.js"
import "./theme-switcher.js"

// Only replace the native navigation after both existing offcanvas menus
// have been initialized. A blocked or failed bundle leaves native links usable.
for (const menu of document.querySelectorAll('#docsMenuContent, #mainMenuContent')) {
    Offcanvas.getOrCreateInstance(menu)
}
// Do not take away the menu (or keyboard focus) if the user started browsing
// it before the bundle finished loading.
if (!document.querySelector('.native-navigation[open], .native-navigation :focus')) {
    document.documentElement.classList.add('navigation-enhanced')
}

// Use the same Bootstrap dialog as the search buttons; no extra modal state.
document.addEventListener('keydown', event => {
    if (event.key.toLowerCase() !== 'k' || (!event.ctrlKey && !event.metaKey)
        || event.altKey || event.shiftKey) return

    const dialog = document.getElementById('docSearch')
    if (!dialog?.hasAttribute("data-ready")) return

    event.preventDefault()
    if (dialog.classList.contains('show')) return

    const previousFocus = document.activeElement
    dialog.addEventListener('hidden.bs.modal', () => {
        if (previousFocus?.isConnected) previousFocus.focus()
    }, { once: true })
    Modal.getOrCreateInstance(dialog).show()
})
