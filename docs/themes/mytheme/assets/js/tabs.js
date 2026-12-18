import Tab from "bootstrap/js/src/tab.js"

for (const element of document.querySelectorAll('.content-tabs')) {
    const triggers = element.querySelectorAll(':scope > [role="tablist"] [data-bs-toggle="tab"]')
    if (!triggers.length || element.matches(':focus-within')) continue
    for (const trigger of triggers) {
        Tab.getOrCreateInstance(trigger)
        // Bootstrap selects tabs with preventScroll; reveal keyboard focus
        // inside a horizontally overflowing tab bar.
        trigger.addEventListener('focus', () => {
            const bar = trigger.closest('[role="tablist"]')
            if (bar.scrollWidth > bar.clientWidth) {
                trigger.scrollIntoView({ block: 'nearest', inline: 'nearest' })
            }
        })
    }
    element.classList.add('is-enhanced')
}
