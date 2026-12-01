import './style.css'

const searchInput = document.querySelector('#activity-search')
const activityRows = [...document.querySelectorAll('[data-activity-row]')]
const emptyState = document.querySelector('#activity-empty')
const decisionButtons = [...document.querySelectorAll('[data-decision]')]
const acceptButton = document.querySelector('[data-decision="accepted"]')
const auditBody = document.querySelector('#audit-body')

searchInput?.addEventListener('input', (event) => {
  const query = event.target.value.trim().toLowerCase()
  let visibleCount = 0

  activityRows.forEach((row) => {
    const isVisible = row.textContent.toLowerCase().includes(query)
    row.hidden = !isVisible
    if (isVisible) visibleCount += 1
  })

  emptyState.hidden = visibleCount > 0
})

decisionButtons.forEach((button) => {
  button.addEventListener('click', () => {
    const decision = button.dataset.decision
    const accepted = decision === 'accepted'

    decisionButtons.forEach((item) => {
      item.disabled = true
    })
    acceptButton.lastChild.textContent = accepted ? ' Accepted' : ' Resolved'

    const row = document.createElement('tr')
    row.className = 'text-xs transition hover:bg-[#fafbfa]'
    row.innerHTML = `
      <td class="whitespace-nowrap px-6 py-3 font-mono text-[10px] text-[#87928c]">Today · ${new Date().toLocaleTimeString([], { hour12: false })}</td>
      <td class="px-4 py-3 font-medium text-[#3b4c42]">Alex Morgan</td>
      <td class="px-4 py-3 text-[#66746c]">${accepted ? 'Accepted' : 'Blocked'} access request</td>
      <td class="px-4 py-3 font-mono text-[10px] text-[#66746c]">req_8A93C</td>
      <td class="px-6 py-3 text-right"><span class="inline-flex rounded-full px-2.5 py-1 text-[10px] font-semibold ${accepted ? 'bg-[#eaf5ee] text-[#32724f]' : 'bg-[#fbecea] text-[#a84c40]'}">${accepted ? 'Accepted' : 'Blocked'}</span></td>
    `
    auditBody.prepend(row)
  }, { once: true })
})
