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
// const app = document.querySelector('#app')

// app.innerHTML = `
//   <main class="dashboard">
//     <header class="page-header">
//       <div>
//         <p class="eyebrow">Security monitoring</p>
//         <h1>Signal To Action</h1>
//         <p class="subtitle">Review events collected and normalized by the scanner.</p>
//       </div>
//       <div class="toolbar">
//         <label for="stream-select">Event stream</label>
//         <select id="stream-select">
//           <option value="correlated">Correlated network events</option>
//           <option value="native">Auth and audit events</option>
//         </select>
//         <button id="refresh-button" type="button">Refresh</button>
//       </div>
//     </header>

//     <section class="summary" aria-label="Stream status">
//       <div class="summary-card">
//         <span class="summary-label">Events loaded</span>
//         <strong id="event-count">0</strong>
//       </div>
//       <p id="status" role="status">Connecting to backend…</p>
//     </section>

//     <section class="events-panel" aria-labelledby="events-title">
//       <div class="panel-heading">
//         <div>
//           <h2 id="events-title">Latest events</h2>
//           <p>Showing up to 100 newest records.</p>
//         </div>
//       </div>
//       <div class="table-wrap">
//         <table>
//           <thead id="event-head"></thead>
//           <tbody id="event-rows"></tbody>
//         </table>
//       </div>
//     </section>
//   </main>
// `

// const streamSelect = document.querySelector('#stream-select')
// const refreshButton = document.querySelector('#refresh-button')
// const countElement = document.querySelector('#event-count')
// const statusElement = document.querySelector('#status')
// const headElement = document.querySelector('#event-head')
// const rowsElement = document.querySelector('#event-rows')

// const fieldsByStream = {
//   correlated: [
//     ['time_utc', 'Time (UTC)'],
//     ['sources', 'Sources'],
//     ['suricata_signature', 'Alert'],
//     ['suricata_severity', 'Severity'],
//     ['src_ip', 'Source IP'],
//     ['dst_ip', 'Destination IP'],
//     ['dst_port', 'Destination port'],
//     ['protocol', 'Protocol'],
//   ],
//   native: [
//     ['time_utc', 'Time (UTC)'],
//     ['source', 'Source'],
//     ['action', 'Action'],
//     ['result', 'Result'],
//     ['user', 'User'],
//     ['source_ip', 'Source IP'],
//     ['process', 'Process'],
//     ['line', 'Original log line'],
//   ],
// }

// function formatValue(value) {
//   if (value === null || value === undefined || value === '') return '—'
//   if (Array.isArray(value)) return value.join(', ')
//   if (typeof value === 'object') return JSON.stringify(value)
//   return String(value)
// }

// function renderEvents(stream, events) {
//   const fields = fieldsByStream[stream]
//   const headerRow = document.createElement('tr')
//   for (const [, label] of fields) {
//     const heading = document.createElement('th')
//     heading.scope = 'col'
//     heading.textContent = label
//     headerRow.append(heading)
//   }
//   headElement.replaceChildren(headerRow)

//   if (events.length === 0) {
//     const row = document.createElement('tr')
//     const cell = document.createElement('td')
//     cell.colSpan = fields.length
//     cell.className = 'empty-state'
//     cell.textContent = 'No events found. Start the scanner or wait for new logs.'
//     row.append(cell)
//     rowsElement.replaceChildren(row)
//     return
//   }

//   // API returns oldest-to-newest records --> So reverse it
//   const rows = [...events].reverse().map((event) => {
//     const row = document.createElement('tr')
//     for (const [field] of fields) {
//       const cell = document.createElement('td')
//       cell.textContent = formatValue(event[field])
//       row.append(cell)
//     }
//     return row
//   })
//   rowsElement.replaceChildren(...rows)
// }

// async function loadEvents() {
//   const stream = streamSelect.value
//   refreshButton.disabled = true
//   statusElement.textContent = 'Loading events…'

//   try {
//     const response = await fetch(`/api/events?stream=${encodeURIComponent(stream)}&limit=100`)
//     if (!response.ok) {
//       const body = await response.json().catch(() => ({}))
//       throw new Error(body.detail || `Backend returned HTTP ${response.status}`)
//     }

//     const result = await response.json()
//     renderEvents(stream, result.events)
//     countElement.textContent = String(result.events.length)
//     statusElement.textContent = `Updated ${new Date().toLocaleTimeString()}`
//   } catch (error) {
//     statusElement.textContent = `Could not load events: ${error.message}`
//   } finally {
//     refreshButton.disabled = false
//   }
// }

// refreshButton.addEventListener('click', loadEvents)
// streamSelect.addEventListener('change', loadEvents)
// loadEvents()
// window.setInterval(loadEvents, 5000)
