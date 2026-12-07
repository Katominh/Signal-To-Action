import './style.css'

// Constants and state
const EVENT_LIMIT = 100
let activityEvents = []
let selectedEvent = null
let isLoading = false

// Activity ids
const activityCount = document.querySelector('#activity-count')
const activityList = document.querySelector('#activity-list')
const searchInput = document.querySelector('#activity-search')
const activityStatus = document.querySelector('#activity-status')
const emptyState = document.querySelector('#activity-empty')

// Review ids (NEED TO BE COMPLETE)
const reviewContent = document.querySelector('#review-content')
const reviewSource = document.querySelector('#review-source')
const reviewTime = document.querySelector('#review-time')
const reviewTitle = document.querySelector('#review-title')
const reviewSummary = document.querySelector('#review-summary')
const reviewFields = document.querySelector('#review-fields')
const reviewRaw = document.querySelector('#review-raw')
const reviewActions = document.querySelector('#review-actions')

// Audit ids (NEED TO BE COMPLETE)
const auditBody = document.querySelector('#audit-body')
const auditStatus = document.querySelector('#audit-status')


// ============================================================
// Render Live Activity
// ============================================================
function renderActivity() {
	// Filter events based on search query 
	const query = searchInput.value.trim().toLowerCase()
	const visibleEvents = activityEvents.filter((event) => {
		return eventTitle(event).toLowerCase().includes(query)
	})

	activityList.replaceChildren()
	activityCount.textContent = `${activityEvents.length} events`
	emptyState.hidden = visibleEvents.length > 0
	if (activityEvents.length === 0)
		emptyState.textContent = 'No JSON activity events are available yet.'
	else
		emptyState.textContent = 'No activity matches your search.'

	// Create a button for each visible event
	for (const event of visibleEvents) {
		const button = document.createElement('button')
		const isSelected = (selectedEvent === event)
		button.type = 'button'
		button.className = `group flex w-full gap-3 rounded-xl px-3 py-3.5 text-left transition hover:bg-[#f6f8f7] ${isSelected ? 'bg-[#f1f6f3]' : ''}`

		const marker = document.createElement('span')
		const priorityColors = {
			critical: 'bg-red-600',
			high: 'bg-orange-500',
			medium: 'bg-yellow-500',
			low: 'bg-green-500'
		}

		const priority = String(event.priority || 'low').toLowerCase()

		marker.className = `mt-1.5 size-2 shrink-0 rounded-full ${priorityColors[priority] || 'bg-gray-400'}`
		marker.title = `Priority: ${priority}`

		const content = document.createElement('span')
		content.className = 'min-w-0 flex-1'

		const titleLine = document.createElement('span')
		titleLine.className = 'mb-1 flex items-center justify-between gap-2'

		const title = document.createElement('span')
		title.className = 'truncate text-[13px] font-semibold text-[#26372e]'
		title.textContent = eventTitle(event)

		const time = document.createElement('span')
		time.className = 'shrink-0 font-mono text-[10px] text-[#929b96]'
		time.textContent = formatTime(eventTime(event))

		const summary = document.createElement('span')
		summary.className = 'block truncate text-xs leading-5 text-[#748078]'
		summary.textContent = eventSummary(event)

		titleLine.append(title, time)
		content.append(titleLine, summary)
		button.append(marker, content)
		// WE SHOULD ADD A LISTENER TO THE BUTTON
		button.addEventListener('click', () => selectEvent(event))
		activityList.append(button)
	}
}


// ============================================================
// Event selection and rendering
// ============================================================
function selectEvent(event) {
	selectedEvent = event
	reviewSource.textContent = streamName(event.stream)
	reviewTime.textContent = formatTime(eventTime(event))
	reviewTitle.textContent = eventTitle(event)
	reviewSummary.textContent = eventSummary(event)
	reviewFields.replaceChildren()

	const fieldLabels = {
		src_ip: 'SOURCE IP',
		source_ip: 'SOURCE IP',
		dst_ip: 'DESTINATION IP',
		src_port: 'SOURCE PORT',
		dst_port: 'DESTINATION PORT',
		protocol: 'PROTOCOL',
		source: 'LOG SOURCE',
		action: 'ACTION',
		result: 'RESULT',
		user: 'USER',
		process: 'PROCESS',
		suricata_severity: 'SEVERITY',
		zeek_service: 'SERVICE',
		score: 'THREAT SCORE',
		priority: 'PRIORITY',
		reason: 'TRIAGE REASON',
		is_critical: 'CRITICAL ALERT'
	}

	for (const [field, label] of Object.entries(fieldLabels)) {
		if (event[field] === undefined || event[field] === null || event[field] === '')
			continue

		const wrapper = document.createElement('div')
		const term = document.createElement('dt')
		const value = document.createElement('dd')
		term.textContent = label
		value.textContent = displayValue(event[field])
		wrapper.append(term, value)
		reviewFields.append(wrapper)
	}

	reviewRaw.textContent = JSON.stringify(event, null, 2)
	reviewContent.hidden = false
	reviewActions.hidden = false
	renderActivity()
}


// ============================================================
// Audit helper functions
// ============================================================
function auditActivity(event) {
	return event.suricata_signature || event.action || event.record_type || 'Security event'
}

function auditTarget(event) {
	return event.src_ip || event.source_ip || event.user || event.dst_ip || '—'
}

function auditResult(event) {
	return event.result || (event.suricata_severity ? `Severity ${event.suricata_severity}` : 'Recorded')
}


// ============================================================
// Render Audit events
// ============================================================
function renderAudit(events) {
	auditBody.replaceChildren()

	if (events.length === 0) {
		const row = document.createElement('tr')
		const cell = document.createElement('td')
		cell.colSpan = 5
		cell.className = 'px-6 py-6 text-center text-xs text-[#89948e]'
		cell.textContent = 'No audit events are available yet.'
		row.append(cell)
		auditBody.append(row)
		return
	}

	for (const event of events) {
		const row = document.createElement('tr')
		row.className = 'audit-row cursor-pointer'
		row.tabIndex = 0
		row.setAttribute('role', 'button')
		row.setAttribute('aria-label', `Review ${auditActivity(event)}`)

		const values = [
		formatTime(eventTime(event)),
		`${streamName(event.stream)}${event.source ? ` ; ${event.source}` : ''}`,
		auditActivity(event),
		auditTarget(event),
		auditResult(event),
		]

		for (const value of values) {
		const cell = document.createElement('td')
		cell.textContent = value
		row.append(cell)
		}

		row.addEventListener('click', () => selectEvent(event))
		row.addEventListener('keydown', (keyboardEvent) => {
		if (keyboardEvent.key === 'Enter' || keyboardEvent.key === ' ') {
			keyboardEvent.preventDefault()
			selectEvent(event)
		}
	})
	auditBody.append(row)
	}
}


// ============================================================
// Fetching events from backend
// ============================================================
/**
 * Fetches recent events from the selected API stream.
 */
async function fetchEvents(streamName) {
    const response = await fetch(`/api/events?stream=${encodeURIComponent(streamName)}&limit=${EVENT_LIMIT}`)

    if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        throw new Error(body.detail || `Backend returned HTTP ${response.status}`)
    }

    const result = await response.json()
    return result.events.map((event) => ({ ...event, stream: streamName }))
}

async function loadEvents() {
    if (isLoading)
        return

    isLoading = true
    activityStatus.textContent = 'Loading live activity…'
    auditStatus.textContent = 'Loading JSON and native audit streams…'

    const [correlatedResult, nativeResult, triagedResult] = await Promise.allSettled([
        fetchEvents('correlated'),
        fetchEvents('native'),
        fetchEvents('triaged')
    ])
    isLoading = false

    const errors = []
    const correlatedEvents = correlatedResult.status === 'fulfilled' ? correlatedResult.value : []
    const nativeEvents = nativeResult.status === 'fulfilled' ? nativeResult.value : []
    const triagedEvents = triagedResult.status === 'fulfilled' ? triagedResult.value : []

    if (correlatedResult.status === 'rejected')
        errors.push(`JSON stream: ${correlatedResult.reason.message}`)

    if (nativeResult.status === 'rejected')
        errors.push(`Native stream: ${nativeResult.reason.message}`)

    if (triagedResult.status === 'rejected')
        errors.push(`Triaged stream: ${triagedResult.reason.message}`)

    // Order triaged events by descending time for Live Activity
    activityEvents = [...triagedEvents].sort((first, second) => {
        return eventTimestamp(second) - eventTimestamp(first)
    })

    // Keep correlated and native events in the Audit Log
    const auditEvents = [...correlatedEvents, ...nativeEvents].sort((first, second) => {
        return eventTimestamp(second) - eventTimestamp(first)
    })

    renderActivity()
    renderAudit(auditEvents)

    // Preserve the selected event when data refreshes
    if (selectedEvent) {
        const refreshedEvent = [...activityEvents, ...auditEvents].find((event) => (
            event.stream === selectedEvent.stream &&
            eventTime(event) === eventTime(selectedEvent) &&
            auditActivity(event) === auditActivity(selectedEvent)
        ))

        if (refreshedEvent)
            selectEvent(refreshedEvent)
        else {
            selectedEvent = null
            reviewContent.hidden = true
            reviewActions.hidden = true
            reviewSource.textContent = ''
            reviewTime.textContent = ''
            renderActivity()
        }
    }

    if (errors.length > 0) {
        activityStatus.textContent = errors.join(' · ')
        auditStatus.textContent = errors.join(' · ')
    } else {
        activityStatus.textContent = `Live activity updated ${new Date().toLocaleTimeString()}`
        auditStatus.textContent = `Showing ${correlatedEvents.length} JSON and ${nativeEvents.length} native events · Updated ${new Date().toLocaleTimeString()}`
    }
}



// ============================================================
// Format helper functions
// ============================================================
function displayValue(value) {
	// Show values for text display
	if (value === undefined || value === null || value === '') 
		return '—'

	if (Array.isArray(value))
		return value.join(', ')

	if (typeof value === 'object')
		return JSON.stringify(value)

	return String(value)
}

function eventTime(event) {
	return event.time_utc || 'Time unavailable'
}

function eventTimestamp(event) {
	// Convert event time to a timestamp for sorting
  	const timestamp = Date.parse(event.time_utc || '')
	if (Number.isNaN(timestamp))
		return 0
	return timestamp
}

function eventTitle(event) {
  return event.suricata_signature || event.action || event.record_type || 'Security event'
}

function eventSummary(event) {
	// Provide a summary of the event activity list in 1 str
	const sourceIp = event.src_ip || event.source_ip
	const destIp = event.dst_ip
	let networkSummary = ''
	if (sourceIp)
		networkSummary = `Source IP: ${sourceIp}`
	if (destIp)
		networkSummary += ` --> Destination IP: ${destIp}`

	const nativeSummary = []
	if (event.user)
		nativeSummary.push(`User: ${event.user}`)
	if (event.process)
		nativeSummary.push(`Process: ${event.process}`)

	const nativeSummaryStr = nativeSummary.join(' ; ')
  	return networkSummary || nativeSummaryStr || event.line || 'Select this event to inspect its fields.'
}

function formatTime(value) {
	if (!value || value === 'Time unavailable')
		return value

	const date = new Date(value)
	if (Number.isNaN(date.getTime()))
		return value

	return date.toLocaleString()
}

function streamName(stream) {
  	return stream === 'correlated' ? 'JSON network' : 'Native'
}


// Listen for search & load every 5s
searchInput.addEventListener('input', renderActivity)
loadEvents()
window.setInterval(loadEvents, 5000)
