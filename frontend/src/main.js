
import './style.css'

// Constants and state
const EVENT_LIMIT = 100
let activityEvents = []
let selectedEvent = null
let isLoading = false

// Activity IDs
const activityCount = document.querySelector('#activity-count')
const activityList = document.querySelector('#activity-list')
const searchInput = document.querySelector('#activity-search')
const activityStatus = document.querySelector('#activity-status')
const emptyState = document.querySelector('#activity-empty')

// Review IDs
const reviewContent = document.querySelector('#review-content')
const reviewSource = document.querySelector('#review-source')
const reviewTime = document.querySelector('#review-time')
const reviewTitle = document.querySelector('#review-title')
const reviewSummary = document.querySelector('#review-summary')
const reviewFields = document.querySelector('#review-fields')
const reviewRaw = document.querySelector('#review-raw')
const reviewActions = document.querySelector('#review-actions')

// Audit IDs
const auditBody = document.querySelector('#audit-body')
const auditStatus = document.querySelector('#audit-status')

// Critical Alerts IDs
const criticalCount = document.querySelector('#critical-count')
const criticalStatus = document.querySelector('#critical-status')
const criticalList = document.querySelector('#critical-list')
const criticalEmpty = document.querySelector('#critical-empty')

// Blocked IPs IDs
const blockedCount = document.querySelector('#blocked-count')
const blockedStatus = document.querySelector('#blocked-status')
const blockedList = document.querySelector('#blocked-list')
const blockedEmpty = document.querySelector('#blocked-empty')


// ============================================================
// Render Live Activity
// ============================================================
function renderActivity() {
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
        const isSelected = selectedEvent === event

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

        button.addEventListener('click', () => selectEvent(event))
        activityList.append(button)
    }
}


// ============================================================
// Event selection and Review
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
// Render Audit Log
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
            auditResult(event)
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
// Render Critical Alerts
// ============================================================
function renderCritical(events) {
    criticalList.replaceChildren()
    criticalCount.textContent = `${events.length} alerts`
    criticalEmpty.hidden = events.length > 0

    for (const event of events) {
        const button = document.createElement('button')
        button.type = 'button'
        button.className = 'flex w-full items-center justify-between gap-4 rounded-xl border border-red-100 bg-red-50 px-4 py-3 text-left transition hover:bg-red-100'

        const content = document.createElement('div')
        content.className = 'min-w-0'

        const title = document.createElement('p')
        title.className = 'text-sm font-semibold text-red-800'
        title.textContent = eventTitle(event)

        const details = document.createElement('p')
        details.className = 'mt-1 text-xs text-[#748078]'
        details.textContent = `Source: ${event.src_ip || event.source_ip || 'Unknown'} · Score: ${event.score ?? 'N/A'} · ${formatTime(eventTime(event))}`

        content.append(title, details)

        const priority = document.createElement('span')
        priority.className = 'shrink-0 rounded-full bg-red-100 px-2 py-1 text-[10px] font-semibold uppercase text-red-700'
        priority.textContent = event.priority || 'critical'

        button.append(content, priority)
        button.addEventListener('click', () => selectEvent(event))

        criticalList.append(button)
    }
}


// ============================================================
// Analyst Actions
// ============================================================

/**
 * Send analyst actions to the backend.
 */
async function sendAction(endpoint, payload) {
    const response = await fetch(`/api/${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
    })

    const result = await response.json().catch(() => ({}))

    if (!response.ok)
        throw new Error(result.detail || `Request failed: ${response.status}`)

    return result
}

/**
 * Block or accept the currently selected event.
 */
async function handleReviewAction(action, button) {
    if (!selectedEvent || button.disabled)
        return

    const event = selectedEvent
    let payload

    if (action === 'block') {
        const ip = event.src_ip || event.source_ip
        const port = Number(event.dst_port)
        const protocol = String(event.protocol || '').toLowerCase()

        if (
            !ip ||
            !Number.isInteger(port) ||
            port < 1 ||
            port > 65535 ||
            !['tcp', 'udp'].includes(protocol)
        ) {
            window.alert(
                'This event needs a source IP, destination port, and TCP/UDP protocol to block.'
            )
            return
        }

        if (!window.confirm(
            `Block ${ip} on ${protocol.toUpperCase()} port ${port}?`
        ))
            return

        payload = { ip, port, protocol }
    } else {
        payload = { event }
    }

    button.disabled = true

    try {
        await sendAction(action, payload)

        window.alert(
            action === 'block'
                ? 'Firewall block added.'
                : 'Alert accepted and recorded.'
        )

        await loadEvents()
    } catch (error) {
        window.alert(error.message)
    } finally {
        button.disabled = false
    }
}

// Connect the existing Block and Accept buttons.
reviewActions?.addEventListener('click', (clickEvent) => {
    const button = clickEvent.target.closest('button')

    if (!button || !reviewActions.contains(button))
        return

    const label = button.textContent.trim().toLowerCase()

    if (label === 'block' || label === 'accept')
        handleReviewAction(label, button)
})


// ============================================================
// Render Blocked IPs
// ============================================================
function renderBlockedIPs(blocks) {
    if (!blockedList)
        return

    blockedList.replaceChildren()
    blockedCount.textContent = `${blocks.length} blocks`
    blockedEmpty.hidden = blocks.length > 0

    for (const block of blocks) {
        const item = document.createElement('div')
        item.className = 'flex items-center justify-between gap-4 rounded-xl border border-gray-200 bg-gray-50 px-4 py-3'

        const content = document.createElement('div')
        content.className = 'min-w-0'

        const ip = document.createElement('p')
        ip.className = 'text-sm font-semibold text-[#26372e]'
        ip.textContent = block.ip

        const details = document.createElement('p')
        details.className = 'mt-1 text-xs text-[#748078]'
        details.textContent = `Port: ${block.port} · Protocol: ${block.protocol?.toUpperCase() || 'Unknown'}`

        content.append(ip, details)

        const expiration = document.createElement('span')
        expiration.className = 'shrink-0 text-xs text-[#748078]'
        expiration.textContent = `Expires: ${formatTime(block.expires_at)}`

        // Allow analysts to remove tracked firewall blocks.
        const unblockButton = document.createElement('button')
        unblockButton.type = 'button'
        unblockButton.className = 'rounded-lg border border-gray-300 px-3 py-1.5 text-xs font-semibold hover:bg-gray-100'
        unblockButton.textContent = 'Unblock'

        unblockButton.addEventListener('click', async () => {
            if (!window.confirm(
                `Unblock ${block.ip} on ${block.protocol.toUpperCase()} port ${block.port}?`
            ))
                return

            unblockButton.disabled = true

            try {
                await sendAction('unblock', {
                    ip: block.ip,
                    port: block.port,
                    protocol: block.protocol
                })

                await loadEvents()
            } catch (error) {
                window.alert(error.message)
                unblockButton.disabled = false
            }
        })

        const controls = document.createElement('div')
        controls.className = 'flex shrink-0 items-center gap-3'
        controls.append(expiration, unblockButton)

        item.append(content, controls)
        blockedList.append(item)
    }
}


// ============================================================
// Fetch events from FastAPI
// ============================================================
async function fetchEvents(streamName) {
    const response = await fetch(
        `/api/events?stream=${encodeURIComponent(streamName)}&limit=${EVENT_LIMIT}`
    )

    if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        throw new Error(body.detail || `Backend returned HTTP ${response.status}`)
    }

    const result = await response.json()

    return result.events.map((event) => ({
        ...event,
        stream: streamName
    }))
}


/**
 * Fetch tracked firewall blocks from Stage 3.
 */
async function fetchBlockedIPs() {
    const response = await fetch('/api/blocked-ips')

    if (!response.ok) {
        const body = await response.json().catch(() => ({}))
        throw new Error(body.detail || `Backend returned HTTP ${response.status}`)
    }

    const result = await response.json()
    return result.blocks
}


// ============================================================
// Load and refresh all event streams
// ============================================================
async function loadEvents() {
    if (isLoading)
        return

    isLoading = true
    activityStatus.textContent = 'Loading live activity…'
    auditStatus.textContent = 'Loading JSON and native audit streams…'
    criticalStatus.textContent = 'Loading critical alerts…'

    if (blockedStatus)
        blockedStatus.textContent = 'Loading tracked blocks…'

    const [
        correlatedResult,
        nativeResult,
        triagedResult,
        criticalResult,
        blockedResult
    ] = await Promise.allSettled([
        fetchEvents('correlated'),
        fetchEvents('native'),
        fetchEvents('triaged'),
        fetchEvents('critical'),
        fetchBlockedIPs()
    ])

    isLoading = false

    const errors = []

    const correlatedEvents =
        correlatedResult.status === 'fulfilled' ? correlatedResult.value : []

    const nativeEvents =
        nativeResult.status === 'fulfilled' ? nativeResult.value : []

    const triagedEvents =
        triagedResult.status === 'fulfilled' ? triagedResult.value : []

    const criticalEvents =
        criticalResult.status === 'fulfilled' ? criticalResult.value : []

    if (correlatedResult.status === 'rejected')
        errors.push(`JSON stream: ${correlatedResult.reason.message}`)

    if (nativeResult.status === 'rejected')
        errors.push(`Native stream: ${nativeResult.reason.message}`)

    if (triagedResult.status === 'rejected')
        errors.push(`Triaged stream: ${triagedResult.reason.message}`)

    if (criticalResult.status === 'rejected')
        errors.push(`Critical stream: ${criticalResult.reason.message}`)

    // Live Activity shows triaged events.
    activityEvents = [...triagedEvents].sort((first, second) => {
        return eventTimestamp(second) - eventTimestamp(first)
    })

    // Critical Alerts shows critical events.
    const sortedCriticalEvents = [...criticalEvents].sort((first, second) => {
        return eventTimestamp(second) - eventTimestamp(first)
    })

    // Audit Log shows correlated and native events.
    const auditEvents = [...correlatedEvents, ...nativeEvents].sort((first, second) => {
        return eventTimestamp(second) - eventTimestamp(first)
    })

    renderActivity()
    renderCritical(sortedCriticalEvents)
    renderAudit(auditEvents)

    // Display tracked Stage 3 blocks.
    if (blockedResult.status === 'fulfilled') {
        renderBlockedIPs(blockedResult.value)

        if (blockedStatus)
            blockedStatus.textContent =
                `Tracked blocks updated ${new Date().toLocaleTimeString()}`
    } else {
        if (blockedStatus)
            blockedStatus.textContent =
                `Unable to load tracked blocks: ${blockedResult.reason.message}`
    }

    // Preserve event selection during refresh.
    if (selectedEvent) {
        const refreshedEvent = [
            ...activityEvents,
            ...sortedCriticalEvents,
            ...auditEvents
        ].find((event) => (
            event.stream === selectedEvent.stream &&
            eventTime(event) === eventTime(selectedEvent) &&
            auditActivity(event) === auditActivity(selectedEvent)
        ))

        if (refreshedEvent) {
            selectEvent(refreshedEvent)
        } else {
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
        activityStatus.textContent =
            `Live activity updated ${new Date().toLocaleTimeString()}`

        auditStatus.textContent =
            `Showing ${correlatedEvents.length} JSON and ${nativeEvents.length} native events · Updated ${new Date().toLocaleTimeString()}`
    }

    if (criticalResult.status === 'rejected') {
        criticalStatus.textContent =
            `Unable to load critical alerts: ${criticalResult.reason.message}`
    } else {
        criticalStatus.textContent =
            `Critical alerts updated ${new Date().toLocaleTimeString()}`
    }
}


// ============================================================
// Format helper functions
// ============================================================
function displayValue(value) {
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
    const timestamp = Date.parse(event.time_utc || '')

    if (Number.isNaN(timestamp))
        return 0

    return timestamp
}


/**
 * Returns a descriptive title for a security event.
 */
function eventTitle(event) {
    if (event.suricata_signature)
        return event.suricata_signature

    if (event.action)
        return event.action

    if (event.record_type)
        return event.record_type

    if (event.reason)
        return event.reason

    if (event.source)
        return `${event.source.toUpperCase()} alert`

    return 'Security event'
}


function eventSummary(event) {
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

    return networkSummary ||
        nativeSummaryStr ||
        event.line ||
        'Select this event to inspect its fields.'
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
    const names = {
        correlated: 'JSON network',
        native: 'Native',
        triaged: 'Triaged',
        critical: 'Critical',
        honeypot: 'Honeypot'
    }

    return names[stream] || stream
}


// Listen for search and refresh every 5 seconds.
searchInput.addEventListener('input', renderActivity)

loadEvents()
window.setInterval(loadEvents, 5000)
