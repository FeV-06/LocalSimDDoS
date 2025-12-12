const { DeckGL, PathLayer, ScatterplotLayer } = deck;

// Animation Config
const DURATION = 1500; // Faster, energetic timeline
const BEAM_LENGTH = 0.15; // Percent of total path length (0.0 to 1.0)
const BEAM_RES = 20; // Points per beam (high fidelity curve)

// Simulation Config
const SIMULATION_INTERVAL = 800; // ms between bursts

// Threat Taxonomy (Ported from Backend)
const ATTACK_TYPES = ["DDoS", "Malware", "Phishing", "Exploit", "BruteForce", "SQL Injection"];
const SEVERITIES = ["low", "medium", "high", "critical"];
const PROTOCOLS = ["TCP", "UDP", "ICMP", "HTTP/2", "QUIC"];
const VECTORS = [
    "DNS Amplification", "NTP Reflection", "SYN Flood", "UDP Flood",
    "Password Spraying", "C2 Beaconing", "Ransomware Exfil"
];
const ASNS = [
    "AS15169 Google", "AS7018 AT&T", "AS20940 Akamai",
    "AS16509 Amazon", "AS3320 Deutsche Telekom"
];

const LOCATIONS = [
    { country: "US", coords: [37.0902, -95.7129] },
    { country: "CN", coords: [35.8617, 104.1954] },
    { country: "RU", coords: [61.5240, 105.3188] },
    { country: "DE", coords: [51.1657, 10.4515] },
    { country: "BR", coords: [-14.2350, -51.9253] },
    { country: "IN", coords: [20.5937, 78.9629] },
    { country: "AU", coords: [-25.2744, 133.7751] },
    { country: "JP", coords: [36.2048, 138.2529] },
    { country: "GB", coords: [55.3781, -3.4360] },
    { country: "FR", coords: [46.2276, 2.2137] },
    { country: "KR", coords: [35.9078, 127.7669] },
    { country: "UA", coords: [48.3794, 31.1656] },
];

// State
let events = [];

// DeckGL
const deckgl = new DeckGL({
    container: 'map',
    mapStyle: 'https://basemaps.cartocdn.com/gl/dark-matter-gl-style/style.json',
    initialViewState: {
        longitude: 0,
        latitude: 20,
        zoom: 1.5,
        pitch: 35,
        bearing: 0
    },
    controller: true,
    layers: []
});

// Stats
let eventCount = 0;
let lastSecondCount = 0;
setInterval(() => {
    document.getElementById('events-per-sec').innerText = eventCount - lastSecondCount;
    lastSecondCount = eventCount;
}, 1000);

// --- Math Helpers ---
function toRad(deg) { return deg * Math.PI / 180; }
function toDeg(rad) { return rad * 180 / Math.PI; }

function ll2xyz(lat, lon) {
    const phi = toRad(lat);
    const theta = toRad(lon);
    return [
        Math.cos(phi) * Math.cos(theta),
        Math.cos(phi) * Math.sin(theta),
        Math.sin(phi)
    ];
}

function xyz2ll(x, y, z) {
    const r = Math.sqrt(x * x + y * y + z * z);
    return [
        toDeg(Math.atan2(y, x)),
        toDeg(Math.asin(z / r))
    ];
}

function slerp(p0, p1, t) {
    let dot = p0[0] * p1[0] + p0[1] * p1[1] + p0[2] * p1[2];
    dot = Math.max(-1, Math.min(1, dot));
    const theta = Math.acos(dot);
    const sinTheta = Math.sin(theta);

    if (Math.abs(sinTheta) < 0.001) {
        return [
            p0[0] + t * (p1[0] - p0[0]),
            p0[1] + t * (p1[1] - p0[1]),
            p0[2] + t * (p1[2] - p0[2])
        ];
    }

    const w0 = Math.sin((1 - t) * theta) / sinTheta;
    const w1 = Math.sin(t * theta) / sinTheta;

    return [
        w0 * p0[0] + w1 * p1[0],
        w0 * p0[1] + w1 * p1[1],
        w0 * p0[2] + w1 * p1[2]
    ];
}

// Generate just the visible sub-segment of the arc
function getBeamPath(p0, p1, progress, targetLL) {
    let tStart = progress - BEAM_LENGTH;
    let tEnd = progress;

    if (tEnd < 0) return [];
    if (tStart > 1) return [];

    if (tStart < 0) tStart = 0;
    if (tEnd > 1) tEnd = 1;

    const points = [];
    const step = (tEnd - tStart) / BEAM_RES;

    if (step <= 0.00001) {
        if (tEnd === 1 && targetLL) return [[targetLL.lon, targetLL.lat]];
        const p = slerp(p0, p1, tStart);
        return [xyz2ll(p[0], p[1], p[2])];
    }

    let lastLon = null;

    for (let i = 0; i <= BEAM_RES; i++) {
        const t = tStart + i * step;

        if (i === BEAM_RES && tEnd === 1 && targetLL) {
            let lon = targetLL.lon;
            const lat = targetLL.lat;
            if (lastLon !== null) {
                while (lon - lastLon > 180) lon -= 360;
                while (lon - lastLon < -180) lon += 360;
            }
            points.push([lon, lat]);
            continue;
        }

        const p = slerp(p0, p1, t);
        let [lon, lat] = xyz2ll(p[0], p[1], p[2]);

        if (lastLon !== null) {
            while (lon - lastLon > 180) lon -= 360;
            while (lon - lastLon < -180) lon += 360;
        }
        lastLon = lon;
        points.push([lon, lat]);
    }
    return points;
}

function updateLayers() {
    const now = Date.now();
    events = events.filter(e => now - e.receivedAt < DURATION + 2000);
    document.getElementById('active-threats').innerText = events.length;

    const beamPaths = [];
    const heads = [];

    events.forEach(e => {
        const progress = (now - e.receivedAt) / DURATION;

        if (progress > 0 && progress < 1.0 + BEAM_LENGTH) {
            if (!e.p0) e.p0 = ll2xyz(e.source.lat, e.source.lon);
            if (!e.p1) e.p1 = ll2xyz(e.target.lat, e.target.lon);

            const path = getBeamPath(e.p0, e.p1, progress, progress >= 1 ? e.target : null);

            if (path.length > 1) {
                beamPaths.push({
                    path: path,
                    color: getSourceColor(e.type),
                    width: progress > 1 ? 0 : 3
                });
            }

            if (progress >= 0 && progress <= 1) {
                if (progress === 1) {
                    heads.push({
                        pos: [e.target.lon, e.target.lat],
                        color: getTargetColor(e.severity),
                        radius: 200000
                    });
                } else {
                    const pHead = slerp(e.p0, e.p1, progress);
                    let [lon, lat] = xyz2ll(pHead[0], pHead[1], pHead[2]);

                    if (path.length > 0) {
                        const tailTip = path[path.length - 1];
                        const tailLon = tailTip[0];
                        while (lon - tailLon > 180) lon -= 360;
                        while (lon - tailLon < -180) lon += 360;
                    }

                    heads.push({
                        pos: [lon, lat],
                        color: getTargetColor(e.severity),
                        radius: 200000
                    });
                }
            }
        }
    });

    const layers = [
        new PathLayer({
            id: 'beam-layer',
            data: beamPaths,
            getPath: d => d.path,
            getColor: d => d.color,
            getWidth: 1,
            widthMinPixels: 1,
            widthScale: 20000,
            rounded: true,
            opacity: 0.8
        }),
        new ScatterplotLayer({
            id: 'head-layer',
            data: heads,
            getPosition: d => d.pos,
            getFillColor: d => d.color,
            getRadius: 50000,
            opacity: 1,
            radiusMinPixels: 1.5,
            radiusMaxPixels: 4
        })
    ];

    deckgl.setProps({ layers });
}

// Colors
function getSourceColor(type) {
    switch (type) {
        case 'DDoS': return [0, 191, 255]; // Electric Blue
        case 'Malware': return [255, 20, 147]; // Neon Pink
        case 'Phishing': return [255, 140, 0]; // Bright Orange
        default: return [57, 255, 20]; // Acid Green
    }
}
function getTargetColor(sev) {
    if (sev === 'critical') return [255, 255, 255]; // Bright White
    return [255, 0, 255]; // Neon Magenta
}

// --- Data Generator (Simulated) ---

function getRandomLocation() {
    const loc = LOCATIONS[Math.floor(Math.random() * LOCATIONS.length)];
    // Add jitter
    return {
        lat: loc.coords[0] + (Math.random() * 10 - 5),
        lon: loc.coords[1] + (Math.random() * 20 - 10),
        country: loc.country
    };
}

function generateEvent() {
    let src = getRandomLocation();
    let dst = getRandomLocation();
    while (src.country === dst.country) dst = getRandomLocation(); // Retry if same

    const type = ATTACK_TYPES[Math.floor(Math.random() * ATTACK_TYPES.length)];
    let protocol = PROTOCOLS[Math.floor(Math.random() * PROTOCOLS.length)];
    let magnitude, vector;

    if (type === 'DDoS') {
        magnitude = Math.floor(Math.random() * 490 + 10) + " Gbps";
        vector = ["DNS Amplification", "NTP Reflection", "UDP Flood", "SYN Flood"][Math.floor(Math.random() * 4)];
    } else if (type === 'SQL Injection') {
        protocol = "HTTP/2";
        magnitude = Math.floor(Math.random() * 100 + 1) + " Reqs/s";
        vector = "Union Based";
    } else {
        magnitude = Math.floor(Math.random() * 50 + 1) + " MB";
        vector = VECTORS[Math.floor(Math.random() * VECTORS.length)];
    }

    return {
        id: crypto.randomUUID(),
        timestamp: new Date().toISOString(),
        source: src,
        target: dst,
        type: type,
        severity: SEVERITIES[Math.floor(Math.random() * SEVERITIES.length)],
        details: {
            protocol: protocol,
            vector: vector,
            magnitude: magnitude
        }
    };
}

// Logs
const consoleLog = document.getElementById('console-log');
function addLog(type, msg) {
    const entry = document.createElement('div');
    entry.className = 'log-entry';
    const time = new Date().toLocaleTimeString().split(' ')[0];
    entry.innerHTML = `<span class="timestamp">${time}</span><span class="type">${type}</span><span class="loc">${msg}</span>`;
    consoleLog.prepend(entry);
    if (consoleLog.children.length > 20) consoleLog.lastChild.remove();
}

// Simulation Loop
const statusDot = document.querySelector('.dot');
const statusText = document.getElementById('connection-status');

function startSimulation() {
    statusDot.classList.add('connected');
    statusText.innerText = "SIMULATION ONLINE";
    statusText.style.color = "#0f0";
    addLog("System", "Simulation Core Active.");

    setInterval(() => {
        // Generate burst
        const count = Math.floor(Math.random() * 3) + 1;
        for (let i = 0; i < count; i++) {
            const data = generateEvent();
            data.receivedAt = Date.now();
            events.push(data);
            eventCount++;

            // Log
            if (data.details) {
                const { protocol, vector, magnitude } = data.details;
                addLog(data.type, `[${protocol}] ${vector} - ${magnitude}`);
            }
        }
    }, SIMULATION_INTERVAL);
}

function animate() {
    updateLayers();
    requestAnimationFrame(animate);
}

// Start
startSimulation();
animate();
