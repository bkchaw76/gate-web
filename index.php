<?php
$SECRET_PASSWORD = "removed for security"; 
$HA_TOKEN = "removed for security";

session_start();

// ── Rate limiting ─────────────────────────────────────────────
if (!isset($_SESSION['attempts']))     $_SESSION['attempts']     = 0;
if (!isset($_SESSION['last_attempt'])) $_SESSION['last_attempt'] = 0;

if ($_SESSION['attempts'] >= 5) {
    $wait = 30 - (time() - $_SESSION['last_attempt']);
    if ($wait > 0) {
        $error_message = "Too many attempts. Wait {$wait} seconds.";
    } else {
        $_SESSION['attempts'] = 0;
    }
}

// ── Session timeout ───────────────────────────────────────────
$timeout = 86400;
if (isset($_SESSION['last_active']) && (time() - $_SESSION['last_active']) > $timeout) {
    session_destroy();
    session_start();
}
if (isset($_SESSION['authenticated'])) {
    $_SESSION['last_active'] = time();
}

$error_message = $error_message ?? "";

if ($_SERVER["REQUEST_METHOD"] == "POST" && isset($_POST['password'])) {
    if (empty($error_message)) {
        if ($_POST['password'] === $SECRET_PASSWORD) {
            $_SESSION['attempts']      = 0;
            $_SESSION['authenticated'] = true;
        } else {
            $_SESSION['attempts']++;
            $_SESSION['last_attempt'] = time();
            $error_message = "Invalid access password.";
        }
    }
}

if (!isset($_SESSION['authenticated']) || $_SESSION['authenticated'] !== true): 
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Access Control</title>
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-[#F7F9FC] text-[#1E293B] flex items-center justify-center min-h-screen p-6">
    <div class="w-full max-w-sm bg-white p-8 rounded-2xl shadow-md border border-slate-200/60 text-center">
        <h1 class="text-xl font-bold tracking-tight mb-2">Secure Gate Dashboard</h1>
        <p class="text-sm text-[#94A3B8] mb-6">Enter password to authenticate</p>
        <?php if ($error_message): ?>
            <p class="text-sm text-red-500 mb-4 font-medium"><?php echo htmlspecialchars($error_message); ?></p>
        <?php endif; ?>
        <form method="POST" action="" class="flex flex-col gap-4">
            <input type="password" name="password" placeholder="Password" required 
                   class="w-full px-4 py-3 rounded-xl border border-slate-200 outline-none focus:border-orange-500 transition-colors text-center">
            <button type="submit" class="w-full bg-[#F97316] text-white font-semibold py-3 rounded-xl hover:bg-orange-600 active:scale-[0.98] transition-all shadow-sm">
                Unlock Control Panel
            </button>
        </form>
    </div>
</body>
</html>
<?php 
exit(); 
endif; 
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no, viewport-fit=cover">
    <title>Driveway Gate</title>

    <link rel="manifest" href="/manifest.json">

    <meta name="apple-mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-title" content="Gate">
    <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">

    <link rel="apple-touch-icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 180 180'%3E%3Crect width='180' height='180' rx='40' fill='%232E4A3F'/%3E%3Crect x='16' y='20' width='68' height='140' rx='6' fill='none' stroke='%23fff' stroke-width='7'/%3E%3Crect x='96' y='20' width='68' height='140' rx='6' fill='none' stroke='%23fff' stroke-width='7'/%3E%3Crect x='16' y='110' width='68' height='50' fill='%231C2E26'/%3E%3Crect x='96' y='110' width='68' height='50' fill='%231C2E26'/%3E%3Cline x1='16' y1='55' x2='84' y2='55' stroke='%23fff' stroke-width='5' opacity='.7'/%3E%3Cline x1='16' y1='85' x2='84' y2='85' stroke='%23fff' stroke-width='5' opacity='.7'/%3E%3Cline x1='96' y1='55' x2='164' y2='55' stroke='%23fff' stroke-width='5' opacity='.7'/%3E%3Cline x1='96' y1='85' x2='164' y2='85' stroke='%23fff' stroke-width='5' opacity='.7'/%3E%3C/svg%3E">

    <meta name="theme-color" content="#2E4A3F">

    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        #hingeLeft {
            transform-origin: left center;
            transform-style: preserve-3d;
            transition: transform 6000ms cubic-bezier(0.4, 0, 0.2, 1);
        }
        #hingeRight {
            transform-origin: right center;
            transform-style: preserve-3d;
            transition: transform 6000ms cubic-bezier(0.4, 0, 0.2, 1);
        }
        .no-transition {
            transition: none !important;
        }
    </style>
</head>
<body class="bg-[#F7F9FC] text-[#1E293B] font-sans antialiased select-none flex flex-col items-center justify-between min-h-screen py-12 px-6">

    <div class="text-center mt-4">
        <h1 class="text-2xl font-bold tracking-tight">Driveway Gate</h1>
        <p class="text-sm text-[#94A3B8] mt-1">Owner</p>
    </div>

    <div class="flex flex-col items-center gap-2 my-4">
        <div id="statusBadge" class="bg-slate-100 text-slate-600 font-bold px-6 py-2 rounded-full text-sm tracking-wider shadow-sm border border-slate-200/50 transition-all uppercase">
            CONNECTING...
        </div>
        <p id="lastOpenedLabel" class="text-xs text-[#94A3B8] h-4 transition-opacity duration-500"></p>
    </div>

    <div class="w-full max-w-[480px] h-52 px-2 flex items-center justify-center" style="perspective: 1200px;">
        <div class="w-1/2 h-full">
            <div id="hingeLeft" class="w-full h-full">
                <svg id="gateLeft" class="w-full h-full" viewBox="0 0 240 200" style="color: #2E4A3F; transition: color 0.5s;">
                    <rect x="10" y="10" width="225" height="180" rx="8" fill="none" stroke="currentColor" stroke-width="8"/>
                    <line x1="105" y1="10" x2="105" y2="190" stroke="currentColor" stroke-width="6"/>
                    <rect x="14" y="130" width="87" height="56" fill="#1C2E26"/>
                    <rect x="108" y="130" width="123" height="56" fill="#1C2E26"/>
                    <g stroke="currentColor" stroke-width="4">
                        <line x1="30" y1="130" x2="30" y2="186"/><line x1="50" y1="130" x2="50" y2="186"/><line x1="70" y1="130" x2="70" y2="186"/><line x1="90" y1="130" x2="90" y2="186"/>
                        <line x1="125" y1="130" x2="125" y2="186"/><line x1="145" y1="130" x2="145" y2="186"/><line x1="165" y1="130" x2="165" y2="186"/><line x1="185" y1="130" x2="185" y2="186"/><line x1="205" y1="130" x2="205" y2="186"/>
                    </g>
                    <g stroke="currentColor" stroke-width="3" opacity="0.85">
                        <line x1="14" y1="35" x2="231" y2="35"/><line x1="14" y1="60" x2="231" y2="60"/><line x1="14" y1="85" x2="231" y2="85"/><line x1="14" y1="110" x2="231" y2="110"/>
                        <line x1="30" y1="14" x2="30" y2="130"/><line x1="50" y1="14" x2="50" y2="130"/><line x1="70" y1="14" x2="70" y2="130"/><line x1="90" y1="14" x2="90" y2="130"/>
                        <line x1="125" y1="14" x2="125" y2="130"/><line x1="145" y1="14" x2="145" y2="130"/><line x1="165" y1="14" x2="165" y2="130"/><line x1="185" y1="14" x2="185" y2="130"/><line x1="205" y1="14" x2="205" y2="130"/>
                    </g>
                    <rect x="80" y="80" width="25" height="30" rx="3" fill="currentColor"/>
                    <rect x="85" y="92" width="16" height="6" rx="2" fill="#78909C"/>
                    <circle cx="89" cy="95" r="2" fill="#37474F"/>
                    <rect x="2" y="30" width="8" height="20" rx="2" fill="#546E7A"/>
                    <rect x="2" y="140" width="8" height="20" rx="2" fill="#546E7A"/>
                </svg>
            </div>
        </div>

        <div class="w-1/2 h-full">
            <div id="hingeRight" class="w-full h-full">
                <svg id="gateRight" class="w-full h-full" viewBox="0 0 240 200" style="color: #2E4A3F; transition: color 0.5s;">
                    <rect x="5" y="10" width="225" height="180" rx="8" fill="none" stroke="currentColor" stroke-width="8"/>
                    <line x1="115" y1="10" x2="115" y2="190" stroke="currentColor" stroke-width="6"/>
                    <rect x="9" y="130" width="103" height="56" fill="#1C2E26"/>
                    <rect x="118" y="130" width="108" height="56" fill="#1C2E26"/>
                    <g stroke="currentColor" stroke-width="4">
                        <line x1="25" y1="130" x2="25" y2="186"/><line x1="45" y1="130" x2="45" y2="186"/><line x1="65" y1="130" x2="65" y2="186"/><line x1="85" y1="130" x2="85" y2="186"/><line x1="105" y1="130" x2="105" y2="186"/>
                        <line x1="135" y1="130" x2="135" y2="186"/><line x1="155" y1="130" x2="155" y2="186"/><line x1="175" y1="130" x2="175" y2="186"/><line x1="195" y1="130" x2="195" y2="186"/><line x1="215" y1="130" x2="215" y2="186"/>
                    </g>
                    <g stroke="currentColor" stroke-width="3" opacity="0.85">
                        <line x1="9" y1="35" x2="226" y2="35"/><line x1="9" y1="60" x2="226" y2="60"/><line x1="9" y1="85" x2="226" y2="85"/><line x1="9" y1="110" x2="226" y2="110"/>
                        <line x1="25" y1="14" x2="25" y2="130"/><line x1="45" y1="14" x2="45" y2="130"/><line x1="65" y1="14" x2="65" y2="130"/><line x1="85" y1="14" x2="85" y2="130"/><line x1="105" y1="14" x2="105" y2="130"/>
                        <line x1="135" y1="14" x2="135" y2="130"/><line x1="155" y1="14" x2="155" y2="130"/><line x1="175" y1="14" x2="175" y2="130"/><line x1="195" y1="14" x2="195" y2="130"/><line x1="215" y1="14" x2="215" y2="130"/>
                    </g>
                    <rect x="230" y="30" width="8" height="20" rx="2" fill="#546E7A"/>
                    <rect x="230" y="140" width="8" height="20" rx="2" fill="#546E7A"/>
                </svg>
            </div>
        </div>
    </div>

    <div class="w-full max-w-xs flex flex-col gap-6 mt-8">
        <div class="flex justify-around gap-4">
            <button id="btnOpen" onclick="executeGateAction('cover.front_gate')" disabled class="flex-1 flex flex-col items-center group disabled:opacity-25 transition-opacity">
                <div class="w-[76px] h-[76px] bg-[#E2E8F0]/60 border border-[#CBD5E1]/50 rounded-full flex items-center justify-center group-active:scale-95 transition-transform shadow-sm">
                    <svg class="w-7 h-7 text-[#334155]" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M14.752 11.168l-3.197-2.132A1 1 0 0010 9.87v4.263a1 1 0 001.555.832l3.197-2.132a1 1 0 000-1.664z"/></svg>
                </div>
                <span class="text-sm font-medium text-[#475569] mt-2.5">Open</span>
            </button>
            <button id="btnPedestrian" onclick="executeGateAction('cover.pedestrian_gate')" disabled class="flex-1 flex flex-col items-center group disabled:opacity-25 transition-opacity">
                <div class="w-[76px] h-[76px] bg-[#E2E8F0]/60 border border-[#CBD5E1]/50 rounded-full flex items-center justify-center group-active:scale-95 transition-transform shadow-sm">
                    <svg class="w-7 h-7 text-[#334155]" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z"/></svg>
                </div>
                <span class="text-sm font-medium text-[#475569] mt-2.5">Pedestrian</span>
            </button>
        </div>
        <div class="flex justify-around gap-4">
            <button id="btnStop" disabled class="flex-1 flex flex-col items-center opacity-15 cursor-not-allowed">
                <div class="w-[76px] h-[76px] bg-[#E2E8F0]/60 border border-[#CBD5E1]/50 rounded-full flex items-center justify-center">
                    <svg class="w-7 h-7 text-[#334155]" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12"/></svg>
                </div>
                <span class="text-sm font-medium text-[#475569] mt-2.5">Stop</span>
            </button>
            <button id="btnClose" onclick="executeGateAction('cover.front_gate')" disabled class="flex-1 flex flex-col items-center group disabled:opacity-25 transition-opacity">
                <div class="w-[76px] h-[76px] bg-[#E2E8F0]/60 border border-[#CBD5E1]/50 rounded-full flex items-center justify-center group-active:scale-95 transition-transform shadow-sm">
                    <svg class="w-7 h-7 text-[#334155]" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" stroke-linejoin="round" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/></svg>
                </div>
                <span class="text-sm font-medium text-[#475569] mt-2.5">Close</span>
            </button>
        </div>
    </div>

    <div id="connQuality" class="flex items-center justify-center gap-1.5 text-xs text-[#94A3B8] mt-6">
        <span id="connDot" class="inline-block w-2 h-2 rounded-full bg-slate-300"></span>
        <span id="connText">Connecting...</span>
    </div>

    <script>
        let socket;
        let interactionId = 1;
        let getStatesMessageId = -1;
        let isInitialSync = true;
        let lastActiveMode = "full";

        // ── Connection quality tracking ────────────────────────────────────────
        let reconnectCount = 0;
        let pingInterval   = null;
        let pingStart      = null;
        let lastPingId     = -1;

        // Shared dynamic tracking properties
        let lastOpenedAt = null;
        const activeCooldowns = new Set();

        const singleSideEntity = "cover.pedestrian_gate";
        const bothSidesEntity  = "cover.front_gate";
        const timestampEntity  = "input_datetime.gate_last_opened";
        
        const entityStates = { 
            [singleSideEntity]: "closed", 
            [bothSidesEntity]: "closed",
            [timestampEntity]: "" 
        };

        const token = "<?php echo $HA_TOKEN; ?>";

        const hingeLeft       = document.getElementById("hingeLeft");
        const hingeRight      = document.getElementById("hingeRight");
        const gateLeft        = document.getElementById("gateLeft");
        const gateRight       = document.getElementById("gateRight");
        const lastOpenedLabel = document.getElementById("lastOpenedLabel");

        // ── Timestamp Rendering Engine ────────────────────────────────────────

        function formatRelativeTime(date) {
            if (!date || isNaN(date.getTime())) return "";
            const diffSec = Math.floor((Date.now() - date.getTime()) / 1000);
            if (diffSec < 60)  return "Opened just now";
            const diffMin = Math.floor(diffSec / 60);
            if (diffMin < 60)  return `Opened ${diffMin} min ago`;
            const diffHr  = Math.floor(diffMin / 60);
            if (diffHr  < 24)  return `Opened ${diffHr} hr ago`;
            const diffDay = Math.floor(diffHr / 24);
            return `Opened ${diffDay} day${diffDay > 1 ? "s" : ""} ago`;
        }

        function updateTimestampLabel() {
            const rawTimestamp = entityStates[timestampEntity];
            if (rawTimestamp) {
                lastOpenedAt = new Date(rawTimestamp.replace(" ", "T"));
                lastOpenedLabel.textContent = formatRelativeTime(lastOpenedAt);
            } else {
                lastOpenedLabel.textContent = "";
            }
        }

        setInterval(updateTimestampLabel, 30000);

        // ── Angle helpers ─────────────────────────────────────────────────────

        function getAngles(mode, targetAngle) {
            if (mode === "pedestrian") {
                return { left: 0, right: Math.min(targetAngle * 2, 1) * -85 };
            }
            return { left: targetAngle * 85, right: targetAngle * -85 };
        }

        function snapTo(leftDeg, rightDeg) {
            hingeLeft.classList.add("no-transition");
            hingeRight.classList.add("no-transition");
            hingeLeft.style.transform  = `rotateY(${leftDeg}deg)`;
            hingeRight.style.transform = `rotateY(${rightDeg}deg)`;
            hingeLeft.getBoundingClientRect();
            hingeRight.getBoundingClientRect();
            hingeLeft.classList.remove("no-transition");
            hingeRight.classList.remove("no-transition");
        }

        function animateTo(leftDeg, rightDeg) {
            hingeLeft.classList.remove("no-transition");
            hingeRight.classList.remove("no-transition");
            hingeLeft.style.transform  = `rotateY(${leftDeg}deg)`;
            hingeRight.style.transform = `rotateY(${rightDeg}deg)`;
        }

        // ── Connection quality helpers ─────────────────────────────────────────

        function startPing() {
            clearInterval(pingInterval);
            pingInterval = setInterval(() => {
                if (socket.readyState === WebSocket.OPEN) {
                    lastPingId = interactionId++;
                    pingStart  = Date.now();
                    socket.send(JSON.stringify({ id: lastPingId, type: "ping" }));
                }
            }, 15000);
        }

        function updateConnQuality(level, text) {
            const dot   = document.getElementById("connDot");
            const label = document.getElementById("connText");
            label.textContent = text;
            dot.className = "inline-block w-2 h-2 rounded-full transition-colors duration-500 " + {
                good:    "bg-emerald-400",
                fair:    "bg-yellow-400",
                poor:    "bg-orange-400",
                offline: "bg-red-400"
            }[level];
        }

        // ── WebSocket Pipeline ────────────────────────────────────────────────

        function connectWS() {
            socket = new WebSocket("wss://home.jdemak.com/api/websocket");

            socket.onmessage = (event) => {
                const msg = JSON.parse(event.data);

                switch (msg.type) {
                    case "auth_required":
                        socket.send(JSON.stringify({ type: "auth", access_token: token }));
                        break;
                    case "auth_ok":
  			if (reconnectCount > 0) {
		            updateConnQuality("good", `Reconnected (×${reconnectCount})`);
    			} else {
    		            updateConnQuality("good", "Connected");
    			}
			subscribeToEvents();
    			fetchInitialStates();
    			startPing();
    			break;
                    case "pong":
                        if (msg.id === lastPingId) {
                            const latency = Date.now() - pingStart;
                            const quality = latency < 100 ? "good" : latency < 300 ? "fair" : "poor";
                            updateConnQuality(quality, `${latency}ms${reconnectCount > 0 ? ` · ×${reconnectCount}` : ""}`);
                        }
                        break;
                    case "result":
                        if (msg.id === getStatesMessageId && msg.success) {
                            msg.result.forEach(entity => {
                                if (entity.entity_id === singleSideEntity || entity.entity_id === bothSidesEntity || entity.entity_id === timestampEntity) {
                                    entityStates[entity.entity_id] = entity.state;
                                }
                            });
                            processStateUpdates();
                        }
                        break;
                    case "event":
                        const data = msg.event.data;
                        if (data.entity_id === singleSideEntity || data.entity_id === bothSidesEntity || data.entity_id === timestampEntity) {
                            entityStates[data.entity_id] = data.new_state.state;
                            isInitialSync = false;
                            processStateUpdates();
                        }
                        break;
                }
            };

            socket.onclose = () => {
                reconnectCount++;
                clearInterval(pingInterval);
                updateConnQuality("offline", `Offline · reconnecting (×${reconnectCount})`);
                updateUIForOffline();
                setTimeout(connectWS, 5000);
            };
        }

        function subscribeToEvents() {
            socket.send(JSON.stringify({ id: interactionId++, type: "subscribe_events", event_type: "state_changed" }));
        }

        function fetchInitialStates() {
            getStatesMessageId = interactionId++;
            socket.send(JSON.stringify({ id: getStatesMessageId, type: "get_states" }));
        }

        // ── Main State Processing Node ────────────────────────────────────────

        function processStateUpdates() {
            const single = entityStates[singleSideEntity];
            const both   = entityStates[bothSidesEntity];

            let masterText = "CLOSED";
            if      (both === "opening" || single === "opening") masterText = "OPENING";
            else if (both === "closing" || single === "closing") masterText = "CLOSING";
            else if (both === "open"    || single === "open")    masterText = "OPEN";

            if (single === "opening" || single === "open" || single === "closing") lastActiveMode = "pedestrian";
            else if (both === "opening" || both === "open" || both === "closing")  lastActiveMode = "full";

            updateTimestampLabel();

            // ── Status badge ───────────────────────────────────────────────
            const badge = document.getElementById("statusBadge");
            badge.innerText = masterText;
            badge.className = "font-bold px-6 py-2 rounded-full text-sm tracking-wider shadow-sm border uppercase transition-all duration-300 ";
            if (masterText === "OPENING" || masterText === "CLOSING") {
                badge.classList.add("bg-orange-50", "text-orange-600", "border-orange-200/50");
            } else if (masterText === "OPEN") {
                badge.classList.add("bg-red-50", "text-red-600", "border-red-200/50");
            } else {
                badge.classList.add("bg-slate-100", "text-slate-600", "border-slate-200/50");
            }

            // ── Gate colour ────────────────────────────────────────────────
            const isMoving  = (masterText === "OPENING" || masterText === "CLOSING");
            const gateColor = isMoving ? "#D97706" : (masterText === "OPEN" ? "#EF4444" : "#2E4A3F");
            gateLeft.style.color  = gateColor;
            gateRight.style.color = gateColor;

            // ── Dynamic Button Visibility Adjustments ─────────────────────
            const isClosed = (both === "closed" && single === "closed");
            const isOpen   = (both === "open"    || single === "open");

            if (!activeCooldowns.has(bothSidesEntity)) {
                document.getElementById("btnOpen").disabled  = isOpen || isMoving;
                document.getElementById("btnClose").disabled = isClosed || isMoving;
            }
            if (!activeCooldowns.has(singleSideEntity)) {
                document.getElementById("btnPedestrian").disabled = isOpen || isMoving;
            }

            // ── Gate angles ────────────────────────────────────────────────
            let targetAngle = 0;
            if      (both === "open"    || both === "opening")   targetAngle = 1;
            else if (single === "open"  || single === "opening") targetAngle = 0.5;

            const target = getAngles(lastActiveMode, targetAngle);

            if (isInitialSync) {
                isInitialSync = false;

                if (masterText === "OPENING") {
                    const origin = getAngles(lastActiveMode, 0);
                    snapTo(origin.left, origin.right);
                    setTimeout(() => animateTo(target.left, target.right), 32);

                } else if (masterText === "CLOSING") {
                    const openAngle = (lastActiveMode === "pedestrian") ? 0.5 : 1;
                    const origin    = getAngles(lastActiveMode, openAngle);
                    snapTo(origin.left, origin.right);
                    setTimeout(() => animateTo(target.left, target.right), 32);

                } else {
                    snapTo(target.left, target.right);
                }

            } else {
                animateTo(target.left, target.right);
            }
        }

        // ── Gate action & Local Debounce Filters ──────────────────────────────

        function executeGateAction(entityId) {
            if (activeCooldowns.has(entityId)) return;

            const currentState = entityStates[entityId] || "closed";
            const service = (currentState === "open" || currentState === "opening") ? "close_cover" : "open_cover";
            
            socket.send(JSON.stringify({
                id: interactionId++,
                type: "call_service",
                domain: "cover",
                service: service,
                service_data: { entity_id: entityId }
            }));

            triggerButtonCooldown(entityId);
        }

        function triggerButtonCooldown(entityId) {
            let targetButtonIds = [];
            if (entityId === bothSidesEntity) {
                targetButtonIds = ["btnOpen", "btnClose"];
            } else if (entityId === singleSideEntity) {
                targetButtonIds = ["btnPedestrian"];
            }

            activeCooldowns.add(entityId);
            
            targetButtonIds.forEach(id => {
                const btn = document.getElementById(id);
                if (btn) {
                    btn.style.pointerEvents = "none"; 
                    btn.style.opacity = "0.4";        
                }
            });

            setTimeout(() => {
                activeCooldowns.delete(entityId);
                targetButtonIds.forEach(id => {
                    const btn = document.getElementById(id);
                    if (btn) {
                        btn.style.pointerEvents = "auto";
                        btn.style.opacity = ""; 
                    }
                });
                
                processStateUpdates(); 
            }, 3000);
        }

        function updateUIForOffline() {
            isInitialSync = true;
            const badge = document.getElementById("statusBadge");
            badge.innerText = "CONNECTING...";
            badge.className = "bg-slate-100 text-slate-400 border-slate-200/50 font-bold px-6 py-2 rounded-full text-sm tracking-wider shadow-sm border uppercase";
            document.getElementById("btnOpen").disabled       = true;
            document.getElementById("btnPedestrian").disabled = true;
            document.getElementById("btnClose").disabled      = true;
        }

        // ── Initialization Entry Node ─────────────────────────────────────────
        connectWS();
    </script>
    <script>
        if ('serviceWorker' in navigator) {
            navigator.serviceWorker.register('/sw.js');
        }
    </script>
</body>
</html>
