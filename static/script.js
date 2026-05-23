// -------------------------------------------------------------
// SECURE P2P CHAT SIMULATION LOGIC (CLIENT SIDE)
// -------------------------------------------------------------

document.addEventListener('DOMContentLoaded', () => {
    // API Endpoints
    const API = {
        state: '/api/state',
        reset: '/api/reset',
        handshake: '/api/handshake',
        keyExchange: '/api/key-exchange',
        sendMessage: '/api/send-message',
        tamper: '/api/tamper',
        deliver: '/api/deliver'
    };

    // DOM Elements
    const elements = {
        // Global Indicators
        statusRsa: document.querySelector('#status-rsa .dot'),
        statusHandshake: document.querySelector('#status-handshake .dot'),
        statusHandshakeText: document.querySelector('#status-handshake .status-label'),
        statusKey: document.querySelector('#status-key .dot'),
        statusKeyText: document.querySelector('#status-key .status-label'),

        // Step Cards
        stepCardInit: document.getElementById('step-card-init'),
        stepCardHandshake: document.getElementById('step-card-handshake'),
        stepCardKeyExchange: document.getElementById('step-card-keyexchange'),

        // Global Buttons
        btnReset: document.getElementById('btn-reset'),
        btnHandshake: document.getElementById('btn-handshake'),
        btnKeyExchange: document.getElementById('btn-keyexchange'),

        // Alice Panel
        alicePubKey: document.getElementById('alice-pub-key'),
        alicePrivKey: document.getElementById('alice-priv-key'),
        aliceDesKey: document.getElementById('alice-des-key'),
        aliceDesIv: document.getElementById('alice-des-iv'),
        aliceChatArea: document.getElementById('alice-chat-area'),
        chatInputText: document.getElementById('chat-input-text'),
        btnSendMessage: document.getElementById('btn-send-message'),

        // Bob Panel
        bobPubKey: document.getElementById('bob-pub-key'),
        bobPrivKey: document.getElementById('bob-priv-key'),
        bobDesKey: document.getElementById('bob-des-key'),
        bobDesIv: document.getElementById('bob-des-iv'),
        bobChatArea: document.getElementById('bob-chat-area'),
        decryptionInfoCard: document.getElementById('decryption-info-card'),
        decryptionLogs: document.getElementById('decryption-logs'),

        // Network Channel
        packetEmpty: document.getElementById('packet-empty'),
        packetData: document.getElementById('packet-data'),
        packetTamperedStatus: document.getElementById('packet-tampered-status'),
        packCipher: document.getElementById('pack-cipher'),
        packHash: document.getElementById('pack-hash'),
        packSig: document.getElementById('pack-sig'),
        btnDeliver: document.getElementById('btn-deliver'),
        deliveryResultAlert: document.getElementById('delivery-result-alert'),
        alertTitle: document.getElementById('alert-title'),
        alertDesc: document.getElementById('alert-desc'),

        // System Log
        systemConsole: document.getElementById('system-console'),
        btnClearLogs: document.getElementById('btn-clear-logs')
    };

    let sessionState = {};
    let isChannelTampered = false;

    // --- INITIALIZE ACCORDIONS ---
    document.querySelectorAll('.accordion-header').forEach(header => {
        header.addEventListener('click', () => {
            header.classList.toggle('open');
        });
    });

    // --- FETCH SESSION STATE & RENDER ---
    async function updateState(forceScrollConsole = false) {
        try {
            const res = await fetch(API.state);
            sessionState = await res.json();
            renderUI(forceScrollConsole);
        } catch (err) {
            console.error('Lỗi đồng bộ state:', err);
            logToConsole('System', 'Lỗi đồng bộ hóa trạng thái từ Server!');
        }
    }

    // --- RENDER MAIN UI GRAPHICS ---
    function renderUI(forceScrollConsole) {
        // 1. Render Keys PEM
        elements.alicePubKey.value = sessionState.alicePublicKeyPem;
        elements.alicePrivKey.value = sessionState.alicePrivateKeyPem;
        elements.bobPubKey.value = sessionState.bobPublicKeyPem;
        elements.bobPrivKey.value = sessionState.bobPrivateKeyPem;

        // 2. Render Handshake state
        if (sessionState.handshakeCompleted) {
            elements.statusHandshake.className = 'dot active';
            elements.statusHandshakeText.textContent = 'Handshake: OK';
            elements.stepCardHandshake.className = 'step-card completed';
            elements.btnHandshake.disabled = true;
            elements.btnHandshake.textContent = 'Đã kết nối';
            elements.btnKeyExchange.disabled = sessionState.keyExchanged; // enable if not exchanged yet
        } else {
            elements.statusHandshake.className = 'dot';
            elements.statusHandshakeText.textContent = 'Handshake: Chờ';
            elements.stepCardHandshake.className = 'step-card active';
            elements.btnHandshake.disabled = false;
            elements.btnHandshake.textContent = 'Bắt tay ngay';
            elements.btnKeyExchange.disabled = true;
        }

        // 3. Render Session Key Exchange state
        if (sessionState.keyExchanged) {
            elements.statusKey.className = 'dot active';
            elements.statusKeyText.textContent = 'Khóa DES: Đã đồng bộ';
            elements.stepCardKeyExchange.className = 'step-card completed';
            elements.btnKeyExchange.disabled = true;
            elements.btnKeyExchange.textContent = 'Đã trao đổi';
            
            // Enable Chat Input
            elements.chatInputText.disabled = false;
            elements.btnSendMessage.disabled = false;

            // Render DES keys
            elements.aliceDesKey.textContent = sessionState.aliceDesKeyHex;
            elements.aliceDesIv.textContent = sessionState.aliceDesIvHex;
            elements.bobDesKey.textContent = sessionState.bobDesKeyHex;
            elements.bobDesIv.textContent = sessionState.bobDesIvHex;
        } else {
            elements.statusKey.className = 'dot';
            elements.statusKeyText.textContent = 'Khóa DES: Chờ';
            elements.stepCardKeyExchange.className = sessionState.handshakeCompleted ? 'step-card active' : 'step-card';
            elements.btnKeyExchange.textContent = 'Trao đổi khóa DES';
            
            // Disable Chat Input
            elements.chatInputText.disabled = true;
            elements.btnSendMessage.disabled = true;

            elements.aliceDesKey.textContent = sessionState.aliceDesKeyHex || '-- CHƯA SINH --';
            elements.aliceDesIv.textContent = sessionState.aliceDesIvHex || '-- CHƯA SINH --';
            elements.bobDesKey.textContent = sessionState.bobDesKeyHex || '-- CHƯA GIẢI MÃ --';
            elements.bobDesIv.textContent = sessionState.bobDesIvHex || '-- CHƯA GIẢI MÃ --';
        }

        // 4. Render Chat Dialogues
        renderChatBubble(elements.aliceChatArea, sessionState.aliceMessages, 'Alice');
        renderChatBubble(elements.bobChatArea, sessionState.bobMessages, 'Bob');

        // 5. Render Active Packet in transit on network channel
        const packet = sessionState.activeChannelPacket;
        if (packet) {
            elements.packetEmpty.style.display = 'none';
            elements.packetData.style.display = 'flex';
            elements.btnDeliver.disabled = false;

            elements.packCipher.textContent = packet.cipher;
            elements.packHash.textContent = packet.hash;
            elements.packSig.textContent = packet.sig;

            if (isChannelTampered) {
                elements.packetTamperedStatus.textContent = 'ĐÃ BỊ CAN THIỆP (Tampered!)';
                elements.packetTamperedStatus.className = 'packet-status tampered';
            } else {
                elements.packetTamperedStatus.textContent = 'Nguyên bản (Untouched)';
                elements.packetTamperedStatus.className = 'packet-status';
            }
        } else {
            elements.packetEmpty.style.display = 'flex';
            elements.packetData.style.display = 'none';
            elements.btnDeliver.disabled = true;
            isChannelTampered = false; // Reset tamper state for next packet
        }

        // 6. Render system logs in Console Box
        renderConsoleLogs(sessionState.logs, forceScrollConsole);
    }

    // --- RENDER CHAT BUBBLES ---
    function renderChatBubble(container, messages, nodeName) {
        if (messages.length === 0) {
            container.innerHTML = `
                <div class="chat-placeholder">
                    <i class="fa-solid fa-comments"></i>
                    <p>${nodeName === 'Alice' ? 'Soạn tin nhắn bảo mật của Alice bên dưới.' : 'Đang chờ gói tin giải mã từ Alice...'}</p>
                </div>
            `;
            return;
        }

        container.innerHTML = '';
        messages.forEach(msg => {
            const bubble = document.createElement('div');
            bubble.className = `msg-bubble ${msg.sender.toLowerCase() === nodeName.toLowerCase() ? 'sent' : 'received'}`;
            
            const textSpan = document.createElement('span');
            textSpan.textContent = msg.content;
            bubble.appendChild(textSpan);

            const infoDiv = document.createElement('div');
            infoDiv.className = 'msg-info';
            infoDiv.innerHTML = `<span>${msg.timestamp}</span> <span>${msg.sender}</span>`;
            bubble.appendChild(infoDiv);

            container.appendChild(bubble);
        });

        // Scroll to bottom
        container.scrollTop = container.scrollHeight;
    }

    // --- RENDER DIAGNOSTIC LOGS ---
    function renderConsoleLogs(logs, forceScroll) {
        const isScrolledToBottom = elements.systemConsole.scrollHeight - elements.systemConsole.clientHeight <= elements.systemConsole.scrollTop + 20;
        
        elements.systemConsole.innerHTML = '';
        logs.forEach(log => {
            const line = document.createElement('div');
            line.className = 'log-line';

            const timeSpan = document.createElement('span');
            timeSpan.className = 'log-time';
            timeSpan.textContent = `[${log.timestamp}]`;
            line.appendChild(timeSpan);

            const senderSpan = document.createElement('span');
            senderSpan.className = `log-sender ${log.sender.toLowerCase()}`;
            senderSpan.textContent = `[${log.sender}]`;
            line.appendChild(senderSpan);

            const msgSpan = document.createElement('span');
            msgSpan.className = 'log-msg';
            msgSpan.textContent = log.message;
            line.appendChild(msgSpan);

            elements.systemConsole.appendChild(line);
        });

        if (forceScroll || isScrolledToBottom) {
            elements.systemConsole.scrollTop = elements.systemConsole.scrollHeight;
        }
    }

    // --- LOCAL LOGGER ---
    function logToConsole(sender, message) {
        const now = new Date().toLocaleTimeString();
        const line = document.createElement('div');
        line.className = 'log-line';
        line.innerHTML = `<span class="log-time">[${now}]</span> <span class="log-sender ${sender.toLowerCase()}">[${sender}]</span> <span class="log-msg">${message}</span>`;
        elements.systemConsole.appendChild(line);
        elements.systemConsole.scrollTop = elements.systemConsole.scrollHeight;
    }

    // --- EVENT LISTENERS ---

    // 1. Reset Session
    elements.btnReset.addEventListener('click', async () => {
        if (confirm('Bạn có chắc chắn muốn làm mới toàn bộ kết nối và các khóa phiên?')) {
            try {
                const res = await fetch(API.reset, { method: 'POST' });
                const data = await res.json();
                if (data.success) {
                    elements.deliveryResultAlert.style.display = 'none';
                    elements.decryptionInfoCard.style.display = 'none';
                    isChannelTampered = false;
                    await updateState(true);
                    logToConsole('System', 'Đã khởi động lại toàn bộ hệ thống mô phỏng chat P2P.');
                }
            } catch (err) {
                console.error(err);
            }
        }
    });

    // 2. Perform Handshake
    elements.btnHandshake.addEventListener('click', async () => {
        try {
            elements.btnHandshake.disabled = true;
            elements.btnHandshake.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Đang bắt tay...';
            
            const res = await fetch(API.handshake, { method: 'POST' });
            const data = await res.json();
            
            if (data.success) {
                await updateState(true);
            } else {
                elements.btnHandshake.disabled = false;
                elements.btnHandshake.innerHTML = 'Bắt tay ngay';
                alert('Bắt tay thất bại: ' + data.error);
            }
        } catch (err) {
            console.error(err);
        }
    });

    // 3. Perform Key Exchange
    elements.btnKeyExchange.addEventListener('click', async () => {
        try {
            elements.btnKeyExchange.disabled = true;
            elements.btnKeyExchange.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Trao đổi khóa...';

            const res = await fetch(API.keyExchange, { method: 'POST' });
            const data = await res.json();

            if (data.success) {
                await updateState(true);
            } else {
                elements.btnKeyExchange.disabled = false;
                elements.btnKeyExchange.innerHTML = 'Trao đổi khóa DES';
                alert('Trao đổi khóa thất bại: ' + data.error);
            }
        } catch (err) {
            console.error(err);
        }
    });

    // 4. Send secure message (Alice prepares packet)
    elements.btnSendMessage.addEventListener('click', sendMessageAction);
    elements.chatInputText.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
            sendMessageAction();
        }
    });

    async function sendMessageAction() {
        const text = elements.chatInputText.value.trim();
        if (!text) return;

        try {
            elements.btnSendMessage.disabled = true;
            const res = await fetch(API.sendMessage, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ message: text })
            });
            const data = await res.json();

            if (data.success) {
                elements.chatInputText.value = '';
                elements.deliveryResultAlert.style.display = 'none'; // Hide past results
                isChannelTampered = false;
                await updateState(true);
            } else {
                alert('Lỗi mã hóa tin nhắn: ' + data.error);
            }
        } catch (err) {
            console.error(err);
        } finally {
            elements.btnSendMessage.disabled = false;
        }
    }

    // 5. Tamper Packet Components (Attacker Action)
    document.addEventListener('click', async (e) => {
        const tamperBtn = e.target.closest('.tamper-btn');
        if (!tamperBtn) return;

        const component = tamperBtn.dataset.target;
        try {
            tamperBtn.disabled = true;
            tamperBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i>';

            const res = await fetch(API.tamper, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ component: component })
            });
            const data = await res.json();

            if (data.success) {
                isChannelTampered = true;
                await updateState(true);
                logToConsole('Attacker', `Đã phá hoại thành công byte dữ liệu trường [${component}] trên kênh truyền!`);
            } else {
                alert('Can thiệp thất bại: ' + data.error);
            }
        } catch (err) {
            console.error(err);
        } finally {
            tamperBtn.disabled = false;
            tamperBtn.innerHTML = `<i class="fa-solid fa-scissors"></i> ${component === 'cipher' ? 'Phá bản mã' : component === 'hash' ? 'Sửa mã Hash' : 'Giả mạo Chữ ký'}`;
        }
    });

    // 6. Deliver Packet to Bob (Verify & Decrypt)
    elements.btnDeliver.addEventListener('click', async () => {
        try {
            elements.btnDeliver.disabled = true;
            elements.btnDeliver.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Đang truyền nhận...';

            const res = await fetch(API.deliver, { method: 'POST' });
            const data = await res.json();

            // Set up decryption logs at Bob's side
            elements.decryptionInfoCard.style.display = 'block';
            elements.decryptionLogs.innerHTML = '';

            const appendDecLog = (text, className) => {
                const li = document.createElement('li');
                li.textContent = text;
                li.className = className;
                elements.decryptionLogs.appendChild(li);
            };

            // 1. Signature Verify step
            if (data.success || data.responseCode.includes('Lỗi toàn vẹn') || data.responseCode.includes('Lỗi giải mã')) {
                appendDecLog('✓ Step 1: Xác thực chữ ký số RSA PKCS#1 của Alice: HỢP LỆ!', 'success');
            } else {
                appendDecLog('✗ Step 1: Xác thực chữ ký số RSA PKCS#1 của Alice: THẤT BẠI!', 'error');
            }

            // 2. Integrity Verify step
            if (data.success || data.responseCode.includes('Lỗi giải mã')) {
                appendDecLog('✓ Step 2: Tính toàn vẹn SHA-256 (Hash trùng khớp): KHÔNG BỊ ĐỔI!', 'success');
            } else if (data.responseCode.includes('Lỗi toàn vẹn')) {
                appendDecLog('✗ Step 2: Tính toàn vẹn SHA-256 (Mã hash khác biệt): BỊ PHÁT HIỆN SỬA ĐỔI!', 'error');
            } else {
                appendDecLog('- Step 2: Kiểm tra toàn vẹn SHA-256: BỊ BỎ QUA do xác thực chữ ký lỗi.', 'error');
            }

            // 3. Decrypt DES Step
            if (data.success) {
                appendDecLog(`✓ Step 3: Giải mã DES CFB thành công! Bản rõ: "${data.decryptedText}"`, 'success');
                
                // Show success ACK alert
                elements.deliveryResultAlert.className = 'alert-box success';
                elements.alertTitle.textContent = 'ACK: Nhận tin nhắn thành công!';
                elements.alertDesc.textContent = `Bob đã giải mã thành công bản rõ: "${data.decryptedText}"`;
                elements.deliveryResultAlert.style.display = 'flex';
            } else {
                appendDecLog(`✗ Step 3: Giải mã DES CFB thất bại! Phản hồi NACK.`, 'error');

                // Show error NACK alert
                elements.deliveryResultAlert.className = 'alert-box error';
                elements.alertTitle.textContent = 'NACK: Từ chối gói tin!';
                elements.alertDesc.textContent = data.responseCode;
                elements.deliveryResultAlert.style.display = 'flex';
            }

            isChannelTampered = false;
            await updateState(true);

        } catch (err) {
            console.error(err);
        } finally {
            elements.btnDeliver.disabled = false;
            elements.btnDeliver.innerHTML = `
                <span class="main-text"><i class="fa-solid fa-paper-plane-launch"></i> Giao nhận gói tin</span>
                <span class="sub-text">Gửi sang cho Bob kiểm tra & giải mã</span>
            `;
        }
    });

    // 7. Clear Logs Console
    elements.btnClearLogs.addEventListener('click', () => {
        elements.systemConsole.innerHTML = '';
        logToConsole('System', 'Bảng console log cục bộ đã được dọn sạch.');
    });

    // --- START UP SYSTEM ---
    updateState(true);

    // Periodically sync system state every 3 seconds to catch any backend changes
    setInterval(() => {
        updateState(false);
    }, 3000);
});
