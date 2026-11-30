document.addEventListener('DOMContentLoaded', () => {

    // ==================== PASSWORD GATE ====================
    const passwordGate = document.getElementById('password-gate');
    const mainApp = document.getElementById('main-app');
    const gateForm = document.getElementById('gate-form');
    const gatePassword = document.getElementById('gate-password');
    const gateError = document.getElementById('gate-error');
    const gateSubmitBtn = document.getElementById('gate-submit-btn');
    const toggleGatePassword = document.getElementById('toggle-gate-password');

    // Check sessionStorage — if already authenticated, skip the gate
    if (sessionStorage.getItem('authenticated') === 'true') {
        passwordGate.classList.add('hidden');
        mainApp.classList.remove('hidden');
    } else {
        passwordGate.classList.remove('hidden');
        mainApp.classList.add('hidden');
    }

    // Toggle gate password visibility
    toggleGatePassword.addEventListener('click', () => {
        const type = gatePassword.getAttribute('type') === 'password' ? 'text' : 'password';
        gatePassword.setAttribute('type', type);
        toggleGatePassword.innerHTML = type === 'password' ? '<i class="fa-regular fa-eye"></i>' : '<i class="fa-regular fa-eye-slash"></i>';
    });

    // Handle gate form submission
    gateForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const password = gatePassword.value.trim();

        if (!password) return;

        gateSubmitBtn.disabled = true;
        gateSubmitBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Verifying...';
        gateError.classList.add('hidden');

        try {
            const response = await fetch('/api/auth', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ password })
            });

            const result = await response.json();

            if (result.success) {
                sessionStorage.setItem('authenticated', 'true');
                passwordGate.classList.add('gate-unlocked');
                setTimeout(() => {
                    passwordGate.classList.add('hidden');
                    mainApp.classList.remove('hidden');
                }, 550);
            } else {
                gateError.querySelector('span').textContent = result.message || 'Incorrect password';
                gateError.classList.remove('hidden');
                gatePassword.value = '';
                gatePassword.focus();
            }
        } catch (err) {
            gateError.querySelector('span').textContent = 'Connection error. Try again.';
            gateError.classList.remove('hidden');
        } finally {
            gateSubmitBtn.disabled = false;
            gateSubmitBtn.innerHTML = '<i class="fa-solid fa-arrow-right-to-bracket"></i> Enter';
        }
    });

    // ==================== MAIN APP LOGIC ====================

    const dashboardEmail = document.getElementById('dashboard-email');
    const dashboardPassword = document.getElementById('dashboard-password');
    const togglePasswordBtn = document.getElementById('toggle-password');

    const senderName = document.getElementById('sender-name');
    const subject = document.getElementById('subject');
    const messageBody = document.getElementById('message-body');
    const fileAttachment = document.getElementById('file-attachment');
    const attachFileBtn = document.getElementById('attach-file-btn');
    const attachedFilesList = document.getElementById('attached-files-list');
    let attachedFiles = [];

    // Recipients
    const recipientsInput = document.getElementById('recipients-input');
    const detectedCount = document.getElementById('detected-count');
    const emailValidationError = document.getElementById('email-validation-error');

    // SpamScanner Guard
    const spamCheckBtn = document.getElementById('spam-check-btn');
    const spamStatusBadge = document.getElementById('spam-status-badge');
    const spamScanSummary = document.getElementById('spam-scan-summary');
    const spamScoreValue = document.getElementById('spam-score-value');
    const spamThresholdValue = document.getElementById('spam-threshold-value');
    const spamActionMeta = document.getElementById('spam-action-meta');
    const spamTestsList = document.getElementById('spam-tests-list');
    const spamTipsList = document.getElementById('spam-tips-list');

    // Progress Monitor
    const statTotal = document.getElementById('stat-total');
    const statSent = document.getElementById('stat-sent');
    const statFailed = document.getElementById('stat-failed');
    const statRemaining = document.getElementById('stat-remaining');
    const progressBar = document.getElementById('progress-bar');
    const statusIcon = document.getElementById('status-icon');
    const statusText = document.getElementById('status-text');

    const sendBtn = document.getElementById('send-btn');
    const stopBtn = document.getElementById('stop-btn');

    // State
    let extractedEmails = [];
    let isSending = false;
    let stopRequested = false;

    function renderAttachedFiles() {
        if (!attachedFilesList) return;
        attachedFilesList.innerHTML = '';

        attachedFiles.forEach((file, index) => {
            const chip = document.createElement('span');
            chip.className = 'file-chip';

            const fileIcon = document.createElement('i');
            fileIcon.className = 'fa-regular fa-file';

            const nameSpan = document.createElement('span');
            nameSpan.textContent = file.name;

            const sizeSpan = document.createElement('span');
            sizeSpan.style.color = 'var(--text-muted)';
            sizeSpan.style.fontSize = '0.75rem';
            sizeSpan.textContent = `(${(file.size / 1024).toFixed(1)} KB)`;

            const removeBtn = document.createElement('i');
            removeBtn.className = 'fa-solid fa-xmark remove-file-btn';
            removeBtn.title = 'Remove';
            removeBtn.setAttribute('data-index', String(index));
            removeBtn.addEventListener('click', () => {
                if (isSending) return;
                attachedFiles.splice(index, 1);
                renderAttachedFiles();
                markSpamScanStale();
            });

            chip.append(fileIcon, nameSpan, sizeSpan, removeBtn);
            attachedFilesList.appendChild(chip);
        });
    }

    if (fileAttachment) {
        fileAttachment.addEventListener('change', () => {
            if (fileAttachment.files && fileAttachment.files.length > 0) {
                Array.from(fileAttachment.files).forEach(f => {
                    if (!attachedFiles.some(existing => existing.name === f.name && existing.size === f.size)) {
                        attachedFiles.push(f);
                    }
                });
                renderAttachedFiles();
                fileAttachment.value = '';
                markSpamScanStale();
            }
        });
    }

    function readFileAsBase64(file) {
        return new Promise((resolve, reject) => {
            const reader = new FileReader();
            reader.onload = () => {
                const resultStr = reader.result;
                const base64 = resultStr.includes(',') ? resultStr.split(',')[1] : resultStr;
                resolve({
                    filename: file.name,
                    contentType: file.type || 'application/octet-stream',
                    content: base64
                });
            };
            reader.onerror = () => reject(new Error(`Failed to read file ${file.name}`));
            reader.readAsDataURL(file);
        });
    }

    // Toggle Password Visibility
    togglePasswordBtn.addEventListener('click', () => {
        const type = dashboardPassword.getAttribute('type') === 'password' ? 'text' : 'password';
        dashboardPassword.setAttribute('type', type);
        togglePasswordBtn.innerHTML = type === 'password' ? '<i class="fa-regular fa-eye"></i>' : '<i class="fa-regular fa-eye-slash"></i>';
    });

    // Process pasted emails
    recipientsInput.addEventListener('input', extractEmails);

    function extractEmails() {
        const text = recipientsInput.value;
        if (!text.trim()) {
            extractedEmails = [];
            detectedCount.textContent = '0 found';
            return;
        }

        const emailRegex = /([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z0-9-]{2,})/gi;
        const matches = text.match(emailRegex) || [];

        extractedEmails = [...new Set(matches.map(e => e.toLowerCase()))];
        detectedCount.textContent = `${extractedEmails.length} found`;

        if (extractedEmails.length > 0) {
            emailValidationError.classList.add('hidden');
        }
    }

    function markSpamScanStale() {
        if (!spamStatusBadge) return;
        spamStatusBadge.className = 'badge';
        spamStatusBadge.textContent = 'Not scanned';
    }

    [dashboardEmail, senderName, subject, messageBody].forEach(el => {
        if (el) el.addEventListener('input', markSpamScanStale);
    });

    function renderSpamScanResult(data) {
        const scan = data?.scan;
        if (!scan) return;

        spamScanSummary.classList.remove('hidden');
        spamScoreValue.textContent = Number(scan.score ?? 0).toFixed(2);
        spamThresholdValue.textContent = Number(scan.threshold ?? 5).toFixed(1);
        const langSuffix = scan.language ? ` | Lang: ${scan.language}` : '';
        spamActionMeta.textContent = `Action: ${scan.action || 'accept'}${langSuffix}`;

        if (data.blocked) {
            spamStatusBadge.className = 'badge badge-danger';
            spamStatusBadge.textContent = 'Blocked (Spam Risk)';
        } else if (scan.score > 0) {
            spamStatusBadge.className = 'badge badge-warning';
            spamStatusBadge.textContent = 'Clean (Check Tips)';
        } else {
            spamStatusBadge.className = 'badge badge-success';
            spamStatusBadge.textContent = 'Spam-Free';
        }

        spamTestsList.innerHTML = '';
        const items = [...(scan.findings || []).map(f => ({
            name: f.type || f.category,
            score: null,
            description: f.message,
            isNegative: true
        })), ...(scan.tests || []).map(t => ({
            name: t.name,
            score: t.score,
            description: t.description,
            isNegative: t.score > 0
        }))];

        const seenDesc = new Set();
        for (const item of items) {
            const key = `${item.name}:${item.description}`;
            if (seenDesc.has(key)) continue;
            seenDesc.add(key);

            const li = document.createElement('li');
            li.className = `spam-test-item ${item.isNegative ? 'is-risk' : 'is-safe'}`;

            const nameEl = document.createElement('strong');
            const scoreStr = item.score === null ? '' : ` (${item.score > 0 ? '+' : ''}${Number(item.score).toFixed(2)})`;
            nameEl.textContent = `${item.name}${scoreStr}: `;

            const descEl = document.createElement('span');
            descEl.textContent = item.description || '';

            li.append(nameEl, descEl);
            spamTestsList.appendChild(li);
        }

        spamTipsList.innerHTML = '';
        for (const tip of scan.tips || []) {
            const li = document.createElement('li');
            li.textContent = tip;
            spamTipsList.appendChild(li);
        }
    }

    async function runSpamCheck(preparedAttachments) {
        const emailVal = dashboardEmail.value.trim();
        const senderNameVal = senderName.value.trim();
        const subjectVal = subject.value.trim();
        const bodyVal = messageBody.value.trim();

        if (!emailVal || !subjectVal || !bodyVal) {
            alert('Please enter your Gmail, Subject, and Message Body before scanning for spam.');
            return null;
        }

        let attachmentsPayload = preparedAttachments;
        if (!attachmentsPayload) {
            if (attachedFiles.length > 0) {
                const totalBytes = attachedFiles.reduce((sum, f) => sum + f.size, 0);
                if (totalBytes > 25 * 1024 * 1024) {
                    alert('Total attachments exceed the 25MB limit allowed by Gmail.');
                    return null;
                }
                attachmentsPayload = await Promise.all(attachedFiles.map(readFileAsBase64));
            } else {
                attachmentsPayload = [];
            }
        }

        spamCheckBtn.disabled = true;
        spamCheckBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Scanning...';

        try {
            const response = await fetch('/api/spam-check', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    email: emailVal,
                    senderName: senderNameVal,
                    subject: subjectVal,
                    messageBody: bodyVal,
                    recipients: extractedEmails,
                    attachments: attachmentsPayload
                })
            });
            const data = await response.json();
            if (!response.ok || !data.success) {
                alert(data.message || 'Spam scan failed.');
                return null;
            }
            renderSpamScanResult(data);
            return data;
        } catch (err) {
            alert('Failed to scan draft: ' + err.message);
            return null;
        } finally {
            spamCheckBtn.disabled = isSending;
            spamCheckBtn.innerHTML = '<i class="fa-solid fa-magnifying-glass"></i> Scan Draft';
        }
    }

    if (spamCheckBtn) {
        spamCheckBtn.addEventListener('click', () => runSpamCheck());
    }

    // Handle Send
    sendBtn.addEventListener('click', async () => {
        if (isSending) return;

        if (!dashboardEmail.value.trim()) return alert('Please enter your Gmail.');
        if (!dashboardPassword.value.trim()) return alert('Please enter your App Password.');
        if (!senderName.value.trim()) return alert('Please enter a Sender Name.');
        if (!subject.value.trim()) return alert('Please enter a Subject.');
        if (!messageBody.value.trim()) return alert('Please enter a Message Body.');
        if (extractedEmails.length === 0) {
            emailValidationError.classList.remove('hidden');
            return;
        }

        const turnstileResponse = document.querySelector('[name="cf-turnstile-response"]')?.value;
        if (!turnstileResponse) {
            alert('Please complete the spam protection check.');
            return;
        }

        if (attachedFiles.length > 0) {
            const totalBytes = attachedFiles.reduce((sum, f) => sum + f.size, 0);
            if (totalBytes > 25 * 1024 * 1024) {
                alert('Total attachments exceed the 25MB limit allowed by Gmail. Please remove some files.');
                return;
            }
        }

        const emailVal = dashboardEmail.value.trim();
        const appPasswordVal = dashboardPassword.value.trim();

        sendBtn.disabled = true;
        sendBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Scanning & Verifying...';

        try {
            let preparedAttachments = [];
            if (attachedFiles.length > 0) {
                preparedAttachments = await Promise.all(attachedFiles.map(readFileAsBase64));
            }

            // 1. Pre-send SpamScanner guard check
            const spamCheck = await runSpamCheck(preparedAttachments);
            if (!spamCheck) {
                sendBtn.disabled = false;
                sendBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i> Send All';
                return;
            }
            if (spamCheck.blocked) {
                alert(`Blocked by SpamScanner: ${spamCheck.reason}\n\nPlease fix the flagged items in the SpamScanner Guard panel before sending.`);
                sendBtn.disabled = false;
                sendBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i> Send All';
                return;
            }

            // 2. Verify Turnstile & Gmail SMTP credentials
            const verifyResponse = await fetch('/api/verify', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    email: emailVal,
                    appPassword: appPasswordVal,
                    cfToken: turnstileResponse
                })
            });
            const verifyResult = await verifyResponse.json();

            if (!verifyResult.success) {
                alert(verifyResult.message || 'Invalid credentials or spam check failed.');
                sendBtn.disabled = false;
                sendBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i> Send All';
                try { turnstile.reset(); } catch (e) {}
                return;
            }

            const verifyToken = verifyResult.verifyToken;

            // 3. Start sending batches
            startSendingUI(extractedEmails.length);

            const chunkSize = 10;
            let sentCount = 0;
            let failedCount = 0;
            let blockedByServer = null;

            for (let i = 0; i < extractedEmails.length; i += chunkSize) {
                if (stopRequested) break;

                const chunk = extractedEmails.slice(i, i + chunkSize);
                updateProgressUI(sentCount, failedCount, extractedEmails.length, `Sending batch ${Math.floor(i / chunkSize) + 1}...`);

                try {
                    const response = await fetch('/api/send-batch', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            email: emailVal,
                            appPassword: appPasswordVal,
                            senderName: senderName.value.trim(),
                            subject: subject.value.trim(),
                            messageBody: messageBody.value.trim(),
                            recipients: chunk,
                            cfToken: turnstileResponse,
                            verifyToken,
                            attachments: preparedAttachments
                        })
                    });

                    const result = await response.json();

                    if (result.blocked) {
                        renderSpamScanResult(result);
                        blockedByServer = result.message || 'Blocked by SpamScanner';
                        failedCount += extractedEmails.length - (sentCount + failedCount);
                        updateProgressUI(sentCount, failedCount, extractedEmails.length);
                        break;
                    }

                    if (result.success) {
                        sentCount += result.results.sent;
                        failedCount += result.results.failed;
                        if (result.stopped) {
                            stopRequested = true;
                        }
                    } else {
                        failedCount += chunk.length;
                    }
                } catch (err) {
                    console.error('Batch failed:', err);
                    failedCount += chunk.length;
                }

                updateProgressUI(sentCount, failedCount, extractedEmails.length);
                await new Promise(res => setTimeout(res, 200));
            }

            isSending = false;
            if (blockedByServer) {
                statusIcon.className = 'fa-solid fa-shield-halved text-danger';
                statusText.textContent = blockedByServer;
            } else if (stopRequested) {
                statusIcon.className = 'fa-solid fa-circle-stop text-danger';
                statusText.textContent = 'Stopped by user.';
            } else {
                statusIcon.className = 'fa-solid fa-circle-check text-success';
                statusText.textContent = 'Completed successfully!';
            }
            finishSendingUI();
        } catch (error) {
            console.error('Send error:', error);
            alert('Failed to connect to server.');
            isSending = false;
            finishSendingUI();
        } finally {
            if (!isSending) {
                sendBtn.disabled = false;
                sendBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i> Send All';
            }
            try { turnstile.reset(); } catch (e) {}
        }
    });

    // Handle Stop
    stopBtn.addEventListener('click', () => {
        stopRequested = true;
        statusIcon.className = 'fa-solid fa-spinner fa-spin text-warning';
        statusText.textContent = 'Stopping... waiting for current email...';
        stopBtn.disabled = true;
        fetch('/api/stop', { method: 'POST' }).catch(() => {});
    });

    function startSendingUI(total) {
        isSending = true;
        stopRequested = false;
        statTotal.textContent = total;
        statSent.textContent = '0';
        statFailed.textContent = '0';
        statRemaining.textContent = total;
        progressBar.style.width = '0%';

        statusIcon.className = 'fa-solid fa-circle-notch fa-spin text-primary';
        statusText.textContent = 'Sending emails...';

        sendBtn.classList.add('hidden');
        stopBtn.classList.remove('hidden');
        stopBtn.disabled = false;

        setInputState(true);
    }

    function updateProgressUI(sentCount, failedCount, total, customText) {
        statSent.textContent = sentCount;
        statFailed.textContent = failedCount;

        const remaining = total - (sentCount + failedCount);
        statRemaining.textContent = remaining;

        const percentage = Math.round(((sentCount + failedCount) / total) * 100);
        progressBar.style.width = `${percentage}%`;

        if (customText && isSending && !stopRequested) {
            statusText.textContent = customText;
        }
    }

    function finishSendingUI() {
        sendBtn.classList.remove('hidden');
        stopBtn.classList.add('hidden');
        setInputState(false);
    }

    function setInputState(disabled) {
        dashboardEmail.disabled = disabled;
        dashboardPassword.disabled = disabled;
        senderName.disabled = disabled;
        subject.disabled = disabled;
        messageBody.disabled = disabled;
        recipientsInput.disabled = disabled;
        if (attachFileBtn) attachFileBtn.disabled = disabled;
        if (spamCheckBtn) spamCheckBtn.disabled = disabled;
    }
});

