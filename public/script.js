document.addEventListener('DOMContentLoaded', () => {

    // ==================== PASSWORD GATE ====================
    const passwordGate = document.getElementById('password-gate');
    const mainApp = document.getElementById('main-app');
    const gateForm = document.getElementById('gate-form');
    const gatePassword = document.getElementById('gate-password');
    const gateError = document.getElementById('gate-error');
    const gateSubmitBtn = document.getElementById('gate-submit-btn');
    const toggleGatePassword = document.getElementById('toggle-gate-password');

    // Check sessionStorage
    if (sessionStorage.getItem('authenticated') === 'true') {
        passwordGate.classList.add('hidden');
        mainApp.classList.remove('hidden');
    } else {
        passwordGate.classList.remove('hidden');
        mainApp.classList.add('hidden');
    }

    // Toggle gate password visibility
    if (toggleGatePassword && gatePassword) {
        toggleGatePassword.addEventListener('click', () => {
            const type = gatePassword.getAttribute('type') === 'password' ? 'text' : 'password';
            gatePassword.setAttribute('type', type);
            toggleGatePassword.innerHTML = type === 'password' ? '<i class="fa-regular fa-eye"></i>' : '<i class="fa-regular fa-eye-slash"></i>';
        });
    }

    // Handle gate submission
    if (gateForm) {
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
                    }, 400);
                } else {
                    gateError.classList.remove('hidden');
                    gatePassword.value = '';
                    gatePassword.focus();
                }
            } catch (err) {
                gateError.querySelector('span').textContent = 'Server connection error. Please try again.';
                gateError.classList.remove('hidden');
            } finally {
                gateSubmitBtn.disabled = false;
                gateSubmitBtn.innerHTML = '<span>Open Console</span> &rarr;';
            }
        });
    }

    // ==================== LIVE US TIME CLOCKS ====================
    function updateUSTimes() {
        try {
            const now = new Date();
            const nyOptions = { timeZone: 'America/New_York', hour: '2-digit', minute: '2-digit', hour12: true };
            const laOptions = { timeZone: 'America/Los_Angeles', hour: '2-digit', minute: '2-digit', hour12: true };
            const nycEl = document.getElementById('nyc-time');
            const laEl = document.getElementById('la-time');
            if (nycEl) nycEl.textContent = new Intl.DateTimeFormat('en-US', nyOptions).format(now);
            if (laEl) laEl.textContent = new Intl.DateTimeFormat('en-US', laOptions).format(now);
        } catch(e) {}
    }
    updateUSTimes();
    setInterval(updateUSTimes, 30000);

    // ==================== COLLAPSIBLE BANNERS ====================
    const rulesBtn = document.getElementById('rules-btn');
    const rulesDropdown = document.getElementById('rules-dropdown');
    if (rulesBtn && rulesDropdown) {
        rulesBtn.addEventListener('click', () => {
            rulesDropdown.classList.toggle('hidden');
        });
    }

    const helpBtn = document.getElementById('help-btn');
    const passwordGuide = document.getElementById('password-guide');
    const closeGuide = document.getElementById('close-guide');
    if (helpBtn && passwordGuide) {
        helpBtn.addEventListener('click', () => {
            passwordGuide.classList.toggle('hidden');
        });
    }
    if (closeGuide && passwordGuide) {
        closeGuide.addEventListener('click', () => {
            passwordGuide.classList.add('hidden');
        });
    }

    // ==================== FORM ELEMENTS & HELPERS ====================
    const dashboardEmail = document.getElementById('dashboard-email');
    const dashboardPassword = document.getElementById('dashboard-password');
    const togglePasswordBtn = document.getElementById('toggle-password');
    const pwCharCount = document.getElementById('pw-char-count');

    const senderName = document.getElementById('sender-name');
    const subject = document.getElementById('subject');
    const subjectCharHint = document.getElementById('subject-char-hint');
    const messageBody = document.getElementById('message-body');

    // Spam score elements
    const spamScorePill = document.getElementById('spam-score-pill');
    const spamScoreText = document.getElementById('spam-score-text');
    const spamScoreIcon = document.getElementById('spam-score-icon');
    const spamWarningBox = document.getElementById('spam-warning-box');
    const spamWarningDetails = document.getElementById('spam-warning-details');

    // Safeguard toggles
    const safePacingToggle = document.getElementById('safe-pacing-toggle');
    const optOutToggle = document.getElementById('opt-out-toggle');
    const dedupToggle = document.getElementById('dedup-toggle');

    // Recipients
    const recipientsInput = document.getElementById('recipients-input');
    const detectedCount = document.getElementById('detected-count');
    const emailValidationError = document.getElementById('email-validation-error');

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

    // App state
    let extractedEmails = [];
    let isSending = false;
    let stopRequested = false;

    // Toggle App Password visibility
    if (togglePasswordBtn && dashboardPassword) {
        togglePasswordBtn.addEventListener('click', () => {
            const type = dashboardPassword.getAttribute('type') === 'password' ? 'text' : 'password';
            dashboardPassword.setAttribute('type', type);
            togglePasswordBtn.innerHTML = type === 'password' ? '<i class="fa-regular fa-eye"></i>' : '<i class="fa-regular fa-eye-slash"></i>';
        });
    }

    // App Password char counter
    if (dashboardPassword && pwCharCount) {
        dashboardPassword.addEventListener('input', () => {
            const clean = dashboardPassword.value.replace(/\s+/g, '');
            pwCharCount.textContent = `${clean.length}/16`;
            if (clean.length === 16) {
                pwCharCount.style.color = '#34d399';
                pwCharCount.style.fontWeight = '700';
            } else {
                pwCharCount.style.color = '#64748b';
                pwCharCount.style.fontWeight = '500';
            }
        });
    }

    // Subject char counter & analyze
    if (subject && subjectCharHint) {
        subject.addEventListener('input', () => {
            const len = subject.value.length;
            subjectCharHint.textContent = `${len} chars (${len >= 20 && len <= 55 ? 'Optimal length' : 'Ideal: 20-50'})`;
            if (len >= 20 && len <= 55) {
                subjectCharHint.style.color = '#34d399';
            } else {
                subjectCharHint.style.color = '#64748b';
            }
            analyzeSpamDeliverability();
        });
    }

    if (messageBody) {
        messageBody.addEventListener('input', analyzeSpamDeliverability);
    }

    // ==================== TEMPLATES AUTO-FILL ====================
    const templates = {
        audit: {
            subject: "Quick question regarding {domain} SEO performance",
            body: "Hi {name},\n\nI was reviewing your website recently and noticed a couple of quick technical improvements that could significantly boost your search engine visibility.\n\nI put together a short 2-minute overview outlining the exact opportunities.\n\nWould you be open to reviewing it? Happy to share with no obligations.\n\nBest regards,\n[Your Name]"
        },
        content: {
            subject: "Content ideas for {domain}",
            body: "Hello {name},\n\nHope your week is off to a great start!\n\nI have been following your website and drafted 3 high-impact article outlines tailored to topics your potential clients are searching for right now.\n\nWould you like me to send them over for your team to check out?\n\nWarm regards,\n[Your Name]"
        },
        partnership: {
            subject: "Quick collaboration idea for {domain}",
            body: "Hi {name},\n\nI came across your company and really enjoyed your recent work in your industry.\n\nWe specialize in helping businesses like yours expand their organic reach, and I had an idea that could deliver great results for your team.\n\nDo you have 5 minutes for a brief chat sometime this week?\n\nBest,\n[Your Name]"
        }
    };

    document.querySelectorAll('.tmpl-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            const tmpl = templates[btn.dataset.template];
            if (tmpl) {
                if (subject) {
                    subject.value = tmpl.subject;
                    subject.dispatchEvent(new Event('input'));
                }
                if (messageBody) {
                    messageBody.value = tmpl.body;
                    messageBody.dispatchEvent(new Event('input'));
                }
            }
        });
    });

    // ==================== ANTI-SPAM CONTENT ANALYZER ====================
    const SPAM_TRIGGERS = [
        "100% free", "free", "guarantee", "guaranteed", "risk free", "no risk",
        "act now", "apply now", "buy direct", "no catch", "earn money", "make money",
        "work from home", "fast cash", "cheap", "click here", "urgent", "congratulations",
        "winner", "$$$", "millionaire", "pure profit", "unlimited", "instant", "viagra"
    ];

    function analyzeSpamDeliverability() {
        const subj = (subject ? subject.value : '').trim();
        const body = (messageBody ? messageBody.value : '').trim();

        if (!subj && !body) {
            updateSpamPill(100, "Inbox Safety: 100/100 (Safe)", "excellent");
            spamWarningBox.classList.add('hidden');
            return;
        }

        let score = 100;
        let warnings = [];

        // Check for aggressive trigger words
        const fullContent = (subj + " " + body).toLowerCase();
        let foundTriggers = [];

        SPAM_TRIGGERS.forEach(word => {
            const regex = new RegExp(`\\b${word.replace(/\$/g, '\\$')}\\b`, 'i');
            if (regex.test(fullContent)) {
                foundTriggers.push(word);
                score -= 15;
            }
        });

        // Check for ALL CAPS in subject
        const upperWords = subj.split(/\s+/).filter(w => w.length > 3 && w === w.toUpperCase() && /[A-Z]/.test(w));
        if (upperWords.length > 0) {
            score -= 15;
            warnings.push(`Avoid ALL-CAPS words in subject line ("${upperWords.slice(0, 2).join(' ')}")`);
        }

        // Check for excessive punctuation
        if (/([!?$]){2,}/.test(subj) || /([!?$]){3,}/.test(body)) {
            score -= 10;
            warnings.push("Remove repeated punctuation symbols (!, ?, $$$) to avoid spam filters");
        }

        // Check length
        if (subj.length > 70) {
            score -= 5;
            warnings.push("Subject line is over 70 characters. Shorter subject lines (20-50 chars) have higher open rates");
        }

        if (foundTriggers.length > 0) {
            warnings.unshift(`Avoid spam trigger words: "${foundTriggers.slice(0, 4).join('", "')}"`);
        }

        score = Math.max(score, 20);

        if (score >= 90) {
            updateSpamPill(score, `Inbox Safety: ${score}/100 (Safe)`, "excellent");
            spamWarningBox.classList.add('hidden');
        } else if (score >= 70) {
            updateSpamPill(score, `Inbox Safety: ${score}/100 (Moderate)`, "warning");
            showSpamWarning(warnings);
        } else {
            updateSpamPill(score, `Inbox Safety: ${score}/100 (High Risk)`, "danger");
            showSpamWarning(warnings);
        }
    }

    function updateSpamPill(score, text, variant) {
        spamScorePill.className = `score score-${variant}`;
        spamScoreText.textContent = text;
        if (variant === 'excellent') {
            spamScoreIcon.className = "fa-solid fa-shield-check";
        } else if (variant === 'warning') {
            spamScoreIcon.className = "fa-solid fa-triangle-exclamation";
        } else {
            spamScoreIcon.className = "fa-solid fa-circle-exclamation";
        }
    }

    function showSpamWarning(warnings) {
        if (!warnings || warnings.length === 0) {
            spamWarningBox.classList.add('hidden');
            return;
        }
        spamWarningDetails.innerHTML = warnings.map(w => `• ${w}`).join('<br>');
        spamWarningBox.classList.remove('hidden');
    }

    // ==================== RECIPIENTS EXTRACTION & DEDUPLICATION ====================
    if (recipientsInput) {
        recipientsInput.addEventListener('input', extractEmails);
    }
    if (dedupToggle) {
        dedupToggle.addEventListener('change', extractEmails);
    }

    function extractEmails() {
        const text = recipientsInput.value;
        if (!text.trim()) {
            extractedEmails = [];
            detectedCount.textContent = '0 emails found';
            return;
        }

        // Email regex
        const emailRegex = /([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/gi;
        const matches = text.match(emailRegex) || [];

        const shouldDedup = dedupToggle ? dedupToggle.checked : true;
        let emails = matches.map(e => e.toLowerCase().trim());

        let duplicatesCount = 0;
        if (shouldDedup) {
            const unique = [...new Set(emails)];
            duplicatesCount = emails.length - unique.length;
            extractedEmails = unique;
        } else {
            extractedEmails = emails;
        }

        if (duplicatesCount > 0) {
            detectedCount.textContent = `${extractedEmails.length} valid (${duplicatesCount} dupes removed)`;
        } else {
            detectedCount.textContent = `${extractedEmails.length} emails found`;
        }

        if (extractedEmails.length > 0) {
            emailValidationError.classList.add('hidden');
        }
    }

    // ==================== SEND PROCESS WITH ANTI-SPAM PROTECTIONS ====================
    if (sendBtn) {
        sendBtn.addEventListener('click', async () => {
            if (isSending) return;

            // Form validations
            if (!dashboardEmail.value.trim()) return alert('Please enter your sender Gmail address.');
            if (!dashboardPassword.value.trim()) return alert('Please enter your 16-character App Password.');
            if (!senderName.value.trim()) return alert('Please enter a Sender Name.');
            if (!subject.value.trim()) return alert('Please enter an email Subject.');
            if (!messageBody.value.trim()) return alert('Please enter an email Body Message.');

            extractEmails();
            if (extractedEmails.length === 0) {
                emailValidationError.classList.remove('hidden');
                recipientsInput.focus();
                return;
            }

            // Cloudflare Turnstile Verification
            const turnstileResponse = document.querySelector('[name="cf-turnstile-response"]')?.value;
            if (!turnstileResponse) {
                alert('Please complete the Anti-Bot Verification before sending.');
                return;
            }

            const emailVal = dashboardEmail.value.trim();
            const appPasswordVal = dashboardPassword.value.replace(/\s+/g, '');
            const includeOptOut = optOutToggle ? optOutToggle.checked : true;
            const useSafePacing = safePacingToggle ? safePacingToggle.checked : true;
            const pacingDelay = useSafePacing ? 1000 : 300;

            sendBtn.disabled = true;
            sendBtn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Authenticating SMTP...';

            try {
                // 1. Verify credentials with backend
                const verifyPayload = {
                    email: emailVal,
                    appPassword: appPasswordVal,
                    cfToken: turnstileResponse
                };

                const verifyResponse = await fetch('/api/verify', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(verifyPayload)
                });
                const verifyResult = await verifyResponse.json();

                if (!verifyResult.success) {
                    alert('SMTP Authentication failed: ' + (verifyResult.message || 'Please check your email and 16-character App Password.'));
                    sendBtn.disabled = false;
                    sendBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i> Send All Emails Safely';
                    try { if (window.turnstile) turnstile.reset(); } catch(e){}
                    return;
                }

                // 2. Start sending batches
                startSendingUI(extractedEmails.length);

                // Safe chunk size (10 recipients per batch)
                const chunkSize = 10;
                let sentCount = 0;
                let failedCount = 0;
                const totalChunks = Math.ceil(extractedEmails.length / chunkSize);

                for (let i = 0; i < extractedEmails.length; i += chunkSize) {
                    if (stopRequested) break;

                    const chunk = extractedEmails.slice(i, i + chunkSize);
                    const currentBatchNum = Math.floor(i / chunkSize) + 1;

                    updateProgressUI(
                        sentCount, 
                        failedCount, 
                        extractedEmails.length, 
                        `Sending Batch ${currentBatchNum} of ${totalChunks} with safe pacing...`
                    );

                    try {
                        const payload = {
                            email: emailVal,
                            appPassword: appPasswordVal,
                            senderName: senderName.value.trim(),
                            subject: subject.value.trim(),
                            messageBody: messageBody.value.trim(),
                            recipients: chunk,
                            includeOptOut: includeOptOut,
                            delayMs: pacingDelay
                        };

                        const response = await fetch('/api/send-batch', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify(payload)
                        });

                        const result = await response.json();

                        if (result.success) {
                            sentCount += result.results.sent;
                            failedCount += result.results.failed;
                        } else {
                            failedCount += chunk.length;
                        }
                    } catch (err) {
                        console.error('Batch delivery error:', err);
                        failedCount += chunk.length;
                    }

                    updateProgressUI(sentCount, failedCount, extractedEmails.length);

                    // Delay between batches to protect domain reputation
                    if (i + chunkSize < extractedEmails.length && !stopRequested) {
                        await new Promise(res => setTimeout(res, useSafePacing ? 1500 : 400));
                    }
                }

                isSending = false;
                if (stopRequested) {
                    statusIcon.className = 'fa-solid fa-circle-stop text-danger';
                    statusText.textContent = 'Sending stopped by user.';
                } else {
                    statusIcon.className = 'fa-solid fa-circle-check text-success';
                    statusText.textContent = `Completed! ${sentCount} delivered safely, ${failedCount} failed.`;
                }
                finishSendingUI();

            } catch (error) {
                console.error('Send error:', error);
                alert('Connection error with the local server.');
                isSending = false;
                finishSendingUI();
            } finally {
                if (!isSending) {
                    sendBtn.disabled = false;
                    sendBtn.innerHTML = '<i class="fa-solid fa-paper-plane"></i> Send All Emails Safely';
                }
                try { if (window.turnstile) turnstile.reset(); } catch(e){}
            }
        });
    }

    // Handle Stop
    if (stopBtn) {
        stopBtn.addEventListener('click', async () => {
            stopRequested = true;
            statusIcon.className = 'fa-solid fa-spinner fa-spin text-warning';
            statusText.textContent = 'Stopping safely... waiting for current message...';
            stopBtn.disabled = true;

            try {
                await fetch('/api/stop', { method: 'POST' });
            } catch(e) {}
        });
    }

    // UI Progress helpers
    function startSendingUI(total) {
        isSending = true;
        stopRequested = false;
        statTotal.textContent = total;
        statSent.textContent = '0';
        statFailed.textContent = '0';
        statRemaining.textContent = total;
        progressBar.style.width = '0%';

        statusIcon.className = 'fa-solid fa-circle-notch fa-spin text-primary';
        statusText.textContent = 'Protecting sender score & dispatching emails...';

        sendBtn.classList.add('hidden');
        stopBtn.classList.remove('hidden');
        stopBtn.disabled = false;

        setInputState(true);
    }

    function updateProgressUI(sentCount, failedCount, total, customText) {
        statSent.textContent = sentCount;
        statFailed.textContent = failedCount;

        const remaining = total - (sentCount + failedCount);
        statRemaining.textContent = Math.max(remaining, 0);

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
    }
});
